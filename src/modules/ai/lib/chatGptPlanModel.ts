import { createOpenAI } from "@ai-sdk/openai";
import { wrapLanguageModel } from "ai";
import { createChatGptPlanFetch } from "./proxyFetch";

const NAMESPACE = "terax";
const NAMESPACE_DESCRIPTION = "Tools executed locally by Terax";
export const CHATGPT_USAGE_LIMIT = "subscription_sharing_usage_limit_exceeded";

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object"
    ? (value as Record<string, unknown>)
    : undefined;
}

function string(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}

class ChatGptPlanError extends Error {
  readonly code: string | undefined;

  constructor(
    readonly status: number | undefined,
    readonly payload: unknown,
    requestId?: string,
  ) {
    const body = payload;
    const data = record(body);
    const error = record(data?.error) ?? data;
    const code = string(error?.code);
    const detail = string(error?.message ?? data?.detail ?? body);
    const param = string(error?.param);
    const recovery =
      code === CHATGPT_USAGE_LIMIT
        ? "ChatGPT plan usage limit reached. Open Manage usage to check your limits."
        : code === "subscription_sharing_user_not_eligible"
          ? "This ChatGPT account or workspace is not eligible for plan usage."
          : code === "subscription_sharing_unsupported_capability"
            ? "This ChatGPT model does not support a request capability. Try another model or remove the unsupported input."
            : status === 401
              ? "OpenAI did not accept this ChatGPT session. Check the selected account in Settings → Models."
              : status === 503
                ? "ChatGPT plan usage is temporarily unavailable. Try again later."
                : undefined;
    const diagnostics = [
      status && `HTTP ${status}`,
      code,
      param,
      requestId && `request ${requestId}`,
    ]
      .filter(Boolean)
      .join(", ");
    super(
      `${recovery ?? detail ?? "ChatGPT plan request failed."}${diagnostics ? ` (${diagnostics})` : ""}`,
    );
    this.code = code;
  }
}

export function createChatGptPlanModel(
  slug: string,
  clientId: string,
  {
    isLimited,
    onUsageLimit,
  }: { isLimited: () => boolean; onUsageLimit: () => void },
) {
  const nativeFetch = createChatGptPlanFetch(clientId);
  const limitError = (error: ChatGptPlanError) => {
    if (error.code === CHATGPT_USAGE_LIMIT) onUsageLimit();
    return error;
  };
  const model = createOpenAI({
    baseURL: "https://api.openai.com/v1",
    // The native proxy ignores renderer headers and injects the selected account's token.
    apiKey: "native-authorization",
    fetch: async (input, init) => {
      if (isLimited()) {
        throw new Error(
          "ChatGPT plan usage is paused. Open Manage usage before retrying.",
        );
      }
      const response = await nativeFetch(input, init);
      if (response.ok) return response;
      const text = await response.text();
      let body: unknown = text;
      try {
        body = JSON.parse(text);
      } catch {
        // Admission errors are not always JSON.
      }
      throw limitError(
        new ChatGptPlanError(
          response.status,
          body,
          response.headers.get("x-request-id") ?? undefined,
        ),
      );
    },
  }).responses(slug);

  return wrapLanguageModel({
    model,
    middleware: {
      specificationVersion: "v3",
      wrapGenerate: async () => {
        throw new Error("ChatGPT plan models require streaming.");
      },
      transformParams: async ({ params }) => ({
        ...params,
        includeRawChunks: true,
        temperature: undefined,
        topP: undefined,
        maxOutputTokens: undefined,
        providerOptions: {
          openai: {
            store: false,
            systemMessageMode: "developer",
            include: ["reasoning.encrypted_content"],
          },
        },
        tools: params.tools?.map((tool) =>
          tool.type === "function"
            ? {
                ...tool,
                providerOptions: {
                  ...tool.providerOptions,
                  openai: {
                    ...tool.providerOptions?.openai,
                    namespace: {
                      name: NAMESPACE,
                      description: NAMESPACE_DESCRIPTION,
                    },
                  },
                },
              }
            : tool,
        ),
        // UI history can come from another provider or from a prior app launch.
        prompt: params.prompt.map((message) =>
          message.role === "assistant"
            ? {
                ...message,
                content: message.content.map((part) =>
                  part.type === "tool-call"
                    ? {
                        ...part,
                        providerOptions: {
                          ...part.providerOptions,
                          openai: {
                            ...part.providerOptions?.openai,
                            namespace: NAMESPACE,
                          },
                        },
                      }
                    : part,
                ),
              }
            : message,
        ),
      }),
      wrapStream: async ({ doStream }) => {
        const result = await doStream();
        const requestId = result.response?.headers?.["x-request-id"];
        let completed = false;
        let failure: Error | undefined;
        return {
          ...result,
          stream: result.stream.pipeThrough(
            new TransformStream({
              transform(part, controller) {
                if (part.type === "raw") {
                  const event = record(part.rawValue);
                  switch (event?.type) {
                    case "response.completed":
                      completed = true;
                      break;
                    case "response.failed":
                      failure = limitError(
                        new ChatGptPlanError(
                          undefined,
                          event.response,
                          requestId,
                        ),
                      );
                      break;
                    case "error":
                      failure = limitError(
                        new ChatGptPlanError(undefined, event, requestId),
                      );
                      break;
                    case "response.incomplete": {
                      const reason = string(
                        record(record(event.response)?.incomplete_details)
                          ?.reason,
                      );
                      failure = new Error(
                        `ChatGPT response was incomplete${reason ? ` (${reason})` : ""}.`,
                      );
                      break;
                    }
                  }
                  return;
                }
                if (failure) throw failure;
                if (part.type === "finish" && !completed) {
                  throw new Error(
                    "ChatGPT stream ended before the response completed.",
                  );
                }
                controller.enqueue(part);
              },
              flush() {
                if (failure) throw failure;
                if (!completed)
                  throw new Error(
                    "ChatGPT stream ended before the response completed.",
                  );
              },
            }),
          ),
        };
      },
    },
  });
}
