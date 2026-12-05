import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  CHATGPT_USAGE_LIMIT,
  createChatGptPlanModel,
} from "./chatGptPlanModel";

const native = vi.hoisted(() => ({ proxy: vi.fn<typeof fetch>() }));
vi.mock("./proxyFetch", () => ({ createChatGptPlanFetch: () => native.proxy }));

const prompt = [
  { role: "user" as const, content: [{ type: "text" as const, text: "Hi" }] },
];
const completed = {
  type: "response.completed",
  response: { usage: { input_tokens: 4, output_tokens: 2 } },
};

function events(...values: object[]) {
  return new Response(
    values.map((value) => `data: ${JSON.stringify(value)}\n\n`).join(""),
    {
      headers: {
        "content-type": "text/event-stream",
        "x-request-id": "req-stream",
      },
    },
  );
}

function setup() {
  let limited = false;
  const model = createChatGptPlanModel("gpt-6.2-sol", "oaiapp_account", {
    isLimited: () => limited,
    onUsageLimit: () => {
      limited = true;
    },
  });
  return { model, isLimited: () => limited };
}

async function collect<T>(stream: ReadableStream<T>): Promise<T[]> {
  const reader = stream.getReader();
  const parts: T[] = [];
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) return parts;
      parts.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
}

describe("ChatGPT plan Responses adapter", () => {
  beforeEach(() => {
    native.proxy.mockReset();
  });

  it("streams explicit context and local tool results without unsupported fields", async () => {
    native.proxy.mockResolvedValueOnce(events(completed));
    const { model } = setup();
    const result = await model.doStream({
      prompt: [
        { role: "system", content: "Respect user approvals" },
        ...prompt,
        {
          role: "assistant",
          content: [
            {
              type: "tool-call",
              toolCallId: "call_1",
              toolName: "read_file",
              input: { path: "test.txt" },
            },
          ],
        },
        {
          role: "tool",
          content: [
            {
              type: "tool-result",
              toolCallId: "call_1",
              toolName: "read_file",
              output: { type: "text", value: "file content" },
            },
          ],
        },
      ],
      tools: [
        {
          type: "function",
          name: "read_file",
          inputSchema: { type: "object" },
        },
      ],
      providerOptions: {
        openai: {
          previousResponseId: "resp_previous",
          store: true,
          conversation: "conv_other",
        },
      },
      maxOutputTokens: 42,
      temperature: 0.1,
      topP: 0.2,
    });
    const parts = await collect(result.stream);
    expect(parts[parts.length - 1]).toMatchObject({
      type: "finish",
      finishReason: { unified: "stop" },
    });
    const [url, init] = native.proxy.mock.calls[0];
    expect(url).toBe("https://api.openai.com/v1/responses");
    const body = JSON.parse(String(init?.body));
    expect(body).toMatchObject({
      model: "gpt-6.2-sol",
      store: false,
      stream: true,
      input: expect.arrayContaining([
        expect.objectContaining({
          role: "developer",
          content: "Respect user approvals",
        }),
        expect.objectContaining({
          type: "function_call",
          call_id: "call_1",
          namespace: "terax",
        }),
        expect.objectContaining({
          type: "function_call_output",
          call_id: "call_1",
          output: "file content",
        }),
      ]),
      tools: [
        {
          type: "namespace",
          name: "terax",
          tools: [
            expect.objectContaining({ type: "function", name: "read_file" }),
          ],
        },
      ],
    });
    for (const field of [
      "conversation",
      "previous_response_id",
      "max_output_tokens",
      "temperature",
      "top_p",
    ]) {
      expect(body).not.toHaveProperty(field);
    }
  });

  it("pauses requests on an HTTP usage limit and keeps request diagnostics", async () => {
    native.proxy.mockResolvedValueOnce(
      Response.json(
        { error: { code: CHATGPT_USAGE_LIMIT, message: "Limit reached" } },
        {
          status: 429,
          headers: { "x-request-id": "req-admission" },
        },
      ),
    );
    const { model, isLimited } = setup();
    await expect(model.doStream({ prompt: [...prompt] })).rejects.toMatchObject(
      {
        code: CHATGPT_USAGE_LIMIT,
        status: 429,
        message: expect.stringContaining("req-admission"),
      },
    );
    expect(isLimited()).toBe(true);
    await expect(model.doStream({ prompt: [...prompt] })).rejects.toThrow(
      "usage is paused",
    );
    expect(native.proxy).toHaveBeenCalledTimes(1);
  });

  it("reports a usage limit after the HTTP stream has opened", async () => {
    native.proxy.mockResolvedValueOnce(
      events({
        type: "response.failed",
        response: {
          error: { code: CHATGPT_USAGE_LIMIT, message: "Limit reached" },
        },
      }),
    );
    const { model, isLimited } = setup();
    const result = await model.doStream({ prompt: [...prompt] });
    await expect(collect(result.stream)).rejects.toMatchObject({
      code: CHATGPT_USAGE_LIMIT,
      message: expect.stringContaining("req-stream"),
    });
    expect(isLimited()).toBe(true);
  });

  it.each([
    [events(), "ended before the response completed"],
    [
      events({
        type: "response.incomplete",
        response: {
          usage: { input_tokens: 3, output_tokens: 1 },
          incomplete_details: { reason: "max_output_tokens" },
        },
      }),
      "incomplete (max_output_tokens)",
    ],
  ])(
    "rejects an interrupted or incomplete stream: %s",
    async (response, message) => {
      native.proxy.mockResolvedValueOnce(response);
      const result = await setup().model.doStream({ prompt: [...prompt] });
      await expect(collect(result.stream)).rejects.toThrow(message);
    },
  );
});
