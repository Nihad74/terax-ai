import { expect, it, vi } from "vitest";
import { type ChatGptPlanModel, useChatGptPlanStore } from "./chatGptPlanStore";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => undefined),
}));

it("clears the catalog on switch and ignores a late result for a reselected account", async () => {
  const accounts = ["a", "b"].map((clientId) => ({
    clientId,
    label: clientId,
    email: null,
    connected: true,
    planUsageDisabled: false,
  }));
  const pending: ((models: ChatGptPlanModel[]) => void)[] = [];
  invoke.mockImplementation((command: string, args?: { clientId: string }) => {
    switch (command) {
      case "chatgpt_plan_accounts":
        return Promise.resolve({ activeClientId: "a", accounts });
      case "chatgpt_plan_select":
        return Promise.resolve({ activeClientId: args?.clientId, accounts });
      case "chatgpt_plan_models":
        return new Promise<ChatGptPlanModel[]>((resolve) =>
          pending.push(resolve),
        );
      default:
        throw new Error(`Unexpected command: ${command}`);
    }
  });
  async function respond(index: number, slug: string) {
    const resolve = pending[index];
    if (!resolve) throw new Error(`No catalog request at index ${index}`);
    resolve([{ slug, displayName: slug }]);
    await Promise.resolve();
  }

  const { refreshAccounts, select } = useChatGptPlanStore.getState();
  await refreshAccounts();
  await respond(0, "initial-a");
  expect(useChatGptPlanStore.getState().models).toEqual([
    { slug: "initial-a", displayName: "initial-a" },
  ]);

  await select("b");
  expect(useChatGptPlanStore.getState()).toMatchObject({
    activeClientId: "b",
    models: [],
    modelsStatus: "loading",
  });

  await select("a");
  await select("b");
  await respond(1, "old-b");
  expect(useChatGptPlanStore.getState()).toMatchObject({
    activeClientId: "b",
    models: [],
    modelsStatus: "loading",
  });

  await respond(3, "current-b");
  await respond(2, "late-a");
  expect(useChatGptPlanStore.getState()).toMatchObject({
    activeClientId: "b",
    models: [{ slug: "current-b", displayName: "current-b" }],
    modelsStatus: "ready",
  });
});
