import { create } from "zustand";
import { chatGptPlanSlug, isChatGptPlanModelId } from "../config";
import { useChatGptPlanStore } from "./chatGptPlanStore";

export const useChatGptPlanLimits = create<{
  limited: ReadonlySet<string>;
  setLimited: (clientId: string, limited: boolean) => void;
}>((set) => ({
  limited: new Set(),
  setLimited: (clientId, limited) =>
    set((state) => {
      if (state.limited.has(clientId) === limited) return state;
      const next = new Set(state.limited);
      if (limited) next.add(clientId);
      else next.delete(clientId);
      return { limited: next };
    }),
}));

export function chatGptPlanClientForModel(
  modelId: string,
  state = useChatGptPlanStore.getState(),
): string | null {
  if (!isChatGptPlanModelId(modelId)) return null;
  const { activeClientId, models } = state;
  const slug = chatGptPlanSlug(modelId);
  return activeClientId && models.some((model) => model.slug === slug)
    ? activeClientId
    : null;
}
