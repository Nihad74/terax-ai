import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { useEffect } from "react";
import { create } from "zustand";

const CHANGED_EVENT = "terax:chatgpt-plan-changed";
const SIGN_IN_CANCELLED = "ChatGPT sign-in was cancelled.";

export type ChatGptPlanAccount = {
  clientId: string;
  email: string | null;
  label: string;
  connected: boolean;
  planUsageDisabled: boolean;
};

export type ChatGptPlanModel = { slug: string; displayName: string };

type Accounts = {
  activeClientId: string | null;
  accounts: ChatGptPlanAccount[];
};
type Status = "idle" | "loading" | "ready" | "error";
type Operation = "login" | "select" | "logout";
type Notice = { kind: "error" | "warning"; message: string };
type AccountsUpdate = Accounts & {
  accountsStatus: "ready";
  accountsError: null;
};

type ChatGptPlanState = Accounts & {
  accountsStatus: Status;
  accountsError: string | null;
  models: ChatGptPlanModel[];
  modelsStatus: Status;
  modelsError: string | null;
  operation: Operation | null;
  cancelling: boolean;
  notice: Notice | null;
  showWelcome: boolean;
  refreshAccounts: () => Promise<void>;
  retryModels: () => Promise<void>;
  login: (clientId?: string) => Promise<void>;
  cancelLogin: () => Promise<void>;
  select: (clientId: string) => Promise<void>;
  logout: (clientId: string) => Promise<void>;
  dismissWelcome: () => void;
};

const NO_MODELS: ChatGptPlanModel[] = [];

function connectedClientId({ activeClientId, accounts }: Accounts) {
  return accounts.some((a) => a.clientId === activeClientId && a.connected)
    ? activeClientId
    : null;
}

export const useChatGptPlanStore = create<ChatGptPlanState>((set, get) => {
  let accountsRequest = 0;
  let modelsRequest = 0;
  let subscription: Promise<UnlistenFn> | undefined;
  let cancelRequest: Promise<void> | null = null;

  async function loadModels(
    clientId: string | null,
    accounts?: AccountsUpdate,
  ) {
    // Use a request number, not just the client ID. A → B → A can overlap.
    const request = ++modelsRequest;
    set({
      ...accounts,
      models: NO_MODELS,
      modelsStatus: clientId ? "loading" : "idle",
      modelsError: null,
    });
    if (!clientId) return;

    try {
      const models = await invoke<ChatGptPlanModel[]>("chatgpt_plan_models", {
        clientId,
      });
      if (request === modelsRequest) set({ models, modelsStatus: "ready" });
    } catch (error) {
      if (request === modelsRequest) {
        set({ modelsStatus: "error", modelsError: String(error) });
      }
    }
  }

  function applyAccounts(state: Accounts) {
    const fresh: AccountsUpdate = {
      ...state,
      accountsStatus: "ready",
      accountsError: null,
    };
    const clientId = connectedClientId(state);
    if (clientId === connectedClientId(get())) {
      set(fresh);
    } else {
      // Publish the new active account and clear the previous catalog together.
      void loadModels(clientId, fresh);
    }
  }

  async function refreshAccounts() {
    const request = ++accountsRequest;
    if (get().accountsStatus !== "ready") {
      set({ accountsStatus: "loading", accountsError: null });
    }
    try {
      // Register before reading the initial snapshot so events cannot be missed.
      subscription ??= listen(CHANGED_EVENT, () => {
        void refreshAccounts();
      }).catch((error: unknown) => {
        subscription = undefined;
        throw error;
      });
      await subscription;
      if (request !== accountsRequest) return;
      const state = await invoke<Accounts>("chatgpt_plan_accounts");
      if (request === accountsRequest) applyAccounts(state);
    } catch (error) {
      if (request === accountsRequest) {
        set({ accountsStatus: "error", accountsError: String(error) });
      }
    }
  }

  async function changeAccounts(operation: Operation, clientId?: string) {
    if (get().operation) return;
    const previous = get().accounts;
    const request = accountsRequest;
    set({ operation, notice: null });
    try {
      let state: Accounts;
      let notice: Notice | null = null;
      if (operation === "logout") {
        const result = await invoke<{ state: Accounts; revoked: boolean }>(
          "chatgpt_plan_logout",
          { clientId },
        );
        state = result.state;
        if (!result.revoked) {
          notice = {
            kind: "warning",
            message:
              "Signed out in Terax. ChatGPT did not confirm revocation. You can disconnect Terax in ChatGPT settings.",
          };
        }
      } else {
        state = await invoke<Accounts>(
          operation === "login" ? "chatgpt_plan_login" : "chatgpt_plan_select",
          { clientId },
        );
      }
      const overlapped = request !== accountsRequest;
      // An earlier read must not undo the confirmed mutation. If a changed
      // event overlapped it, read again to reconcile concurrent native changes.
      ++accountsRequest;
      applyAccounts(state);
      if (overlapped) void refreshAccounts();
      if (notice) set({ notice });
      if (
        operation === "login" &&
        state.activeClientId &&
        !previous.some(
          (a) => a.clientId === state.activeClientId && !a.planUsageDisabled,
        ) &&
        state.accounts.some(
          (a) => a.clientId === state.activeClientId && a.connected,
        )
      ) {
        set({ showWelcome: true });
      }
    } catch (error) {
      const message = String(error);
      if (operation !== "login" || message !== SIGN_IN_CANCELLED) {
        set({ notice: { kind: "error", message } });
      }
    } finally {
      // A late cancel must not cancel the user's next login attempt.
      if (cancelRequest) await cancelRequest;
      set({ operation: null, cancelling: false });
    }
  }

  return {
    activeClientId: null,
    accounts: [],
    accountsStatus: "idle",
    accountsError: null,
    models: NO_MODELS,
    modelsStatus: "idle",
    modelsError: null,
    operation: null,
    cancelling: false,
    notice: null,
    showWelcome: false,
    refreshAccounts,
    retryModels: async () => {
      const state = get();
      const clientId = connectedClientId(state);
      if (clientId && state.modelsStatus !== "loading") {
        await loadModels(clientId);
      }
    },
    login: (clientId) => changeAccounts("login", clientId),
    cancelLogin: async () => {
      if (get().operation !== "login" || get().cancelling) return;
      set({ cancelling: true, notice: null });
      cancelRequest = invoke<void>("chatgpt_plan_cancel_login").catch(
        (error) => {
          set({
            cancelling: false,
            notice: { kind: "error", message: String(error) },
          });
        },
      );
      await cancelRequest;
      cancelRequest = null;
    },
    select: (clientId) => changeAccounts("select", clientId),
    logout: (clientId) => changeAccounts("logout", clientId),
    dismissWelcome: () => set({ showWelcome: false }),
  };
});

export function useChatGptPlanSync() {
  useEffect(() => {
    // Keep one listener for the life of this window, including tab changes.
    const state = useChatGptPlanStore.getState();
    if (state.accountsStatus === "idle") void state.refreshAccounts();
  }, []);
}
