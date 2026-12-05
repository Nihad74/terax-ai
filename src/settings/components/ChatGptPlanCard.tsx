import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { CHATGPT_USAGE_URL } from "@/modules/ai/config";
import {
  type ChatGptPlanAccount,
  useChatGptPlanStore,
  useChatGptPlanSync,
} from "@/modules/ai/store/chatGptPlanStore";
import { ArrowUpRight01Icon } from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { useState } from "react";
import { toast } from "sonner";
import { ProviderIcon } from "./ProviderIcon";

function RetryMessage({
  message,
  retry,
}: {
  message: string;
  retry: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <p role="alert" className="text-[12px] text-destructive">
        {message}
      </p>
      <Button type="button" size="xs" variant="outline" onClick={retry}>
        Retry
      </Button>
    </div>
  );
}

function LoadingMessage({ children }: { children: string }) {
  return (
    <p
      role="status"
      className="flex items-center gap-2 text-[12px] text-muted-foreground"
    >
      <Spinner aria-hidden="true" className="size-3" />
      {children}
    </p>
  );
}

export function ChatGptPlanCard() {
  useChatGptPlanSync();
  const plan = useChatGptPlanStore();
  const [signOutAccount, setSignOutAccount] =
    useState<ChatGptPlanAccount | null>(null);
  const ready = plan.accountsStatus === "ready";
  const busy = plan.operation !== null;
  const signOutName = signOutAccount?.label;

  return (
    <section className="flex flex-col gap-3 rounded-lg border border-border/60 bg-card/60 px-3 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-[12.5px] font-medium">
          <ProviderIcon provider="chatgpt-plan" size={15} />
          Use your ChatGPT plan
        </h2>
        <Button asChild size="xs" variant="link">
          <a
            href={CHATGPT_USAGE_URL}
            onClick={(event) => {
              event.preventDefault();
              void openUrl(CHATGPT_USAGE_URL).catch(() => {
                toast.error("Could not open ChatGPT usage settings");
              });
            }}
          >
            Manage usage
            <HugeiconsIcon icon={ArrowUpRight01Icon} data-icon="inline-end" />
          </a>
        </Button>
      </div>
      <p className="text-[12px] text-muted-foreground">
        Eligible Terax AI requests can use your ChatGPT plan. This connection
        does not use a separate OpenAI API key.
      </p>

      {plan.accountsStatus === "error" ? (
        <RetryMessage
          message={`Could not load ChatGPT accounts: ${plan.accountsError}`}
          retry={() => void plan.refreshAccounts()}
        />
      ) : !ready ? (
        <LoadingMessage>Loading ChatGPT accounts…</LoadingMessage>
      ) : plan.accounts.length === 0 ? (
        <p className="text-[12px] text-muted-foreground">
          No ChatGPT accounts connected.
        </p>
      ) : (
        <ul className="divide-y divide-border/60 rounded-md border border-border/60">
          {plan.accounts.map((account) => {
            const name = account.label;
            const active =
              account.connected && account.clientId === plan.activeClientId;
            return (
              <li
                key={account.clientId}
                className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2"
              >
                <div className="min-w-0 text-[12px]">
                  <div className="break-all font-medium">{name}</div>
                  <div className="text-muted-foreground">
                    {active
                      ? "Active account"
                      : account.connected
                        ? "Connected"
                        : account.planUsageDisabled
                          ? "ChatGPT plan usage is disabled"
                          : "Signed out"}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1">
                  {!account.connected ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      aria-label={`Continue with ChatGPT as ${name}`}
                      disabled={busy}
                      onClick={() => void plan.login(account.clientId)}
                    >
                      Continue with ChatGPT
                    </Button>
                  ) : !active ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      aria-label={`Use ChatGPT account ${name}`}
                      disabled={busy}
                      onClick={() => void plan.select(account.clientId)}
                    >
                      Use account
                    </Button>
                  ) : null}
                  {(account.connected || account.planUsageDisabled) && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      aria-label={`Sign out ${name}`}
                      disabled={busy}
                      onClick={() => setSignOutAccount(account)}
                    >
                      Sign out
                    </Button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {plan.modelsStatus === "loading" ? (
        <LoadingMessage>Loading ChatGPT models…</LoadingMessage>
      ) : plan.modelsStatus === "error" ? (
        <RetryMessage
          message={`Could not load ChatGPT models: ${plan.modelsError}`}
          retry={() => void plan.retryModels()}
        />
      ) : plan.modelsStatus === "ready" ? (
        <p className="text-[12px] text-muted-foreground">
          {plan.models.length === 0
            ? "No models are available for this ChatGPT account."
            : "Select a ChatGPT model under Defaults → Chat model to use your plan."}
        </p>
      ) : null}

      {plan.notice && (
        <p
          role="alert"
          className={
            plan.notice.kind === "error"
              ? "text-[12px] text-destructive"
              : "text-[12px] text-muted-foreground"
          }
        >
          {plan.notice.message}
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {plan.operation === "login" ? (
          <>
            <LoadingMessage>
              {plan.cancelling
                ? "Cancelling sign-in…"
                : "Complete sign-in in your browser."}
            </LoadingMessage>
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={plan.cancelling}
              onClick={() => void plan.cancelLogin()}
            >
              Cancel sign-in
            </Button>
          </>
        ) : (
          <Button
            type="button"
            size="sm"
            disabled={!ready || busy}
            aria-label={
              plan.accounts.length > 0
                ? "Continue with ChatGPT to add an account"
                : undefined
            }
            onClick={() => void plan.login()}
          >
            Continue with ChatGPT
          </Button>
        )}
        {plan.operation === "select" || plan.operation === "logout" ? (
          <LoadingMessage>
            {plan.operation === "select"
              ? "Switching account…"
              : "Signing out…"}
          </LoadingMessage>
        ) : null}
      </div>

      <AlertDialog
        open={signOutAccount !== null}
        onOpenChange={(open) => {
          if (!open) setSignOutAccount(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Sign out of ChatGPT?</AlertDialogTitle>
            <AlertDialogDescription>
              Terax will disconnect {signOutName ?? "this account"} and try to
              revoke its ChatGPT session. You can connect this account again
              later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (signOutAccount) void plan.logout(signOutAccount.clientId);
              }}
            >
              Sign out
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog
        open={plan.showWelcome}
        onOpenChange={(open) => {
          if (!open) plan.dismissWelcome();
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>You’re using your ChatGPT plan</DialogTitle>
            <DialogDescription>
              Requests to eligible ChatGPT models use your ChatGPT plan. You can
              manage usage in your ChatGPT settings.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" onClick={plan.dismissWelcome}>
              Got it
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  );
}
