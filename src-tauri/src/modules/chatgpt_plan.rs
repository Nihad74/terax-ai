//! Native Sign in with ChatGPT. Only account metadata and the model catalog cross IPC.

mod callback;
mod protocol;
mod store;

use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewWindow};
use tokio::sync::oneshot;

use callback::{Authorization, Callback};
use protocol::{Identity, OAuthError, REAUTH, SCOPE_DECLINED};
use store::{Registration, Session, Store, Transaction};

pub(super) use protocol::http_client;
pub use protocol::Model;

const CHANGED: &str = "terax:chatgpt-plan-changed";
const CANCELLED: &str = "ChatGPT sign-in was cancelled.";
const UNKNOWN_ACCOUNT: &str = "This ChatGPT account is not registered in Terax.";
const INACTIVE_ACCOUNT: &str = "The selected ChatGPT account changed. Select the account again.";
const SIGN_IN: &str = "Sign in to this ChatGPT account first.";

#[derive(Default)]
pub struct PlanState {
    pending: Mutex<Option<Pending>>,
}

struct Pending {
    owner: String,
    cancel: Option<oneshot::Sender<()>>,
}

impl PlanState {
    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.pending
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn begin(&self, owner: &str) -> Result<(Attempt<'_>, oneshot::Receiver<()>), &'static str> {
        let mut pending = self.pending();
        if pending.is_some() {
            return Err("A ChatGPT sign-in is already in progress.");
        }
        let (send, receive) = oneshot::channel();
        *pending = Some(Pending {
            owner: owner.to_owned(),
            cancel: Some(send),
        });
        Ok((
            Attempt {
                state: self,
                armed: true,
            },
            receive,
        ))
    }

    pub(crate) fn cancel_login(&self, owner: &str) {
        let cancel = self
            .pending()
            .as_mut()
            .filter(|pending| pending.owner == owner)
            .and_then(|pending| pending.cancel.take());
        if let Some(cancel) = cancel {
            let _ = cancel.send(());
        }
    }
}

struct Attempt<'a> {
    state: &'a PlanState,
    armed: bool,
}

impl Attempt<'_> {
    // Once the store commit starts, cancellation must not race the durable write.
    fn finish(mut self) -> Result<(), &'static str> {
        let was_cancelled = self
            .state
            .pending()
            .take()
            .is_some_and(|pending| pending.cancel.is_none());
        self.armed = false;
        if was_cancelled {
            Err(CANCELLED)
        } else {
            Ok(())
        }
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state.pending().take();
        }
    }
}

fn owner(window: &WebviewWindow) -> Result<(), &'static str> {
    if matches!(window.label(), "main" | "settings") {
        Ok(())
    } else {
        Err("This window cannot manage ChatGPT accounts.")
    }
}

fn notify(app: &AppHandle) {
    let _ = app.emit(CHANGED, ());
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountState {
    active_client_id: Option<String>,
    accounts: Vec<Account>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Account {
    client_id: String,
    email: Option<String>,
    label: String,
    connected: bool,
    plan_usage_disabled: bool,
}

impl From<Store> for AccountState {
    fn from(store: Store) -> Self {
        Self {
            active_client_id: store.active_client_id,
            accounts: store
                .accounts
                .into_iter()
                .map(|record| {
                    let connected = record.session.as_ref().is_some_and(Session::permits_plan);
                    Account {
                        client_id: record.client_id,
                        email: record.email,
                        label: record.label,
                        connected,
                        plan_usage_disabled: record.session.is_some() && !connected,
                    }
                })
                .collect(),
        }
    }
}

#[tauri::command]
pub async fn chatgpt_plan_accounts(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<AccountState, String> {
    owner(&window)?;
    Ok(Transaction::open(&app).await?.store.into())
}

#[tauri::command]
pub fn chatgpt_plan_cancel_login(app: AppHandle, window: WebviewWindow) -> Result<(), String> {
    owner(&window)?;
    app.state::<PlanState>().cancel_login(window.label());
    Ok(())
}

struct LoginRequest {
    host_id: String,
    client_id: Option<String>,
    email: Option<String>,
    hint: Option<String>,
    reconsent: bool,
}

async fn login_request(app: &AppHandle, client_id: Option<String>) -> Result<LoginRequest, String> {
    let mut tx = Transaction::open(app).await?;
    let write = tx.store.host_id.is_none();
    if write {
        tx.store.host_id = Some(store::host_id()?);
    }
    let store = if write { tx.commit().await? } else { tx.store };
    let (email, hint, reconsent) = match &client_id {
        Some(id) => {
            let account = store
                .accounts
                .into_iter()
                .find(|account| &account.client_id == id)
                .ok_or(UNKNOWN_ACCOUNT)?;
            let reconsent = account
                .session
                .as_ref()
                .is_some_and(|session| !session.permits_plan());
            (
                account.email,
                account.session.map(|session| session.id_token),
                reconsent,
            )
        }
        None => (None, None, false),
    };
    Ok(LoginRequest {
        host_id: store
            .host_id
            .expect("initialized before opening the browser"),
        client_id,
        email,
        hint,
        reconsent,
    })
}

struct Authorized {
    client_id: String,
    identity: Identity,
    session: Session,
}

async fn authorize(app: &AppHandle, mut request: LoginRequest) -> Result<Authorized, String> {
    let mut retried = false;
    loop {
        let auth = Authorization::bind().await?;
        let (callback, proof) = auth
            .receive(
                app,
                request.client_id.as_deref(),
                &request.host_id,
                request.email.as_deref(),
                request.hint.as_deref(),
                request.reconsent,
            )
            .await?;
        let (code, client_id) = match callback {
            Callback::Code { code, client_id } => (code, client_id),
            Callback::Denied => return Err(SCOPE_DECLINED.into()),
            Callback::Failed => return Err("OpenAI did not complete ChatGPT sign-in.".into()),
        };
        let reply =
            match protocol::exchange_code(&client_id, &code, &proof.verifier, &proof.redirect_uri)
                .await
            {
                Ok(reply) => reply,
                Err(OAuthError::InvalidCode) if !retried => {
                    request.client_id = Some(client_id);
                    retried = true;
                    continue;
                }
                Err(error) => return Err(error.message().into()),
            };
        let session = Session::from_login(reply, protocol::unix_seconds()?)?;
        let identity = protocol::validate_id(&session.id_token, &client_id, &proof.nonce).await?;
        return Ok(Authorized {
            client_id,
            identity,
            session,
        });
    }
}

fn record_login(store: &mut Store, auth: Authorized) -> Result<bool, String> {
    let Authorized {
        client_id,
        identity,
        session,
    } = auth;
    let enabled = session.permits_plan();
    if let Some(record) = store.account_mut(&client_id) {
        if record.subject != identity.subject {
            return Err("OpenAI returned a different identity for this ChatGPT account.".into());
        }
        record.email = identity.email;
        record.session = Some(session);
    } else {
        let ordinal = store.accounts.len() + 1;
        let name = identity.email.as_deref().unwrap_or("ChatGPT account");
        store.accounts.push(Registration {
            client_id: client_id.clone(),
            subject: identity.subject,
            label: format!("{name} (Terax account {ordinal})"),
            email: identity.email,
            session: Some(session),
        });
    }
    if enabled {
        store.active_client_id = Some(client_id);
    } else if store.active_client_id.as_deref() == Some(client_id.as_str()) {
        store.active_client_id = None;
    }
    Ok(enabled)
}

#[tauri::command]
pub async fn chatgpt_plan_login(
    app: AppHandle,
    window: WebviewWindow,
    client_id: Option<String>,
) -> Result<AccountState, String> {
    owner(&window)?;
    let state = app.state::<PlanState>();
    let (attempt, mut cancel) = state.begin(window.label())?;
    let (mut tx, auth) = tokio::select! {
        biased;
        _ = &mut cancel => return Err(CANCELLED.into()),
        authorized = async {
            let request = login_request(&app, client_id).await?;
            let auth = authorize(&app, request).await?;
            Ok::<_, String>((Transaction::open(&app).await?, auth))
        } => authorized?,
    };
    let enabled = record_login(&mut tx.store, auth)?;
    attempt.finish()?;
    let store = tx.commit().await?;
    notify(&app);
    if !enabled {
        return Err(SCOPE_DECLINED.into());
    }
    Ok(store.into())
}

#[tauri::command]
pub async fn chatgpt_plan_select(
    app: AppHandle,
    window: WebviewWindow,
    client_id: String,
) -> Result<AccountState, String> {
    owner(&window)?;
    let mut tx = Transaction::open(&app).await?;
    let account = tx.store.account(&client_id).ok_or(UNKNOWN_ACCOUNT)?;
    if !account.session.as_ref().ok_or(SIGN_IN)?.permits_plan() {
        return Err(SCOPE_DECLINED.into());
    }
    if tx.store.active_client_id.as_deref() == Some(client_id.as_str()) {
        return Ok(tx.store.into());
    }
    tx.store.active_client_id = Some(client_id);
    let store = tx.commit().await?;
    notify(&app);
    Ok(store.into())
}

#[derive(Serialize)]
pub struct SignOut {
    state: AccountState,
    revoked: bool,
}

#[tauri::command]
pub async fn chatgpt_plan_logout(
    app: AppHandle,
    window: WebviewWindow,
    client_id: String,
) -> Result<SignOut, String> {
    owner(&window)?;
    let mut tx = Transaction::open(&app).await?;
    let account = tx.store.account(&client_id).ok_or(UNKNOWN_ACCOUNT)?;
    if account.session.is_none() {
        return Ok(SignOut {
            state: tx.store.into(),
            revoked: true,
        });
    }
    // Finish clearing locally even if the caller goes away while revocation is in flight.
    tokio::spawn(async move {
        let session = tx
            .store
            .account(&client_id)
            .and_then(|account| account.session.as_ref());
        let revoked = match session.and_then(|session| session.refresh_token.as_deref()) {
            Some(refresh_token) => protocol::revoke(&client_id, refresh_token).await,
            None => true,
        };
        tx.store.clear_session(&client_id);
        let store = tx.commit().await?;
        notify(&app);
        Ok(SignOut {
            state: store.into(),
            revoked,
        })
    })
    .await
    .map_err(|_| "Could not finish signing out of ChatGPT.")?
}

fn active_session<'a>(
    store: &'a mut Store,
    client_id: &str,
) -> Result<&'a mut Session, &'static str> {
    if store.active_client_id.as_deref() != Some(client_id) {
        return Err(INACTIVE_ACCOUNT);
    }
    let session = store
        .account_mut(client_id)
        .and_then(|account| account.session.as_mut())
        .ok_or(SIGN_IN)?;
    if !session.permits_plan() {
        return Err(SCOPE_DECLINED);
    }
    Ok(session)
}

pub(super) async fn access_token(app: &AppHandle, client_id: &str) -> Result<String, String> {
    let mut tx = Transaction::open(app).await?;
    let session = active_session(&mut tx.store, client_id)?;
    let now = protocol::unix_seconds()?;
    if !session.should_refresh(now) {
        if session.expires_at <= now {
            return Err(REAUTH.into());
        }
        return Ok(std::mem::take(&mut session.access_token));
    }
    // A caller can cancel inference while a refresh is in flight. Once OpenAI can rotate
    // the token, finish the refresh and persistence independently of that caller.
    let app = app.clone();
    let client_id = client_id.to_owned();
    tokio::spawn(async move { refresh_active(&app, &client_id, tx).await })
        .await
        .map_err(|_| "Could not finish renewing the ChatGPT session.")?
}

async fn refresh_active(
    app: &AppHandle,
    client_id: &str,
    mut tx: Transaction,
) -> Result<String, String> {
    let session = active_session(&mut tx.store, client_id)?;
    let refresh_token = session.refresh_token.as_deref().ok_or(REAUTH)?;
    match protocol::refresh(client_id, refresh_token).await {
        Ok(reply) => {
            session.replace_after_refresh(reply, protocol::unix_seconds()?)?;
            let enabled = session.permits_plan();
            if !enabled {
                tx.store.active_client_id = None;
            }
            let mut store = tx.commit().await?;
            notify(app);
            if !enabled {
                return Err(SCOPE_DECLINED.into());
            }
            Ok(std::mem::take(
                &mut active_session(&mut store, client_id)?.access_token,
            ))
        }
        Err(OAuthError::Revoked) => {
            tx.store.clear_session(client_id);
            tx.commit().await?;
            notify(app);
            Err(REAUTH.into())
        }
        Err(error) => Err(error.message().into()),
    }
}

#[tauri::command]
pub async fn chatgpt_plan_models(
    app: AppHandle,
    window: WebviewWindow,
    client_id: String,
) -> Result<Vec<Model>, String> {
    owner(&window)?;
    let access_token = access_token(&app, &client_id).await?;
    protocol::models(&access_token).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(client_id: &str, subject: &str, scope: &str) -> Authorized {
        Authorized {
            client_id: client_id.into(),
            identity: Identity {
                subject: subject.into(),
                email: Some("same@example.com".into()),
            },
            session: Session::from_login(
                protocol::TokenReply {
                    access_token: format!("access-{client_id}"),
                    refresh_token: Some("refresh-token".into()),
                    id_token: Some("id-token".into()),
                    token_type: "Bearer".into(),
                    expires_in: 3600,
                    scope: Some(scope.into()),
                },
                100,
            )
            .unwrap(),
        }
    }

    #[test]
    fn account_switches_and_sign_out_keep_distinct_registrations() {
        let mut store = Store::default();
        let scope = protocol::DIRECT_SCOPE;
        record_login(&mut store, login("workspace1", "user", scope)).unwrap();
        record_login(&mut store, login("workspace2", "user", scope)).unwrap();
        assert_ne!(store.accounts[0].label, store.accounts[1].label);
        assert!(active_session(&mut store, "workspace1").is_err());
        assert_eq!(
            active_session(&mut store, "workspace2")
                .unwrap()
                .access_token,
            "access-workspace2"
        );
        let label = store.accounts[1].label.clone();
        store.clear_session("workspace2");
        assert!(store.active_client_id.is_none());
        assert!(store.account("workspace2").unwrap().session.is_none());
        assert!(record_login(&mut store, login("workspace2", "wrong-user", scope)).is_err());
        record_login(&mut store, login("workspace2", "user", scope)).unwrap();
        assert_eq!(store.account("workspace2").unwrap().label, label);
    }

    #[test]
    fn missing_plan_scope_keeps_the_identity_but_not_plan_access() {
        let mut store = Store::default();
        record_login(
            &mut store,
            login("allowed", "first", protocol::DIRECT_SCOPE),
        )
        .unwrap();
        assert!(!record_login(&mut store, login("declined", "second", "openid email")).unwrap());
        assert_eq!(store.active_client_id.as_deref(), Some("allowed"));
        let account = store.account("declined").unwrap();
        assert_eq!(account.subject, "second");
        assert!(!account.session.as_ref().unwrap().permits_plan());
        let state = AccountState::from(store);
        let declined = state
            .accounts
            .iter()
            .find(|account| account.client_id == "declined")
            .unwrap();
        assert!(declined.plan_usage_disabled);
        assert!(!declined.connected);
    }

    #[test]
    fn only_the_owner_can_cancel_and_a_cancelled_result_cannot_commit() {
        let state = PlanState::default();
        let (attempt, mut cancelled) = state.begin("settings").unwrap();
        state.cancel_login("main");
        assert_eq!(
            cancelled.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        state.cancel_login("settings");
        assert_eq!(cancelled.try_recv(), Ok(()));
        assert_eq!(attempt.finish(), Err(CANCELLED));
        let (next, _) = state.begin("main").unwrap();
        assert!(next.finish().is_ok());
    }
}
