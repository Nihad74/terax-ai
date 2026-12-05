use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};
use tokio::time::{sleep, timeout};

use super::callback::random;
use super::protocol::{TokenReply, DIRECT_SCOPE};

const DIRECTORY: &str = "chatgpt-plan";
// The native AI tools and asset grants reject `credentials.*` paths. Temporary files use the same prefix.
const STORE_FILE: &str = "credentials.chatgpt-plan";
const LOCK_FILE: &str = "credentials.chatgpt-plan.lock";
const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;
const STORAGE: &str = "Could not access the protected ChatGPT account store.";
const INVALID_TOKENS: &str = "OpenAI returned an invalid ChatGPT token set.";
const REFRESH_MARGIN: u64 = 90;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Store {
    pub host_id: Option<String>,
    pub active_client_id: Option<String>,
    pub accounts: Vec<Registration>,
}

impl Store {
    pub fn account(&self, id: &str) -> Option<&Registration> {
        self.accounts.iter().find(|account| account.client_id == id)
    }

    pub fn account_mut(&mut self, id: &str) -> Option<&mut Registration> {
        self.accounts
            .iter_mut()
            .find(|account| account.client_id == id)
    }

    pub fn clear_session(&mut self, client_id: &str) {
        if let Some(account) = self.account_mut(client_id) {
            account.session = None;
        }
        if self.active_client_id.as_deref() == Some(client_id) {
            self.active_client_id = None;
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Registration {
    pub client_id: String,
    pub subject: String,
    pub email: Option<String>,
    pub label: String,
    pub session: Option<Session>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Session {
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: u64,
    scopes: Vec<String>,
}

impl Session {
    pub fn from_login(reply: TokenReply, now: u64) -> Result<Self, &'static str> {
        let expires_at = validate_bearer(&reply, now)?;
        let scopes = reply.scope.as_deref().map(parse_scope).unwrap_or_default();
        let refresh_token = reply.refresh_token.filter(|s| !s.is_empty());
        if refresh_token.is_none() && scopes.iter().any(|scope| scope == "offline_access") {
            return Err(INVALID_TOKENS);
        }
        Ok(Self {
            id_token: reply.id_token.ok_or(INVALID_TOKENS)?,
            access_token: reply.access_token,
            refresh_token,
            expires_at,
            scopes,
        })
    }

    pub fn replace_after_refresh(
        &mut self,
        reply: TokenReply,
        now: u64,
    ) -> Result<(), &'static str> {
        let expires_at = validate_bearer(&reply, now)?;
        let refresh_token = reply
            .refresh_token
            .filter(|s| !s.is_empty())
            .ok_or(INVALID_TOKENS)?;
        // Refresh can omit scope when it is unchanged. Keep only the original, verified ID token as the login hint.
        if let Some(scope) = &reply.scope {
            self.scopes = parse_scope(scope);
        }
        self.access_token = reply.access_token;
        self.refresh_token = Some(refresh_token);
        self.expires_at = expires_at;
        Ok(())
    }

    pub fn permits_plan(&self) -> bool {
        self.scopes.iter().any(|scope| scope == DIRECT_SCOPE)
    }

    pub fn should_refresh(&self, now: u64) -> bool {
        self.refresh_token.is_some() && self.expires_at.saturating_sub(now) <= REFRESH_MARGIN
    }
}

fn parse_scope(value: &str) -> Vec<String> {
    value.split_ascii_whitespace().map(str::to_owned).collect()
}

fn validate_bearer(reply: &TokenReply, now: u64) -> Result<u64, &'static str> {
    if !reply.token_type.eq_ignore_ascii_case("bearer")
        || reply.access_token.is_empty()
        || !reply.access_token.bytes().all(|c| c.is_ascii_graphic())
        || reply.expires_in == 0
    {
        return Err(INVALID_TOKENS);
    }
    now.checked_add(reply.expires_in).ok_or(INVALID_TOKENS)
}

pub(super) fn host_id() -> Result<String, String> {
    let id = uuid::Builder::from_random_bytes(random::<16>()?).into_uuid();
    Ok(format!("urn:uuid:{id}"))
}

pub(super) struct Transaction {
    // The lock file is never replaced. Each transaction reads after acquiring it so another
    // Terax process cannot refresh or overwrite the same rotating token from a stale snapshot.
    _lock: File,
    directory: PathBuf,
    pub store: Store,
}

impl Transaction {
    pub async fn open(app: &AppHandle) -> Result<Self, String> {
        let directory = app
            .path()
            .app_local_data_dir()
            .map_err(|_| STORAGE)?
            .join(DIRECTORY);
        Self::open_at(directory).await
    }

    async fn open_at(directory: PathBuf) -> Result<Self, String> {
        let (directory, lock) = super::super::fs::blocking(move || {
            let lock = open_lock(&directory).map_err(|_| STORAGE.to_owned())?;
            Ok((directory, lock))
        })
        .await?;
        timeout(Duration::from_secs(55), async {
            loop {
                match lock.try_lock() {
                    Ok(()) => return Ok(()),
                    Err(TryLockError::WouldBlock) => sleep(Duration::from_millis(75)).await,
                    Err(TryLockError::Error(_)) => return Err(STORAGE),
                }
            }
        })
        .await
        .map_err(|_| "The ChatGPT account store is busy. Try again.")??;
        super::super::fs::blocking(move || {
            let store = read(&directory).map_err(|_| STORAGE.to_owned())?;
            Ok(Self {
                _lock: lock,
                directory,
                store,
            })
        })
        .await
    }

    pub async fn commit(self) -> Result<Store, String> {
        super::super::fs::blocking(move || {
            let Self {
                _lock: lock,
                directory,
                store,
            } = self;
            write(&directory, &store).map_err(|_| STORAGE.to_owned())?;
            drop(lock);
            Ok(store)
        })
        .await
    }
}

fn open_lock(directory: &Path) -> io::Result<File> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    // Create only the protected leaf with restrictive permissions.
    fs::create_dir_all(directory.parent().ok_or_else(unsafe_path)?)?;
    if let Err(error) = builder.create(directory) {
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || !protected(&metadata) {
        return Err(unsafe_path());
    }
    let lock = safe_options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(LOCK_FILE))?;
    check_file(&lock)?;
    Ok(lock)
}

fn read(directory: &Path) -> io::Result<Store> {
    let file = match safe_options().read(true).open(directory.join(STORE_FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Store::default()),
        Err(error) => return Err(error),
    };
    check_file(&file)?;
    let mut data = Vec::new();
    file.take(MAX_STORE_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_STORE_BYTES {
        return Err(unsafe_path());
    }
    serde_json::from_slice(&transform(data, false)?).map_err(io::Error::other)
}

fn write(directory: &Path, store: &Store) -> io::Result<()> {
    let data = transform(serde_json::to_vec(store)?, true)?;
    if data.len() as u64 > MAX_STORE_BYTES {
        return Err(unsafe_path());
    }
    let mut tmp = tempfile::Builder::new()
        .prefix("credentials.chatgpt-plan.")
        .tempfile_in(directory)?;
    tmp.write_all(&data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(directory.join(STORE_FILE))
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn check_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || !protected(&metadata) {
        return Err(unsafe_path());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(unsafe_path());
        }
    }
    Ok(())
}

fn unsafe_path() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, STORAGE)
}

fn safe_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
}

#[cfg(unix)]
fn protected(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no inputs or side effects.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
}

#[cfg(windows)]
fn protected(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

#[cfg(unix)]
fn transform(bytes: Vec<u8>, _encrypt: bool) -> io::Result<Vec<u8>> {
    Ok(bytes)
}

#[cfg(windows)]
fn transform(mut bytes: Vec<u8>, encrypt: bool) -> io::Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).map_err(|_| unsafe_path())?,
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: the input lives through the call. On success DPAPI allocates the output with LocalAlloc.
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.pbData.is_null() {
        return Err(unsafe_path());
    }
    // SAFETY: DPAPI returned cbData initialized bytes. Copy them, then release the returned allocation.
    let out = unsafe {
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        result
    };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(access: &str, refresh: Option<&str>, scope: Option<&str>) -> TokenReply {
        TokenReply {
            access_token: access.into(),
            refresh_token: refresh.map(str::to_owned),
            id_token: Some("validated-id".into()),
            token_type: "Bearer".into(),
            expires_in: 3600,
            scope: scope.map(str::to_owned),
        }
    }

    #[test]
    fn rotation_requires_a_complete_token_set_and_respects_scope_changes() {
        let mut session =
            Session::from_login(reply("initial", Some("refresh-1"), Some(DIRECT_SCOPE)), 100)
                .unwrap();
        assert!(!session.should_refresh(3609));
        assert!(session.should_refresh(3610));
        assert!(session
            .replace_after_refresh(reply("bad", None, Some("")), 3610)
            .is_err());
        assert_eq!(session.access_token, "initial");
        assert_eq!(session.refresh_token.as_deref(), Some("refresh-1"));
        assert!(session.permits_plan());
        session
            .replace_after_refresh(reply("second", Some("refresh-2"), None), 3610)
            .unwrap();
        assert_eq!(session.refresh_token.as_deref(), Some("refresh-2"));
        assert!(session.permits_plan());
        session
            .replace_after_refresh(reply("third", Some("refresh-3"), Some("openid")), 7150)
            .unwrap();
        assert!(!session.permits_plan());
    }

    #[test]
    fn workspace_reads_refuse_the_store_and_temporary_files() {
        let registry = crate::modules::workspace::WorkspaceRegistry::default();
        for name in [STORE_FILE, LOCK_FILE, "credentials.chatgpt-plan.XXXXXX"] {
            let path = Path::new("/workspace").join(name);
            let result = crate::modules::fs::ai::read_file(&registry, &path, 1024);
            assert!(matches!(result, Err(error) if error == "refused sensitive AI file"));
        }
    }

    #[tokio::test]
    async fn store_lock_serializes_independent_handles_and_persists_host_id() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(DIRECTORY);
        let mut tx = Transaction::open_at(path.clone()).await.unwrap();
        let second = open_lock(&path).unwrap();
        assert!(matches!(second.try_lock(), Err(TryLockError::WouldBlock)));
        let host_id = host_id().unwrap();
        tx.store.host_id = Some(host_id.clone());
        tx.commit().await.unwrap();
        drop(second);
        let next = Transaction::open_at(path.clone()).await.unwrap();
        assert_eq!(next.store.host_id.as_deref(), Some(host_id.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(path.join(STORE_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}
