use std::net::Ipv4Addr;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::digest::{digest, SHA256};
use subtle::ConstantTimeEq;
use tauri::AppHandle;
use tauri_plugin_opener::OpenerExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use url::{form_urlencoded, Url};

use super::protocol::{AUTHORIZE, DYNAMIC_CLIENT, RESOURCE, SCOPES};

const PATH: &str = "/auth/callback";
const MAX_HEADERS: usize = 16 * 1024;
const PEER_TIMEOUT: Duration = Duration::from_secs(3);
const BROWSER_TIMEOUT: Duration = Duration::from_secs(300);
const CALLBACK_ERROR: &str = "Could not receive the ChatGPT sign-in response.";

pub(super) enum Callback {
    Code { code: String, client_id: String },
    Denied,
    Failed,
}

pub(super) struct Authorization {
    listener: TcpListener,
    authority: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    verifier: String,
}

pub(super) struct Proof {
    pub redirect_uri: String,
    pub nonce: String,
    pub verifier: String,
}

pub(super) fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| "Could not generate secure random data.")?;
    Ok(bytes)
}

impl Authorization {
    pub async fn bind() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| "Could not start the local ChatGPT sign-in listener.")?;
        let authority = listener
            .local_addr()
            .map_err(|_| CALLBACK_ERROR)?
            .to_string();
        Ok(Self {
            redirect_uri: format!("http://{authority}{PATH}"),
            authority,
            listener,
            state: URL_SAFE_NO_PAD.encode(random::<32>()?),
            nonce: URL_SAFE_NO_PAD.encode(random::<32>()?),
            verifier: URL_SAFE_NO_PAD.encode(random::<32>()?),
        })
    }

    pub async fn receive(
        self,
        app: &AppHandle,
        client_id: Option<&str>,
        host_id: &str,
        email: Option<&str>,
        id_token: Option<&str>,
        reconsent: bool,
    ) -> Result<(Callback, Proof), String> {
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, self.verifier.as_bytes()));
        let mut url = Url::parse(AUTHORIZE).expect("fixed OpenAI authorization URL");
        {
            let mut query = url.query_pairs_mut();
            query.extend_pairs([
                ("client_id", client_id.unwrap_or(DYNAMIC_CLIENT)),
                ("ext_agent_host_id", host_id),
                ("response_type", "code"),
                ("redirect_uri", &self.redirect_uri),
                ("scope", SCOPES),
                ("resource", RESOURCE),
                ("state", &self.state),
                ("nonce", &self.nonce),
                ("code_challenge_method", "S256"),
                ("code_challenge", &challenge),
            ]);
            if client_id.is_none() {
                query.append_pair("agent_name_hint", "Terax");
            } else {
                if let Some(email) = email {
                    query.append_pair("login_hint", email);
                }
                if let Some(token) = id_token {
                    query.append_pair("id_token_hint", token);
                }
                if reconsent {
                    query.append_pair("prompt", "consent");
                }
            }
        }
        app.opener()
            .open_url(String::from(url), None::<&str>)
            .map_err(|_| "Could not open the browser for ChatGPT sign-in.")?;
        let callback = timeout(BROWSER_TIMEOUT, self.accept(client_id))
            .await
            .map_err(|_| "ChatGPT sign-in timed out. Start sign-in again.")??;
        Ok((
            callback,
            Proof {
                redirect_uri: self.redirect_uri,
                nonce: self.nonce,
                verifier: self.verifier,
            },
        ))
    }

    async fn accept(&self, client_id: Option<&str>) -> Result<Callback, String> {
        loop {
            let (mut stream, _) = self.listener.accept().await.map_err(|_| CALLBACK_ERROR)?;
            let callback = timeout(PEER_TIMEOUT, read_headers(&mut stream))
                .await
                .ok()
                .flatten()
                .and_then(|headers| parse(&headers, &self.authority, &self.state, client_id));
            let (status, body) = if callback.is_some() {
                (
                    "200 OK",
                    "Response received. Return to Terax to finish signing in.",
                )
            } else {
                (
                    "400 Bad Request",
                    "This request did not match the pending Terax sign-in.",
                )
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = timeout(PEER_TIMEOUT, stream.write_all(response.as_bytes())).await;
            if let Some(callback) = callback {
                return Ok(callback);
            }
        }
    }
}

async fn read_headers(stream: &mut TcpStream) -> Option<String> {
    let mut headers = Vec::new();
    let mut buf = [0; 1024];
    while headers.len() < MAX_HEADERS {
        let before = headers.len();
        let len = buf.len().min(MAX_HEADERS - before);
        let n = stream.read(&mut buf[..len]).await.ok()?;
        if n == 0 {
            return None;
        }
        headers.extend_from_slice(&buf[..n]);
        if let Some(end) = memchr::memmem::find(&headers[before.saturating_sub(3)..], b"\r\n\r\n") {
            if before.saturating_sub(3) + end + 4 != headers.len() {
                return None;
            }
            return String::from_utf8(headers).ok();
        }
    }
    None
}

fn parse(
    request: &str,
    authority: &str,
    expected_state: &str,
    expected_client: Option<&str>,
) -> Option<Callback> {
    let mut lines = request.strip_suffix("\r\n\r\n")?.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let target = parts.next()?;
    if !matches!(parts.next()?, "HTTP/1.1" | "HTTP/1.0") || parts.next().is_some() {
        return None;
    }
    let mut host = None;
    let mut content_length = None;
    for header in lines {
        let (name, value) = header.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
            || value.bytes().any(|c| c < b' ' && c != b'\t' || c == 127)
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") && host.replace(value).is_some()
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
                && (value != "0" || content_length.replace(value).is_some())
        {
            return None;
        }
    }
    if host != Some(authority) || !target.bytes().all(|c| c.is_ascii_graphic() && c != b'#') {
        return None;
    }
    let (path, query) = target.split_once('?')?;
    if path != PATH {
        return None;
    }
    let mut state = None;
    let mut code = None;
    let mut client = None;
    let mut error = None;
    // Reject malformed escapes instead of accepting the lossy form decoder's result.
    if !query.split('%').skip(1).all(|part| {
        part.as_bytes()
            .get(..2)
            .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
    }) {
        return None;
    }
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        let field = match name.as_ref() {
            "state" => &mut state,
            "code" => &mut code,
            "client_id" => &mut client,
            "error" => &mut error,
            _ => continue,
        };
        if !value.bytes().all(|c| c.is_ascii_graphic())
            || value.is_empty()
            || field.replace(value).is_some()
        {
            return None;
        }
    }
    if !bool::from(state?.as_bytes().ct_eq(expected_state.as_bytes())) {
        return None;
    }
    if let Some(id) = client.as_deref() {
        if id == DYNAMIC_CLIENT || expected_client.is_some_and(|expected| id != expected) {
            return None;
        }
    }
    if let Some(error) = error {
        if code.is_some() {
            return None;
        }
        return Some(if error == "access_denied" {
            Callback::Denied
        } else {
            Callback::Failed
        });
    }
    let client_id = match (expected_client, client) {
        (Some(id), _) => id.to_owned(),
        (_, Some(id)) => id.into_owned(),
        _ => return None,
    };
    Some(Callback::Code {
        code: code?.into_owned(),
        client_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "127.0.0.1:4567";

    fn callback(target: &str, expected_client: Option<&str>) -> Option<Callback> {
        parse(
            &format!("GET {target} HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
            HOST,
            "bound",
            expected_client,
        )
    }

    #[test]
    fn ignores_replayed_or_ambiguous_callback_requests() {
        for path in [
            "/callback?state=bound&code=ok",
            "http://127.0.0.1:4567/auth/callback?state=bound&code=ok",
            "/auth/callback?state=bound&st%61te=bound&code=ok",
            "/auth/callback?state=other&error=access_denied",
            "/auth/callback?state=bound&error=access_denied&code=ok",
            "/auth/callback?state=bound&code=%zz",
            "/auth/callback?state=bound&code=%ff",
            "/auth/callback?state=bound&code=ok&client_id=oaiapp_other",
        ] {
            assert!(callback(path, Some("oaiapp_saved")).is_none(), "{path}");
        }
        for headers in [
            "Host: localhost:4567",
            "Host: 127.0.0.1:4567\r\nHost: 127.0.0.1:4567",
        ] {
            assert!(parse(
                &format!("GET /auth/callback?state=bound&code=ok HTTP/1.1\r\n{headers}\r\n\r\n"),
                HOST,
                "bound",
                Some("oaiapp_saved")
            )
            .is_none());
        }
    }

    #[test]
    fn uses_only_the_issued_registration() {
        let path = "/auth/callback?state=bound&code=ok";
        assert!(callback(path, None).is_none());
        assert!(callback(&format!("{path}&client_id={DYNAMIC_CLIENT}"), None).is_none());
        assert!(
            matches!(callback(path, Some("oaiapp_saved")), Some(Callback::Code { client_id, .. }) if client_id == "oaiapp_saved")
        );
        assert!(
            matches!(callback(&format!("{path}&client_id=oaiapp_new"), None), Some(Callback::Code { client_id, .. }) if client_id == "oaiapp_new")
        );
        assert!(matches!(
            callback("/auth/callback?state=bound&error=access_denied", None),
            Some(Callback::Denied)
        ));
    }
}
