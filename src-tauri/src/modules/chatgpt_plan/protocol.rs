use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use reqwest::{Client, Response, StatusCode};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use subtle::ConstantTimeEq;
use url::form_urlencoded;

pub(super) const RESOURCE: &str = "https://api.openai.com/v1";
const ISSUER: &str = "https://auth.openai.com";
pub(super) const AUTHORIZE: &str = "https://auth.openai.com/api/accounts/authorize";
const TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
const DISCOVERY: &str = "https://auth.openai.com/.well-known/openid-configuration";
const REVOKE: &str = "https://auth.openai.com/api/accounts/oauth/revoke";
const JWKS: &str = "https://auth.openai.com/.well-known/jwks.json";
const MODELS: &str = "https://api.openai.com/v1/models";
pub(super) const DYNAMIC_CLIENT: &str = "dynamic_agent_client";
pub(super) const DIRECT_SCOPE: &str = "chatgpt.tokens.use.direct";
pub(super) const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
pub(super) const SCOPE_DECLINED: &str =
    "ChatGPT plan use is not enabled. Authorize plan use or choose a different provider.";
pub(super) const REAUTH: &str = "The ChatGPT session is no longer valid. Sign in again.";
const NETWORK: &str = "Could not reach OpenAI. Check the network and try again.";
const INVALID_ID: &str = "Could not validate the ChatGPT account identity.";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_OAUTH_BODY: usize = 128 * 1024;

pub(in crate::modules) fn http_client() -> Result<&'static Client, String> {
    static CLIENT: LazyLock<Result<Client, &'static str>> = LazyLock::new(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(90))
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| "Could not start the ChatGPT network client.")
    });
    CLIENT.as_ref().map_err(|error| (*error).to_owned())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OAuthError {
    Temporary,
    InvalidCode,
    Revoked,
    InvalidClient,
    InvalidReply,
}

impl OAuthError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Temporary => NETWORK,
            Self::InvalidCode => "OpenAI rejected the ChatGPT sign-in code. Start sign-in again.",
            Self::Revoked => REAUTH,
            Self::InvalidClient => "OpenAI rejected this ChatGPT client registration.",
            Self::InvalidReply => "OpenAI returned an invalid ChatGPT sign-in response.",
        }
    }
}

#[derive(Deserialize)]
pub(super) struct TokenReply {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: Option<String>,
}

#[derive(Deserialize)]
struct ErrorReply {
    error: String,
}

#[derive(Clone, Copy)]
enum Grant {
    AuthorizationCode,
    RefreshToken,
}

impl Grant {
    fn error(self, code: &str) -> OAuthError {
        match (self, code) {
            (Self::AuthorizationCode, "invalid_grant") => OAuthError::InvalidCode,
            (
                Self::RefreshToken,
                "invalid_grant"
                | "invalid_refresh_token"
                | "token_expired"
                | "refresh_token_expired"
                | "refresh_token_invalidated"
                | "refresh_token_reused",
            ) => OAuthError::Revoked,
            (_, "invalid_client") => OAuthError::InvalidClient,
            (_, "temporarily_unavailable" | "server_error") => OAuthError::Temporary,
            _ => OAuthError::InvalidReply,
        }
    }
}

pub(super) fn unix_seconds() -> Result<u64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Check the system clock before using ChatGPT.")?
        .as_secs())
}

fn form_post(
    client: &Client,
    url: &'static str,
    pairs: &[(&str, &str)],
) -> reqwest::RequestBuilder {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    client
        .post(url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .timeout(REQUEST_TIMEOUT)
        .body(body)
}

async fn read_json<T: DeserializeOwned>(
    mut response: Response,
    limit: usize,
) -> Result<T, OAuthError> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(OAuthError::InvalidReply);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| OAuthError::Temporary)? {
        if chunk.len() > limit - bytes.len() {
            return Err(OAuthError::InvalidReply);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| OAuthError::InvalidReply)
}

async fn token(grant: Grant, pairs: &[(&str, &str)]) -> Result<TokenReply, OAuthError> {
    let client = http_client().map_err(|_| OAuthError::Temporary)?;
    let response = form_post(client, TOKEN, pairs)
        .send()
        .await
        .map_err(|_| OAuthError::Temporary)?;
    let status = response.status();
    if status == StatusCode::OK {
        return read_json(response, MAX_OAUTH_BODY).await;
    }
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        return Err(OAuthError::Temporary);
    }
    if status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED {
        let reply: ErrorReply = read_json(response, MAX_OAUTH_BODY).await?;
        return Err(grant.error(&reply.error));
    }
    Err(OAuthError::InvalidReply)
}

pub(super) async fn exchange_code(
    client_id: &str,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<TokenReply, OAuthError> {
    token(
        Grant::AuthorizationCode,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", redirect_uri),
            ("resource", RESOURCE),
        ],
    )
    .await
}

pub(super) async fn refresh(
    client_id: &str,
    refresh_token: &str,
) -> Result<TokenReply, OAuthError> {
    token(
        Grant::RefreshToken,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh_token),
            ("resource", RESOURCE),
        ],
    )
    .await
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    revocation_endpoint: String,
}

pub(super) async fn revoke(client_id: &str, refresh_token: &str) -> bool {
    let Ok(client) = http_client() else {
        return false;
    };
    for attempt in 0..2 {
        if attempt != 0 {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let discovery = match client.get(DISCOVERY).timeout(REQUEST_TIMEOUT).send().await {
            Ok(response) if response.status() == StatusCode::OK => {
                read_json::<Discovery>(response, MAX_OAUTH_BODY).await
            }
            Ok(response) if !response.status().is_server_error() => return false,
            _ => continue,
        };
        // Never send the token to a URL controlled by a discovery response.
        match discovery {
            Ok(discovery)
                if discovery.issuer == ISSUER && discovery.revocation_endpoint == REVOKE => {}
            Err(OAuthError::Temporary) => continue,
            _ => return false,
        }
        match form_post(
            client,
            REVOKE,
            &[
                ("client_id", client_id),
                ("token", refresh_token),
                ("token_type_hint", "refresh_token"),
            ],
        )
        .send()
        .await
        {
            Ok(response) if response.status() == StatusCode::OK => return true,
            Ok(response) if !response.status().is_server_error() => return false,
            _ => continue,
        }
    }
    false
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
    crit: Option<serde_json::Value>,
    b64: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn matches(&self, client_id: &str) -> bool {
        match self {
            Self::One(aud) => aud == client_id,
            Self::Many(aud) => aud.len() == 1 && aud[0] == client_id,
        }
    }
}

#[derive(Deserialize)]
struct IdClaims {
    iss: String,
    aud: Audience,
    azp: Option<String>,
    sub: String,
    exp: u64,
    nbf: Option<u64>,
    iat: Option<u64>,
    nonce: String,
    email: Option<String>,
}

pub(super) struct Identity {
    pub subject: String,
    pub email: Option<String>,
}

impl IdClaims {
    fn validate(self, client_id: &str, nonce: &str, now: u64) -> Result<Identity, &'static str> {
        if self.iss != ISSUER
            || !self.aud.matches(client_id)
            || self.azp.as_deref().is_some_and(|party| party != client_id)
            || self.exp <= now
            || self.nbf.is_some_and(|nbf| nbf > now)
            || self.iat.is_some_and(|iat| iat > now.saturating_add(60))
            || self.sub.is_empty()
            || !bool::from(self.nonce.as_bytes().ct_eq(nonce.as_bytes()))
        {
            return Err(INVALID_ID);
        }
        Ok(Identity {
            subject: self.sub,
            email: self.email.filter(|email| !email.is_empty()),
        })
    }
}

struct SignedIdToken<'a> {
    input: &'a str,
    payload: &'a str,
    signature: &'a str,
    header: JwtHeader,
}

impl<'a> SignedIdToken<'a> {
    fn parse(token: &'a str) -> Result<Self, &'static str> {
        let (input, signature) = token.rsplit_once('.').ok_or(INVALID_ID)?;
        let (header, payload) = input.split_once('.').ok_or(INVALID_ID)?;
        if payload.contains('.') || payload.is_empty() || signature.is_empty() {
            return Err(INVALID_ID);
        }
        let header: JwtHeader = decode_json(header)?;
        if header.alg != "RS256"
            || header.kid.is_empty()
            || header.crit.is_some()
            || header.b64.is_some()
        {
            return Err(INVALID_ID);
        }
        Ok(Self {
            input,
            payload,
            signature,
            header,
        })
    }

    fn verify(
        self,
        keys: Jwks,
        client_id: &str,
        nonce: &str,
        now: u64,
    ) -> Result<Identity, &'static str> {
        let mut matches = keys
            .keys
            .into_iter()
            .filter(|key| key.kid.as_deref() == Some(self.header.kid.as_str()));
        let key = matches.next().ok_or(INVALID_ID)?;
        if matches.next().is_some()
            || key.kty != "RSA"
            || key.alg.as_deref().is_some_and(|alg| alg != "RS256")
            || key.use_.as_deref().is_some_and(|usage| usage != "sig")
            || key
                .key_ops
                .as_ref()
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return Err(INVALID_ID);
        }
        RsaPublicKeyComponents {
            n: decode(key.n.as_deref().ok_or(INVALID_ID)?)?,
            e: decode(key.e.as_deref().ok_or(INVALID_ID)?)?,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            self.input.as_bytes(),
            &decode(self.signature)?,
        )
        .map_err(|_| INVALID_ID)?;
        decode_json::<IdClaims>(self.payload)?.validate(client_id, nonce, now)
    }
}

fn decode(value: &str) -> Result<Vec<u8>, &'static str> {
    URL_SAFE_NO_PAD.decode(value).map_err(|_| INVALID_ID)
}

fn decode_json<T: DeserializeOwned>(value: &str) -> Result<T, &'static str> {
    serde_json::from_slice(&decode(value)?).map_err(|_| INVALID_ID)
}

pub(super) async fn validate_id(
    id_token: &str,
    client_id: &str,
    nonce: &str,
) -> Result<Identity, String> {
    let jwt = SignedIdToken::parse(id_token)?;
    let response = http_client()?
        .get(JWKS)
        .timeout(REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|_| NETWORK)?;
    if !response.status().is_success() {
        return Err(if response.status().is_server_error() {
            NETWORK
        } else {
            INVALID_ID
        }
        .into());
    }
    let keys = read_json(response, MAX_OAUTH_BODY).await.map_err(|error| {
        if error == OAuthError::Temporary {
            NETWORK
        } else {
            INVALID_ID
        }
    })?;
    Ok(jwt.verify(keys, client_id, nonce, unix_seconds()?)?)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct Model {
    slug: String,
    display_name: String,
}

#[derive(Deserialize)]
struct CatalogModel {
    #[serde(flatten)]
    model: Model,
    visibility: String,
}

#[derive(Deserialize)]
struct Catalog {
    models: Vec<CatalogModel>,
}

pub(super) async fn models(access_token: &str) -> Result<Vec<Model>, String> {
    let response = http_client()?
        .get(MODELS)
        .bearer_auth(access_token)
        .timeout(REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|_| NETWORK)?;
    if !response.status().is_success() {
        return Err(match response.status() {
            StatusCode::UNAUTHORIZED => {
                "OpenAI did not accept the ChatGPT session. Sign in again.".into()
            }
            StatusCode::FORBIDDEN => {
                "OpenAI did not permit model access for this ChatGPT account.".into()
            }
            status => format!(
                "OpenAI could not list ChatGPT models (HTTP {}).",
                status.as_u16()
            ),
        });
    }
    let catalog: Catalog = read_json(response, 1024 * 1024).await.map_err(|error| {
        if error == OAuthError::Temporary {
            NETWORK
        } else {
            "OpenAI returned an invalid ChatGPT model catalog."
        }
    })?;
    Ok(catalog
        .models
        .into_iter()
        .filter_map(|entry| (entry.visibility == "list").then_some(entry.model))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_refresh_errors_are_separate_from_transient_and_sign_in_errors() {
        assert!(Grant::RefreshToken.error("invalid_grant") == OAuthError::Revoked);
        assert!(Grant::RefreshToken.error("refresh_token_reused") == OAuthError::Revoked);
        assert!(Grant::RefreshToken.error("server_error") == OAuthError::Temporary);
        assert!(Grant::RefreshToken.error("invalid_client") == OAuthError::InvalidClient);
        assert!(Grant::AuthorizationCode.error("invalid_grant") == OAuthError::InvalidCode);
    }

    #[test]
    fn algorithm_substitution_is_rejected_before_fetching_keys() {
        for alg in ["none", "HS256", "PS256"] {
            let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{alg}","kid":"key"}}"#));
            assert!(SignedIdToken::parse(&format!("{header}.e30.e30")).is_err());
        }
    }

    #[test]
    fn rs256_verifies_original_payload_and_rejects_modified_identity() {
        // Test-only public key and signature. The signing key was not retained.
        const MODULUS: &str = "uatc0pQl77Px_qgqEETGvOmon1sLHlkj716PFvPajlsOgcj4InYXQi8wmNtPNgLcChe2DAm4jYSJ8_F4ZvOOaatgoIN_dVEY_iivp6yR0-j46ekzcn5KLnSMyYssrY2yzIAeKxC_qWNLKIXNDG2xzEY6KdjnEJJUMbjjkp6PS2tu6QvZSTGrWVZoqIQdxPl6ahgnlxYy2MLYXJjHNLFGzEd_XoGlni1zo2LIa9GOhBV2Gr-6EDeFhhU9h3_SZZVgVwK1DKtwmKRfiZVxR54no2PONbg2Xmnmopwwug2yOPLXhFaka-zaR-Fk9ndYkgbGKV4ulYnVXhyTMCMMYStGmQ";
        const TOKEN: &str = concat!(
            "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.",
            "eyJpc3MiOiJodHRwczovL2F1dGgub3BlbmFpLmNvbSIsImF1ZCI6InRlc3QtY2xpZW50IiwiZXhwIjoxMDEsInN1YiI6InZlcmlmaWVkLXN1YmplY3QiLCJub25jZSI6InRlc3Qtbm9uY2UifQ.",
            "iIxK4jGGPDBQ0zbSWK8KJ5Z1Ih6zTOu8jacUhbHMwZD9wEGk7WN84GdKSsI9fOaNPiAcmwrwwgyRGEaADFLFYAuz3-BVIqf54-CYOBGEBBk6pV9FstmpPKI5rxy8gCqSVb-PydLc-9mKhJ3S0WEdcXIBAFqmZ_ckkjfL1oip9w7anmkT4Z4iNWrMWm27e477ScWfdjJ86Qvx4TsswGU-hTTirRRr86k_gbk03OtXadS8BZb2vY3bbDJ4Fp-jVnFMqpVsTTFj5IljxdYZoO9NBTPAccrxpJrmOk_MKZeypEorPAEvYd-ljdTlF8TONNnnV5TrkpusbV5tsV9aLiSPhw",
        );
        const FORGED_PAYLOAD: &str = "eyJpc3MiOiJodHRwczovL2F1dGgub3BlbmFpLmNvbSIsImF1ZCI6InRlc3QtY2xpZW50IiwiZXhwIjoxMDEsInN1YiI6ImZvcmdlZC1zdWJqZWN0Iiwibm9uY2UiOiJ0ZXN0LW5vbmNlIn0";
        let key = || Jwk {
            kid: Some("fixture".into()),
            kty: "RSA".into(),
            alg: Some("RS256".into()),
            use_: Some("sig".into()),
            key_ops: None,
            n: Some(MODULUS.into()),
            e: Some("AQAB".into()),
        };
        let parse = |token: &str, keys| {
            SignedIdToken::parse(token).unwrap().verify(
                Jwks { keys },
                "test-client",
                "test-nonce",
                100,
            )
        };
        assert_eq!(
            parse(TOKEN, vec![key()]).unwrap().subject,
            "verified-subject"
        );
        assert!(parse(TOKEN, vec![key(), key()]).is_err());
        let (head, rest) = TOKEN.split_once('.').unwrap();
        let (_, sig) = rest.split_once('.').unwrap();
        assert!(parse(&format!("{head}.{FORGED_PAYLOAD}.{sig}"), vec![key()]).is_err());
    }

    #[test]
    fn id_token_claims_bind_to_one_client_and_one_attempt() {
        let claims = || IdClaims {
            iss: ISSUER.into(),
            aud: Audience::One("client".into()),
            azp: Some("client".into()),
            sub: "user".into(),
            exp: 101,
            nbf: None,
            iat: None,
            nonce: "one-attempt".into(),
            email: None,
        };
        assert!(claims()
            .validate("other-client", "one-attempt", 100)
            .is_err());
        assert!(claims().validate("client", "old-attempt", 100).is_err());
        assert!(claims().validate("client", "one-attempt", 101).is_err());
        let mut token = claims();
        token.aud = Audience::Many(vec!["client".into(), "other-client".into()]);
        assert!(token.validate("client", "one-attempt", 100).is_err());
        assert_eq!(
            claims()
                .validate("client", "one-attempt", 100)
                .unwrap()
                .subject,
            "user"
        );
    }
}
