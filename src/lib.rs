//! Authenticated HTTPS transport for the YAAF ID backchannel.
//!
//! Only verified HTTP 200 JSON responses are exposed. A verified response
//! can still report an inactive token or a rejected approval. The caller
//! must apply authorization checks before granting access.

#![forbid(unsafe_code)]

use reqwest::{
    Client, Url,
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE},
};
use serde_json::Value;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod signatures;
use signatures::Keys;

const MAX_RESPONSE: usize = 256 * 1024;
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

/// Errors carry no raw headers, tokens, credentials or response bodies.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid YAAF ID backchannel configuration")]
    Configuration,
    #[error("cannot construct a signed YAAF ID request")]
    Request,
    #[error("YAAF ID transport failure")]
    Transport,
    #[error("YAAF ID did not return HTTP 200")]
    Rejected,
    #[error("invalid YAAF ID response")]
    InvalidResponse,
}

/// Reuse across requests. Each call signs a new message with its own nonce.
pub struct BackchannelClient {
    http: Client,
    origin: String,
    audience: String,
    keys: Keys,
}

impl BackchannelClient {
    /// The issuer must be a canonical HTTPS origin. Use a distinct random
    /// 32-byte key (standard padded Base64) for each application and stage.
    pub fn new(
        origin: &str,
        audience: &str,
        key_id: &str,
        secret_base64: &str,
    ) -> Result<Self, Error> {
        Self::build(origin, audience, key_id, secret_base64, None)
    }

    /// For an isolated HTTPS issuer with a private CA. Only the provided
    /// root is trusted. Certificate and hostname checks remain enabled.
    pub fn with_root_pem(
        origin: &str,
        audience: &str,
        key_id: &str,
        secret_base64: &str,
        ca_pem: &[u8],
    ) -> Result<Self, Error> {
        Self::build(origin, audience, key_id, secret_base64, Some(ca_pem))
    }

    fn build(
        origin: &str,
        audience: &str,
        key_id: &str,
        secret_base64: &str,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let origin = origin.strip_suffix('/').unwrap_or(origin);
        let url = Url::parse(origin).map_err(|_| Error::Configuration)?;
        if url.scheme() != "https"
            || url.origin().ascii_serialization() != origin
            || audience.is_empty()
            || audience.trim() != audience
        {
            return Err(Error::Configuration);
        }
        let keys = Keys::derive(origin, key_id, secret_base64)?;
        // Explicit settings also apply when another dependency enables
        // additional reqwest features through Cargo feature unification.
        let mut builder = Client::builder()
            .user_agent(concat!("yaaf-id-client/", env!("CARGO_PKG_VERSION")))
            .use_rustls_tls()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_brotli()
            .no_deflate()
            .no_gzip()
            .no_zstd()
            .timeout(Duration::from_secs(8));
        if let Some(pem) = ca_pem {
            let root = reqwest::Certificate::from_pem(pem).map_err(|_| Error::Configuration)?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(root);
        }
        Ok(Self {
            http: builder.build().map_err(|_| Error::Configuration)?,
            origin: origin.to_owned(),
            audience: audience.to_owned(),
            keys,
        })
    }

    /// Return authenticated introspection JSON, including negative decisions.
    pub async fn introspect(&self, token: &str) -> Result<Value, Error> {
        if token.is_empty() {
            return Err(Error::Request);
        }
        let body = serde_urlencoded::to_string([
            ("client_id", self.audience.as_str()),
            ("token", token),
            ("token_type_hint", "access_token"),
        ])
        .map_err(|_| Error::Request)?;
        self.send("/connect/introspect", FORM, body.into_bytes())
            .await
    }

    /// Read the authenticated introspection policy for this audience.
    pub async fn policy(&self) -> Result<Value, Error> {
        let body = serde_urlencoded::to_string([("client_id", &self.audience)])
            .map_err(|_| Error::Request)?;
        self.send("/connect/introspection-policy", FORM, body.into_bytes())
            .await
    }

    /// Submit an immutable action for independent confirmation.
    pub async fn create_approval(&self, request: &Value) -> Result<Value, Error> {
        self.approval("/api/approvals", request).await
    }

    /// Poll a decision. A successful redemption consumes it once.
    pub async fn redeem_approval(&self, request: &Value) -> Result<Value, Error> {
        self.approval("/api/approvals/redeem", request).await
    }

    async fn approval(&self, path: &str, request: &Value) -> Result<Value, Error> {
        if !request.is_object() {
            return Err(Error::Request);
        }
        let body = serde_json::to_vec(request).map_err(|_| Error::Request)?;
        self.send(path, JSON, body).await
    }

    async fn send(&self, path: &str, media: &str, body: Vec<u8>) -> Result<Value, Error> {
        let mut random = [0; 32];
        getrandom::fill(&mut random).map_err(|_| Error::Request)?;
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Request)?
            .as_secs();
        let signed = self.keys.sign(
            &self.origin["https://".len()..],
            path,
            media,
            &body,
            created,
            &random,
        )?;
        let mut response = self
            .http
            .post(format!("{}{path}", self.origin))
            .header(CONTENT_TYPE, media)
            .header(ACCEPT, JSON)
            .header(ACCEPT_ENCODING, "identity")
            .headers(signed.headers)
            .body(body)
            .send()
            .await
            .map_err(|_| Error::Transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Rejected);
        }
        if response.headers().contains_key(CONTENT_ENCODING)
            || response
                .content_length()
                .is_some_and(|length| length > MAX_RESPONSE as u64)
        {
            return Err(Error::InvalidResponse);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
            if chunk.len() > MAX_RESPONSE - bytes.len() {
                return Err(Error::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        self.keys
            .verify(&signed.signature, response.headers(), &bytes)?;
        let json: Value = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
        if !json.is_object() {
            return Err(Error::InvalidResponse);
        }
        Ok(json)
    }
}

#[cfg(test)]
mod tests;
