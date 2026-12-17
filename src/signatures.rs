//! Strict YAAF ID v1 profile of RFC 9421. The component order, signature
//! label, algorithm and parameters are fixed. Reconstruct the expected
//! signature input rather than accepting a peer-selected component list.

use crate::Error;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type Hmac256 = Hmac<Sha256>;

pub(crate) struct Keys {
    id: String,
    request: Zeroizing<[u8; 32]>,
    response: Zeroizing<[u8; 32]>,
}

pub(crate) struct Signed {
    pub headers: HeaderMap,
    pub signature: String,
}

fn digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
}

fn single<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, Error> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(Error::InvalidResponse)?;
    if values.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    value.to_str().map_err(|_| Error::InvalidResponse)
}

impl Keys {
    pub fn derive(origin: &str, id: &str, secret: &str) -> Result<Self, Error> {
        if !(1..=64).contains(&id.len())
            || !id.as_bytes()[0].is_ascii_alphanumeric()
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            || secret.len() != 44
        {
            return Err(Error::Configuration);
        }
        let mut master = Zeroizing::new([0; 32]);
        if STANDARD.decode_slice(secret, master.as_mut()) != Ok(32) {
            return Err(Error::Configuration);
        }
        let hkdf = Hkdf::<Sha256>::new(Some(origin.as_bytes()), master.as_ref());
        let expand = |direction| {
            let mut out = Zeroizing::new([0; 32]);
            let info = format!("yaaf-id-v1 {direction} {id}");
            hkdf.expand(info.as_bytes(), out.as_mut())
                .map_err(|_| Error::Configuration)?;
            Ok(out)
        };
        Ok(Self {
            id: id.to_owned(),
            request: expand("request")?,
            response: expand("response")?,
        })
    }

    pub fn sign(
        &self,
        authority: &str,
        path: &str,
        media: &str,
        body: &[u8],
        created: u64,
        random: &[u8; 32],
    ) -> Result<Signed, Error> {
        let nonce = URL_SAFE_NO_PAD.encode(random);
        let id = &self.id;
        let params = format!(
            r#"("@method" "@authority" "@path" "content-type" "content-digest");created={created};nonce="{nonce}";keyid="{id}";alg="hmac-sha256""#
        );
        let digest = digest(body);
        let base = format!(
            "\"@method\": POST\n\"@authority\": {authority}\n\"@path\": {path}\n\"content-type\": {media}\n\"content-digest\": {digest}\n\"@signature-params\": {params}"
        );
        let mut mac = Hmac256::new_from_slice(self.request.as_ref()).map_err(|_| Error::Request)?;
        mac.update(base.as_bytes());
        let signature = format!("sig1=:{}:", STANDARD.encode(mac.finalize().into_bytes()));
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("content-digest", digest.as_str()),
            ("signature-input", &format!("sig1={params}")),
            ("signature", signature.as_str()),
        ] {
            let mut header = HeaderValue::from_str(value).map_err(|_| Error::Request)?;
            header.set_sensitive(true);
            headers.insert(name, header);
        }
        Ok(Signed { headers, signature })
    }

    // The caller has already enforced 200 and identity encoding. Binding
    // "signature";req covers the original request including its fresh nonce.
    pub fn verify(
        &self,
        request_signature: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<(), Error> {
        let media = single(headers, "content-type")?;
        let id = &self.id;
        let params = format!(
            r#"("@status" "content-type" "content-digest" "signature";req);keyid="{id}";alg="hmac-sha256""#
        );
        let digest = digest(body);
        if !matches!(
            media,
            "application/json"
                | "application/json;charset=UTF-8"
                | "application/json; charset=utf-8"
        ) || single(headers, "content-digest")? != digest
            || single(headers, "signature-input")? != format!("sig1={params}")
        {
            return Err(Error::InvalidResponse);
        }
        let encoded = single(headers, "signature")?
            .strip_prefix("sig1=:")
            .and_then(|v| v.strip_suffix(':'))
            .ok_or(Error::InvalidResponse)?;
        let mut tag = [0; 32];
        if STANDARD.decode_slice(encoded, &mut tag) != Ok(32) {
            return Err(Error::InvalidResponse);
        }
        let base = format!(
            "\"@status\": 200\n\"content-type\": {media}\n\"content-digest\": {digest}\n\"signature\";req: {request_signature}\n\"@signature-params\": {params}"
        );
        let mut mac =
            Hmac256::new_from_slice(self.response.as_ref()).map_err(|_| Error::InvalidResponse)?;
        mac.update(base.as_bytes());
        mac.verify_slice(&tag).map_err(|_| Error::InvalidResponse)
    }
}
