use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::header::{HeaderMap, HeaderValue};
use signatures::Signed;

struct Vector(Value);

impl Vector {
    fn new() -> Self {
        Self(serde_json::from_str(include_str!("../../protocol/test-vectors/v1.json")).unwrap())
    }

    fn keys(&self) -> Keys {
        Keys::derive(
            self.0["origin"].as_str().unwrap(),
            self.0["key_id"].as_str().unwrap(),
            self.0["key_base64"].as_str().unwrap(),
        )
        .unwrap()
    }

    fn request(&self, random: &[u8; 32]) -> Signed {
        let r = &self.0["request"];
        self.keys()
            .sign(
                self.0["origin"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("https://")
                    .unwrap(),
                r["path"].as_str().unwrap(),
                r["type"].as_str().unwrap(),
                r["body"].as_str().unwrap().as_bytes(),
                self.0["created"].as_u64().unwrap(),
                random,
            )
            .unwrap()
    }

    fn response(&self) -> (&str, HeaderMap, &[u8]) {
        let mut headers = HeaderMap::new();
        let r = &self.0["response"];
        for (name, field) in [
            ("content-type", "type"),
            ("content-digest", "digest"),
            ("signature-input", "signature_input"),
            ("signature", "signature"),
        ] {
            headers.insert(
                name,
                HeaderValue::from_str(r[field].as_str().unwrap()).unwrap(),
            );
        }
        (
            self.0["request"]["signature"].as_str().unwrap(),
            headers,
            r["body"].as_str().unwrap().as_bytes(),
        )
    }
}

#[test]
fn matches_independent_request_and_response_vector() {
    let v = Vector::new();
    let random: [u8; 32] = URL_SAFE_NO_PAD
        .decode(v.0["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let r = v.request(&random);
    for (name, field) in [
        ("content-digest", "digest"),
        ("signature-input", "signature_input"),
        ("signature", "signature"),
    ] {
        assert_eq!(
            r.headers[name].to_str().unwrap(),
            v.0["request"][field].as_str().unwrap()
        );
        assert!(r.headers[name].is_sensitive());
    }
    let (_, headers, body) = v.response();
    v.keys().verify(&r.signature, &headers, body).unwrap();
}

#[test]
fn rejects_response_for_another_nonce() {
    let v = Vector::new();
    let (_, headers, body) = v.response();
    assert_eq!(
        v.keys()
            .verify(&v.request(&[1; 32]).signature, &headers, body),
        Err(Error::InvalidResponse)
    );
}

#[test]
fn rejects_substitution_even_if_digest_is_recomputed() {
    let v = Vector::new();
    let (signature, mut headers, _) = v.response();
    let body = br#"{"active":true}"#;
    assert!(v.keys().verify(signature, &headers, body).is_err());
    use sha2::{Digest, Sha256};
    let forged = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)));
    headers.insert("content-digest", HeaderValue::from_str(&forged).unwrap());
    assert!(v.keys().verify(signature, &headers, body).is_err());
}

#[test]
fn rejects_missing_duplicate_or_tampered_headers() {
    let v = Vector::new();
    let (signature, headers, body) = v.response();
    for name in headers.keys() {
        let mut altered = headers.clone();
        altered.remove(name);
        assert!(v.keys().verify(signature, &altered, body).is_err());
        altered.append(name, headers[name].clone());
        altered.append(name, headers[name].clone());
        assert!(v.keys().verify(signature, &altered, body).is_err());
        altered.insert(name, HeaderValue::from_static("other"));
        assert!(v.keys().verify(signature, &altered, body).is_err());
    }
    let mut altered = headers.clone();
    altered.insert("content-type", HeaderValue::from_static(JSON));
    assert!(v.keys().verify(signature, &altered, body).is_err());
}

#[test]
fn rejects_other_keys_and_environments() {
    let v = Vector::new();
    let (signature, headers, body) = v.response();
    for (name, value) in [
        ("origin", "https://other.example.test"),
        ("key_id", "other-dev"),
        ("key_base64", &STANDARD.encode([1; 32])),
    ] {
        let mut other = Vector::new();
        other.0[name] = Value::from(value);
        assert!(other.keys().verify(signature, &headers, body).is_err());
    }
}

#[test]
fn rejects_bad_configuration_and_redacts_values() {
    let secret = STANDARD.encode([42; 32]);
    let issuer = "https://id.example.test";
    let make = |origin: &str, id: &str, key: &str| BackchannelClient::new(origin, "app", id, key);
    for origin in [
        "http://localhost",
        "https://example.test/other",
        "https://user@example.test",
        "https://example.test?query",
        "https://example.test#fragment",
        "https://example.test//",
    ] {
        assert!(make(origin, "app", &secret).is_err());
    }
    for id in ["", "-app", "A", "app:1", "app\n", &"a".repeat(65)] {
        assert!(make(issuer, id, &secret).is_err());
    }
    for key in [
        "",
        secret.trim_end_matches('='),
        &STANDARD.encode([42; 31]),
        &STANDARD.encode([42; 33]),
    ] {
        assert!(make(issuer, "app", key).is_err());
    }
    let err = make(issuer, "", &secret).err().unwrap();
    assert!(!format!("{err:?} {err}").contains(&secret));
}

#[tokio::test]
async fn rejects_empty_tokens_and_non_object_approvals_locally() {
    let client = BackchannelClient::new(
        "https://id.example.test/",
        "app",
        "app-dev",
        &STANDARD.encode([12; 32]),
    )
    .unwrap();
    assert_eq!(client.introspect("").await, Err(Error::Request));
    assert_eq!(
        client.create_approval(&Value::Null).await,
        Err(Error::Request)
    );
    assert_eq!(
        client.redeem_approval(&Value::Bool(true)).await,
        Err(Error::Request)
    );
}
