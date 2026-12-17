# YAAF ID signed backchannel v1

YAAF ID v1 uses a strict subset of [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)
and SHA-256 [Content-Digest](https://www.rfc-editor.org/rfc/rfc9530) over the
transmitted bytes. See [the synthetic interoperability vector](test-vectors/v1.json)
for both signature bases and expected values. The test key is public fixture
data and must never be used for deployment.

HKDF-SHA-256 derives separate 32-byte request and response keys with the
canonical origin without a trailing slash as salt and UTF-8 info strings
`yaaf-id-v1 request <keyid>` and `yaaf-id-v1 response <keyid>`. Requests
include a fresh 32-byte nonce, creation time, method, authority, path, media
type and body digest. The server must enforce freshness and nonce uniqueness.
Responses sign status, media type, body digest and the original request's
Signature field via `"signature";req`. A signature from a different call fails
even for the same token. Keep clocks synchronized.

The Rust client accepts only the configured origin. It disables redirects,
automatic retries, proxy discovery and decompression. It rejects encoded
responses, bodies larger than 256 KiB and missing or duplicate signed fields.
Intermediaries must preserve signed values and bytes.

## Interoperability checks

Use the test vector as raw UTF-8 strings. Do not reserialize its request or
response body before hashing. The fixture has a fixed timestamp and nonce.
Use them only in deterministic tests with a fixed clock.

1. Derive both directional keys and reproduce the request digest, signature
   base, signature input and signature byte for byte.
2. Verify the response digest and signature using the original request's
   signature. Reject the same response when paired with a different nonce.
3. Reject missing or duplicate signed fields and altered bodies, including
   a replacement body with a recalculated digest.
