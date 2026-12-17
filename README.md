# YAAF ID client

This private Rust crate authenticates HTTPS requests and responses for YAAF ID.
It supports token introspection, issuance policy and single-use human approvals.
It signs with a dedicated symmetric key. Keep HTTPS certificate and hostname
verification enabled because signatures do not hide tokens or account data.

## Integrating a consumer

Use Rust 1.88 or newer with Tokio. Pin the reviewed client commit in your
application's Cargo manifest and commit the updated application lockfile. For
environments without access to the private GitHub repo, use the vendoring
procedure below.

```toml
[dependencies]
yaaf-id-client = { path = "external/yaaf-id-client" }
```

Load the trusted issuer, audience, key ID and secret from deployment settings.
Use a separate random 32-byte master key per application and environment,
encoded in standard padded Base64. Use the same key ID as the server. It must
match `[a-z0-9][a-z0-9._-]{0,63}`. The issuer is a canonical lowercase HTTPS
origin with an optional trailing slash. Supply a port only for a non-default
port. The audience is the registered introspection client ID.

```rust
use yaaf_id_client::BackchannelClient;

let client = BackchannelClient::new(issuer, audience, key_id, key_base64)?;
let policy = client.policy().await?;
let claims = client.introspect(access_token).await?;
```

Reuse the client. Each call returns an authenticated HTTP 200 JSON object or
an error. A verified response can deny access. Keep authorization checks in
the application.

- Check the policy's issuer and audience. Enforce any stricter local
  requirement. Never automatically fall back to an unsigned request, an
  OAuth secret or signature-only JWT validation.
- Require `active == true` and `yml_issuance_verified == true` for hardened
  access. Check the expected issuer, audience, expiry, user, client, scopes
  and roles using the confirmed claims. If caching, cache only verified
  positive results by full token digest until the confirmed expiry. Preserve
  local invalidation and derived grant revocation.
- Deny on any error without a valid cached authorization. Never log the key,
  access token, request or response body, signature headers or user claims.
  Set an outer deadline if the application needs less than eight seconds.

For human confirmation, call `client.create_approval(&request).await?` with
a JSON object containing `user`, the complete server-rendered `description`
and `action_hash`. Freeze the full operation with a fresh operation ID before
hashing. Persist the returned `approval_id` and `expires_at`. Poll via
`client.redeem_approval(&request).await?` using `user`, `approval_id` and
`action_hash`. Only `pending` means keep waiting. A fresh `approved` response
must echo those exact values with a future expiry. Recheck permissions and
the frozen operation before activating it exactly once. Never infer approval
from `consumed`, a timeout or another failure. Edits need a new operation.

## Wire profile

YAAF ID v1 uses a strict subset of [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)
and SHA-256 [Content-Digest](https://www.rfc-editor.org/rfc/rfc9530) over the
transmitted bytes. See [the synthetic interoperability vector](tests/v1.json)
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

The client accepts only the configured origin. It disables redirects,
automatic retries, proxy discovery and decompression. It rejects encoded
responses, bodies larger than 256 KiB and missing or duplicate signed fields.
Intermediaries must preserve signed values and bytes.

## Vendoring for isolated builds

A maintainer with repository access can export a reviewed commit from a clean
client checkout. Use a private transfer channel and provide the full commit
and SHA-256 through a trusted channel.

```sh
rev=$(git rev-parse HEAD)
git archive --format=tar --prefix=yaaf-id-client/ "$rev" | gzip -n > "client-$rev.tar.gz"
sha256sum "client-$rev.tar.gz"
```

In the consumer checkout, verify the expected digest before extracting to an
empty directory. Review the diff, vendor the complete directory under
`src/backend/external/yaaf-id-client` and record the commit and digest alongside
it. Adjust the dependency path relative to the consumer's Cargo manifest.
Keep the crate unchanged and update from a new reviewed archive when upgrading.
A Cargo workspace may need to exclude this path if the application does not
want the client to become a workspace member. No GitHub token is needed in CI.

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Run `cargo run --locked --example smoke` against an isolated issuer with an
issuance-enforcing test client. Supply `ORIGIN`, `AUDIENCE`, `KEY_ID`,
`KEY_BASE64` and `ACCESS_TOKEN` via a private test harness. The optional
`CA_FILE` points to a PEM root for an isolated issuer. It replaces the default
roots without weakening hostname checks. The smoke check verifies policy,
confirmed issuance of a valid token and a negative result for a dummy token.
