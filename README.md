# YAAF ID client

This private repository will host the Rust client for applications that call YAAF ID.
The crate is a scaffold. It has no authentication or authorization API yet.

## Planned scope

- Authenticate HTTP requests and verify responses against the original request using
  [HTTP Message Signatures (RFC 9421)](https://www.rfc-editor.org/rfc/rfc9421.html).
- Verify message content with [Content-Digest (RFC 9530)](https://www.rfc-editor.org/rfc/rfc9530.html).
- Exercise the Rust client and the .NET provider against shared, synthetic test vectors
  before using the client for token introspection or human approvals.

Applications retain responsibility for deciding which permissions to grant.
Keep real tokens, signing keys and production data out of examples and test fixtures.

## Development

Use Rust 1.88 or newer. Run these checks from the repository root.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Cargo publishing is disabled.
