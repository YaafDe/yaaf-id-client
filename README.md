# YAAF ID clients

Client libraries for authenticated token introspection, issuance policy and
human approvals over HTTPS. Message signatures authenticate requests and
responses. Keep TLS certificate and hostname verification enabled to protect
tokens and account data.

| Client | Status | Getting started |
| --- | --- | --- |
| Rust | Implemented | [Integration and verification](rust/README.md) |
| C# / .NET | Planned | [Project layout](dotnet/README.md) |

Both implementations will use the same [signed backchannel protocol](protocol/README.md)
and [interoperability vector](protocol/test-vectors/v1.json).

The root Cargo manifest keeps Git and local path dependencies working.
Run Rust checks from the repository root. Language-specific source, examples
and tests live under each client's directory.
