# C# client for YAAF ID

The .NET client is planned. No NuGet package is available yet.

Keep the library in `dotnet/src/Yaaf.Id.Client/` and its tests in
`dotnet/tests/Yaaf.Id.Client.Tests/`. Place the solution and .NET build
settings under `dotnet/` so they remain independent of Rust tooling.

Use the [shared protocol](../protocol/README.md) and link the
[existing test vector](../protocol/test-vectors/v1.json) as a test resource.
Both clients should verify the same bytes without maintaining separate copies.
