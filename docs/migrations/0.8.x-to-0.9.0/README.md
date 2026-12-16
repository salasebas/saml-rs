# How to upgrade from 0.8 to 0.9

For `saml-rs` and `opensaml`, update your dependency and run `cargo check`.
Start with [compile errors](compile-errors.md) to look up an old import,
method, or type. Then check the flows you use. Some messages that your
application accepted before now fail validation or require a SAML reply.

## Check redistribution terms

`saml-rs` and `opensaml` now use [MPL-2.0](../../../LICENSE). If you distribute
binaries, tell recipients how to obtain the covered source, including your
changes to covered files. Preserve the [prior MIT notice](../../../LICENSE-MIT).
Separate files containing no MPL code can keep their own license. See
[Mozilla's distribution FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/).

## If you use samlet or samlify

Both crates stopped at 0.8.3. Switch to `saml-rs` first. Keep your dependency
key, version, and features so your Rust imports still work.

```toml
samlet = { package = "saml-rs", version = "0.8" }
```

Use `samlify` as the key for that crate. For a Git dependency, keep the
`git` source and add the same `package` field. Run `cargo check` before
updating the version or Git revision.

## Update your integration

| If you work with | Check |
| --- | --- |
| Providers and credentials | [Builders, keys, and validation policies](config.md) |
| Peer metadata | [Trust, expiry, and endpoint selection](metadata.md) |
| Raw metadata or publication | [Readers, getters, and generators](metadata-api.md) |
| HTTP handlers | [Bindings, RelayState, and pending requests](browser-transport.md) |
| SP login | [SSO results, assertions, and sessions](sso-results-and-identities.md) |
| IdP login | [Request signatures and refusals](request-refusals.md) and [assertion inputs](sso-results-and-identities.md) |
| User identity | [NameID formats and creation](name-id-policy.md) and [attribute values](sso-attributes.md) |
| Logout and replay storage | [Authentication, outstanding requests, and replay checks](logout-validation-replay.md) |
| Operation builders and NameID management | [Options, receipts, and replies](typed-operations.md) |
| SOAP, artifacts, or discovery cookies | [SOAP signatures, resolution, and storage](soap-artifact-discovery.md) |
| Error handling | [Typed errors, status codes, and SOAP faults](errors.md) |
| XML and cryptography | [Parser limits and schema validation](xml-policy.md), [signatures](signatures.md), and [encryption](encryption.md) |

Before deploying, test your peers' metadata and messages, including refused
requests and replayed responses. See the [changelog](../../../CHANGELOG.md)
for compatible additions.

[All migration guides](../README.md)
