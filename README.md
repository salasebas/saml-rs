# saml-rs

[![crates.io](https://img.shields.io/crates/v/saml-rs.svg)](https://crates.io/crates/saml-rs)
[![docs.rs](https://img.shields.io/docsrs/saml-rs)](https://docs.rs/saml-rs)
[![codecov](https://codecov.io/gh/salasebas/saml-rs/branch/main/graph/badge.svg)](https://codecov.io/gh/salasebas/saml-rs)

saml-rs implements SAML 2.0 in pure Rust for service providers (SPs) and
identity providers (IdPs). It builds and validates messages for browser SSO,
Single Logout, and metadata exchange. Your application handles HTTP,
authentication, sessions, and storage.

saml-rs supports a subset of SAML 2.0. Check [SAML coverage](https://samlrs.pages.dev/next/reference/coverage/)
to see which flows and bindings it supports. If a missing feature prevents you
from adopting saml-rs or integrating with an IdP or SP, [open an issue](https://github.com/salasebas/saml-rs/issues).
Describe the flow you need and name the product you want to integrate with.

## Get started

Use Rust 1.89 or newer. Install the published crate and import it as `saml_rs`.

```sh
cargo add saml-rs
```

Follow the [stable SP guide](https://samlrs.pages.dev/guides/service-provider-sso/)
or browse the [published API](https://docs.rs/saml-rs/latest/saml_rs/).
Upgrading an existing integration? Start with the [migration guides](docs/migrations/README.md).

## Try a login on main

The API on `main` differs from the published release. From a checkout, run
[both sides of a login](examples/sso.rs) without an external IdP.

```sh
cargo run -p saml-rs --example sso
```

For an SP that already trusts the IdP's metadata, the two handlers use the
same peer. Select it with `sp.identity_provider(&idp)`.

```rust
use saml_rs::{
    AuthnRequest, FormField, IdentityProviderPeer, PendingAuthnRequest,
    ReplayCache, SamlError, SsoSession, Started,
};

fn login(idp: IdentityProviderPeer<'_>) -> Result<Started<AuthnRequest>, SamlError> {
    idp.login().redirect()
}

fn finish(
    idp: IdentityProviderPeer<'_>,
    pending: PendingAuthnRequest,
    form: Vec<FormField>,
    cache: &mut dyn ReplayCache,
) -> Result<SsoSession, SamlError> {
    idp.finish_login(&pending).post(form, cache)
}
```

1. Save `started.pending` in the browser's server-side session. Redirect to
   `started.outbound.redirect_url()?` with `started.outbound.headers()`.
2. At the assertion consumer service, take the pending request from that
   session. Pass every POST field, including duplicates, to `finish`.
3. Read the verified identity from `session.name_id()` or `session.attributes()`.

| To build on `main` | Start here |
| --- | --- |
| A service provider | [SP guide](https://samlrs.pages.dev/next/guides/service-provider-sso/) · [Axum and Keycloak example](examples/axum-sp/README.md) |
| An identity provider | [IdP guide](https://samlrs.pages.dev/next/guides/identity-provider-sso/) · [Axum and ruby-saml example](examples/axum-idp/README.md) · [Laravel attribute check](https://github.com/salasebas/saml-rs/tree/main/interop/laravel) |
| Single Logout | [Logout guide](https://samlrs.pages.dev/next/guides/single-logout/) · [Example](examples/slo.rs) |
| Other flows and bindings | [Conformance records and known gaps](docs/conformance/README.md) |

## Security

saml-rs forbids unsafe Rust and has had no external security audit.
Before deployment, review the [validation defaults](https://samlrs.pages.dev/next/explanation/validation-presets/)
and your peers' metadata.

- Pin the metadata signer's certificate independently of the XML. If the IdP
  sets `WantAuthnRequestsSigned`, configure SP signing credentials.
- Keep the time you fetched peer metadata. Use `peer.refresh_at(retrieved_at)?`
  to plan the next fetch. If it fails, `peer.effective_valid_until()?` still
  sets the limit on using the old copy.
- Share a replay cache across all handlers. `InMemoryReplayCache` loses its
  state on restart. For multiple processes or persistent protection,
  [implement and test a shared cache](docs/test-replay-cache.md).
- Enable [schema validation](docs/conformance/xml-schema-validation.md)
  explicitly if you need it. Configure metadata imports separately.

[Report a vulnerability](SECURITY.md) privately.

## Features

The default `crypto-bergshamra` feature uses
[bergshamra](https://crates.io/crates/bergshamra) with RustCrypto and legacy
algorithms. It requires no libxml2, xmlsec1, or OpenSSL. To use AWS-LC or
FIPS, disable default features and [select a provider](https://samlrs.pages.dev/next/guides/crypto-provider/).
Check [algorithm support](docs/conformance/xml-security-algorithms.md) against
your peers' requirements. Without a provider, signing, verification, and
encryption return `SamlError::Unsupported`.

Enable [`serde`](https://samlrs.pages.dev/next/reference/features/#serialize-pending-snapshots-with-serde)
to store pending request snapshots in a session store.

## Versioning

Patch upgrades require no code changes. After the [API overhaul](docs/migrations/0.8.x-to-0.9.0/README.md),
minor releases follow a [compatibility policy](CONTRIBUTING.md#compatibility-policy)
until 1.0. Each breaking change has a migration guide.

[Supported versions](SECURITY.md#supported-versions) · [Contributing](CONTRIBUTING.md)
