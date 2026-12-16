# opensaml

[![crates.io](https://img.shields.io/crates/v/opensaml.svg)](https://crates.io/crates/opensaml)
[![docs.rs](https://img.shields.io/docsrs/opensaml)](https://docs.rs/opensaml)

`opensaml` re-exports [`saml-rs`](https://crates.io/crates/saml-rs) for
existing Rust applications. It is independent of Shibboleth OpenSAML.

For new projects, use `cargo add saml-rs`. If you already depend on
`opensaml`, keep your imports and feature flags. In the
[SSO guide](https://samlrs.vercel.app/guides/service-provider-sso/),
replace `saml_rs::` with `opensaml::`.

```rust
use opensaml::{IdentityProvider, SamlError, ServiceProvider};
```

Replace the deprecated `OpenSamlError` alias with `SamlError`.
If you disable default features, select a [crypto provider](https://samlrs.vercel.app/guides/crypto-provider/)
for signing, verification, and encryption.

[Migration guides](https://github.com/salasebas/saml-rs/blob/main/docs/migrations/README.md) ·
[Security](https://github.com/salasebas/saml-rs/blob/main/README.md#security) ·
[Issues](https://github.com/salasebas/saml-rs/issues)
