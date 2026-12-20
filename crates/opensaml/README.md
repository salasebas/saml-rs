# opensaml

[![crates.io](https://img.shields.io/crates/v/opensaml.svg)](https://crates.io/crates/opensaml)
[![docs.rs](https://img.shields.io/docsrs/opensaml)](https://docs.rs/opensaml)

`opensaml` re-exports [`saml-rs`](https://crates.io/crates/saml-rs) for
existing Rust applications. It is independent of Shibboleth OpenSAML.

For new projects, use `cargo add saml-rs`. If you already depend on
`opensaml`, keep your imports and feature flags. In the
[0.9.0 SSO guide](https://github.com/salasebas/saml-rs/blob/f4d94da49a86ee6534fbf0c507c6fe863a29ddb4/site/versions/stable/docs/guides/service-provider-sso.md),
replace `saml_rs::` with `opensaml::`.

```rust
use opensaml::{IdentityProvider, SamlError, ServiceProvider};
```

Replace the deprecated `OpenSamlError` alias with `SamlError`.
If you disable default features, select a [crypto provider for 0.9.0](https://github.com/salasebas/saml-rs/blob/f4d94da49a86ee6534fbf0c507c6fe863a29ddb4/site/versions/stable/docs/guides/crypto-provider.md)
for signing, verification, and encryption.

[Migration guides](https://github.com/salasebas/saml-rs/blob/main/docs/migrations/README.md) ·
[Security](https://github.com/salasebas/saml-rs/blob/main/README.md#security) ·
[Issues](https://github.com/salasebas/saml-rs/issues)
