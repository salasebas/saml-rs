---
title: "Compatibility crates"
description: "Choose a crate and switch from samlet or samlify without changing Rust imports."
---

Use [`saml-rs`](https://crates.io/crates/saml-rs) for new projects.

| Package | Support | docs.rs |
| --- | --- | --- |
| [`opensaml`](https://crates.io/crates/opensaml) | Maintained | [docs](https://docs.rs/opensaml/0.9.0/) |
| [`samlet`](https://crates.io/crates/samlet/0.8.3) | Last release 0.8.3 | [docs](https://docs.rs/samlet/0.8.3) |
| [`samlify`](https://crates.io/crates/samlify/0.8.3) | Last release 0.8.3 | [docs](https://docs.rs/samlify/0.8.3) |

`opensaml` re-exports `saml-rs`. Replace its deprecated
`OpenSamlError` type alias with `SamlError`.

## Switch from samlet or samlify

In `Cargo.toml`, add `package = "saml-rs"` to your existing dependency.
Preserve your version requirement and feature flags. For example, replace
`samlet = "0.8"` with the following line under `[dependencies]`.

```toml
samlet = { package = "saml-rs", version = "0.8" }
```

For `samlify`, keep `samlify` as the key. Your Rust imports
keep working. Run `cargo check` before upgrading to a different minor version.

## Other projects

Shibboleth OpenSAML and the Node.js samlify package are separate projects. [`samael`](https://crates.io/crates/samael) is another Rust SAML crate that commonly uses the native `xmlsec` stack.
