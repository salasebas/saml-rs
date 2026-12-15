---
title: "Compatibility crates"
description: "Choose a crate and switch from samlet or samlify without changing Rust imports."
---

Use [`saml-rs`](https://crates.io/crates/saml-rs) for new projects. The
following packages re-export its API.

| Package | Support | docs.rs |
| --- | --- | --- |
| [`opensaml`](https://crates.io/crates/opensaml) | Maintained | [docs](https://docs.rs/opensaml) |
| [`samlet`](https://crates.io/crates/samlet) | Final release planned | [docs](https://docs.rs/samlet) |
| [`samlify`](https://crates.io/crates/samlify) | Final release planned | [docs](https://docs.rs/samlify) |

If you use `opensaml`, you can keep it. Replace the deprecated
`OpenSamlError` type alias with `SamlError`.

## Switch from samlet or samlify

Keep your dependency name in `Cargo.toml` and add `package = "saml-rs"`.
Preserve your version requirement and feature flags. For example, replace
`samlet = "0.8"` with the following line under `[dependencies]`.

```toml
samlet = { package = "saml-rs", version = "0.8" }
```

For `samlify`, use `samlify` as the key instead. Your existing Rust imports
keep working. Run `cargo check` before upgrading to a different minor version.

## Other projects

These packages are separate from Shibboleth OpenSAML and from the Node.js samlify project. [`samael`](https://crates.io/crates/samael) is the other established Rust SAML crate. It commonly uses the native `xmlsec` stack.

An integration that still calls the raw types stays on `saml_rs::raw`. See [Raw API](../guides/raw-compatibility.md).
