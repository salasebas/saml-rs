---
title: "Compatibility crates"
description: "Choose a crate and switch from samlet or samlify without changing Rust imports."
---

Use [`saml-rs`](https://crates.io/crates/saml-rs) for new projects.

| Package | Support | docs.rs |
| --- | --- | --- |
| [`opensaml`](https://crates.io/crates/opensaml) | Maintained | [docs](https://docs.rs/opensaml) |
| [`samlet`](https://crates.io/crates/samlet/0.8.3) | Last release 0.8.3 | [docs](https://docs.rs/samlet/0.8.3) |
| [`samlify`](https://crates.io/crates/samlify/0.8.3) | Last release 0.8.3 | [docs](https://docs.rs/samlify/0.8.3) |

`opensaml` re-exports `saml-rs`. Keep your imports and feature flags. Replace the deprecated
`OpenSamlError` type alias with `SamlError`.

## Switch from samlet or samlify

Keep your dependency name in `Cargo.toml` and add `package = "saml-rs"`.
Preserve your version requirement and feature flags. For example, replace
`samlet = "0.8"` with the following line under `[dependencies]`.

```toml
samlet = { package = "saml-rs", version = "0.8" }
```

For `samlify`, keep `samlify` as the key. For a Git dependency, keep the
`git` source and add the same `package` field. Run `cargo check` before
changing the version or Git revision.

## Other projects

These packages are separate from Shibboleth OpenSAML and from the Node.js samlify project. [`samael`](https://crates.io/crates/samael) is a separate Rust SAML crate.
