# samlify

[![crates.io](https://img.shields.io/crates/v/samlify.svg)](https://crates.io/crates/samlify)
[![docs.rs](https://img.shields.io/docsrs/samlify)](https://docs.rs/samlify)
[![MIT licensed](https://img.shields.io/crates/l/samlify)](https://github.com/salasebas/saml-rs/blob/main/LICENSE)

**Deprecated.** This is the last release of `samlify`. Use
[`saml-rs`](https://crates.io/crates/saml-rs) for future updates.

## Switch packages without changing imports

In `Cargo.toml`, keep the key `samlify` and add `package = "saml-rs"`.
Keep your current version requirement and feature flags. For example, if
you use `samlify = "0.8"`, replace it with this dependency.

```toml
[dependencies]
samlify = { package = "saml-rs", version = "0.8" }
```

Cargo now resolves `saml-rs` directly. Existing `samlify::` imports still
work. Run `cargo check` before upgrading to a different minor version.

If you prefer the standard import path, rename the dependency to `saml-rs`
and change `samlify::` to `saml_rs::` in Rust.

This Rust crate is separate from the Node.js samlify project.

- [Migration guides](https://github.com/salasebas/saml-rs/blob/main/docs/migrations/README.md)
- [API reference](https://docs.rs/saml-rs)
- [Security notes](https://github.com/salasebas/saml-rs/blob/main/README.md#security)
- [Report an issue](https://github.com/salasebas/saml-rs/issues)

This crate has had no external security audit.

## License

[MIT](https://github.com/salasebas/saml-rs/blob/main/LICENSE).
