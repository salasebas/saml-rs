---
title: "Install"
description: "Add saml-rs from crates.io with or without cryptography."
---

Use Rust 1.89 or newer. In the package that handles SAML, run

```sh
cargo add saml-rs
```

By default, `saml-rs` uses RustCrypto for signing, verification, and encryption.

If you only need to build messages, parse metadata, or extract fields, you can omit cryptography.

```sh
cargo add saml-rs --no-default-features
```

Without a provider, signing, verification, and encryption return `SamlError::Unsupported`.

## Next

- [Select AWS-LC or FIPS](../guides/crypto-provider.md).
- [Check the available Cargo features](../reference/features.md).
