---
title: "Install"
description: "Add saml-rs from the main branch with Rust 1.89 or newer."
---

Use Rust 1.89 or newer. In your application's package directory, add the
version from `main` that these guides use.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main
```

Import the crate as `saml_rs`. By default, RustCrypto provides signing,
verification, and encryption.

Without a crypto provider, signing, verification, and encryption return
`SamlError::Unsupported`. If you only need to build unsigned messages or
parse metadata, use this command instead.

```sh
cargo add saml-rs --git https://github.com/salasebas/saml-rs.git --branch main --no-default-features
```

## Next

- [Accept a login as a service provider](../guides/service-provider-sso.md).
- [Issue a login as an identity provider](../guides/identity-provider-sso.md).
- [Choose AWS-LC or FIPS](../guides/crypto-provider.md).
- [Check the available Cargo features](../reference/features.md).
