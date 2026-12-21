# Switch to the shorter web crate names

The new packages start at 0.10.0. You can switch before upgrading the core.
Cargo treats each name as a separate package, so updating the version alone
keeps you on the old package.

1. Replace the dependency names in each Cargo.toml. Keep your features and
   update any feature references such as `saml-rs-axum/redis` to `saml-axum/redis`.
2. Update Rust imports and qualified paths. For example, change
   `use saml_rs_axum::Saml;` to `use saml_axum::Saml;`.
3. Update package selectors in scripts and CI, then run your tests.

| Old package | New package | Rust path |
| --- | --- | --- |
| `saml-rs-web` | `saml-web` | `saml_web` |
| `saml-rs-axum` | `saml-axum` | `saml_axum` |
| `saml-rs-actix-web` | `saml-actix-web` | `saml_actix_web` |
| `saml-rs-rocket` | `saml-rocket` | `saml_rocket` |
| `saml-rs-warp` | `saml-warp` | `saml_warp` |

Keep your Redis namespace. The Redis key prefix and Axum's pending request
key format stay the same so existing requests can finish during a rollout.
