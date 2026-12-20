# Integrate saml-rs

[Install from main](../../README.md#install-from-main) and
[run a login](../../README.md#try-a-login-on-main). The example uses local
test keys, unsigned metadata, and an in-memory replay cache. Pin the metadata
signer independently and share replay storage across instances in production.

## Choose a task

- [Accept a login](service-provider-sso.md) or [issue a response](identity-provider-sso.md).
- [Configure providers and import signed metadata](typed-api.md).
- [Select a crypto provider](crypto-provider.md) and [configure validation](validation-presets.md).
- [Store pending requests](features.md#serialize-pending-snapshots-with-serde).
- [Read group claims and issue AWS roles](provider-attributes.md).
- [Coordinate logout](single-logout.md) and [choose an expiry policy](logout-expiration.md).
- [Change or retire a NameID](name-id-management.md).
- [Retrieve an assertion by URI](coverage.md#assertion-retrieval-by-uri).

Check the [feature matrix](../conformance/idp-sp-operational-modes.md#feature-matrix)
and [flow records](../conformance/README.md) for other bindings and limits.

## Run on Rust 1.89

The checkout can pin dependencies that require newer Rust. With rustup and
Rust 1.89 installed, run these commands at the repository root. Keep the
lockfile changes local.

```sh
CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo +1.89 update
cargo +1.89 run -p saml-rs --example sso
```

## Switch from samlet or samlify

Both packages stopped at 0.8.3. To keep existing imports, keep the old
dependency name and set `package = "saml-rs"` in `Cargo.toml`. For example,
replace `samlet = "0.8"` with `samlet = { package = "saml-rs", version = "0.8" }`.
Preserve the version requirement, features, and any Git source. Run
`cargo check` before [upgrading](../migrations/README.md).
For `opensaml`, see the [compatibility crate](../../crates/opensaml/README.md).
