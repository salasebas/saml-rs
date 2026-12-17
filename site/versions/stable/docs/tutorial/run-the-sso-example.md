---
title: "Run the example"
description: "Run a signed SSO exchange between a service provider and an identity provider in one process."
---

The example logs in `alice@example.com`. It passes HTTP-POST form fields between a service provider (SP) and an identity provider (IdP) without opening a browser.

## Run it

Use the current stable Rust toolchain or [follow the Rust 1.89 steps](#run-on-rust-189). From the root of a `v0.9.0` checkout, run

```sh
cargo run -p saml-rs --example sso
```

The program prints a new request ID on each run, then the request issuer. The last line shows the identity the SP accepted.

```text
SP  <- authenticated   = alice@example.com
```

### Run on Rust 1.89

The checkout's `Cargo.lock` may pin dependencies that require newer Rust. Select Rust 1.89 with `rustup override set 1.89` if you use rustup.

Resolve compatible dependencies and run the example. Keep the changes to `Cargo.lock` local.

```sh
CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo update
cargo run -p saml-rs --example sso
```

## Replay storage and metadata trust

The example trusts unsigned metadata and keeps replay IDs in memory for one run. In production, pin the metadata signing certificate and share the replay cache across requests.

## Next

- [Accept a login as an SP](../guides/service-provider-sso.md).
- [Issue a response as an IdP](../guides/identity-provider-sso.md).
- [Read the example source](https://github.com/salasebas/saml-rs/blob/v0.9.0/examples/sso.rs).
