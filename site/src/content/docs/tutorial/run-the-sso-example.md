---
title: "Run the example"
description: "Run a SAML login locally and check the identity that the service provider accepts."
---

Run a service provider (SP) and an identity provider (IdP) in one process.
The [SSO example](https://github.com/salasebas/saml-rs/blob/main/examples/sso.rs)
passes POST form fields between them without a browser or web server.

## Run it

With the latest stable Rust, run this command from the root of a `main`
checkout. For [Rust 1.89](#run-on-rust-189), use the commands below instead.

```sh
cargo run -p saml-rs --example sso
```

The SP prints a new request ID on each run. Check the last four lines.

```text
IdP <- request issuer  = https://sp.example.com/metadata
SP  <- authenticated   = alice@example.com
SP  <- mail            = alice.work@example.com
SP  <- roles           = reader, editor
```

The IdP identifies the SP that sent the request. The SP verifies the
response and prints the user's `NameID`, required mail address, and optional roles.

### Run on Rust 1.89

The checkout's `Cargo.lock` may pin dependencies that require newer Rust.
With rustup and Rust 1.89 installed, run these commands from the repository
root. Keep the changes to `Cargo.lock` local.

```sh
CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo +1.89 update
cargo +1.89 run -p saml-rs --example sso
```

## Decline a login

Run the same example with the IdP set to decline the request.

```sh
cargo run -p saml-rs --example sso -- --deny
```

The SP reports the status without creating a session. Check the last line.

```text
SP  <- login denied    = RequestDenied
```

## Replay storage and metadata trust

The example imports unsigned metadata and discards replay IDs when it exits.
In your application, verify signed metadata with a
certificate you trust independently of the XML. Share the replay cache
across requests.

## Next

- [Accept a login as a service provider](../guides/service-provider-sso.md).
- [Issue a login as an identity provider](../guides/identity-provider-sso.md).
