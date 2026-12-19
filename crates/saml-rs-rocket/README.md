# SAML for Rocket

This unpublished workspace crate uses Rust 1.89 or newer and Rocket 0.5.4.
Use a path dependency. The core has no Rocket dependency.

## Run both roles

The [example](examples/rocket_contract.rs) runs an SP or an IdP. It reads
trusted peer metadata from stdin. From the checkout root, start the SP alone
to inspect `http://localhost:14980/saml/metadata`.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  cargo run --locked -p saml-rs-rocket --example rocket_contract -- sp
```

Stop it before running the [Chromium suite](../../examples/e2e/adapters.md).
Follow its setup steps, then run these commands from the checkout root.

```sh
cargo test --locked -p saml-rs-rocket
cargo build --locked -p saml-rs-rocket --example rocket_contract
export SAML_CONTRACT_HOST="$PWD/target/debug/examples/rocket_contract"
cd examples/e2e
SAML_CONTRACT_OFFSET=25000 pnpm exec playwright test -c adapters.config.ts
```

The offset moves all six ports away from the Axum and Actix runs. The
signed callback test requires a crypto provider, enabled by default.
The example uses public keys, a test cookie for the IdP decision and a
session counter. Run it only on loopback. For a deployment, use HTTPS,
authenticate the user, verify metadata trust before registration, protect
logout against CSRF and enforce session expiry and revocation in your app.

## Mount an SP

Pass the public URL of the mount without a trailing slash to `Sp::new`.
Supply the trusted IdP descriptor and your signing credentials. Register the
SP alongside your own managed state. The example uses this arrangement.

```rust,ignore
let sp = Sp::new("https://app.example/saml", idp, credentials)?;
let app = rocket::build()
    .manage(sessions)
    .manage(sp)
    .mount("/saml", Sp::routes())
    .mount("/saml", routes![acs, logout])
    .mount("/", routes![account, local]);
```

`GET /saml/login?return_to=/account` redirects to the IdP. The adapter stores
the local target and pending request for five minutes. The browser gets an
independent Secure, HttpOnly, SameSite=None cookie per attempt. The POST
handler takes a required `VerifiedLogin` data guard. Authorize the verified
subject before setting your own session cookie and returning
`login.redirect()`. The example links only Alice's NameID at its trusted IdP.

Reserve the ACS path for this handler across all methods. Rocket can
[reinterpret a form POST](https://rocket.rs/guide/v0.5/requests/#reinterpreting)
before routing. Omit route format filters and guards that forward on failure.
Keep the data guard mandatory. Its errors end routing, including 415 for the
wrong content type, 413 for truncated bodies and 400 for malformed forms.
Set `limits.saml` in Rocket to override the `forms` limit. The guard accepts
only `SAMLResponse` and `RelayState`. Rocket discards cookie changes when it
runs an error catcher. A consumed request stays consumed on the server.

Local logout revokes the account session. For SP-initiated federated logout,
also pass the revoked subject to `Sp::logout`. The adapter verifies the
Redirect response at `/slo` and retains replay claims for an hour when the
response has no expiry.

## Mount an IdP

Manage `Idp::new(config, trusted_sp)?`, mount `Idp::routes()` for metadata
and register your GET handler at the configured Redirect endpoint. Require
signed requests in the core policy as in the example. The `IdpLogin` guard
checks the request before the handler runs. Call `respond` with the approved
assertion or `SsoOutcome::request_denied()` to send a signed POST.

## Scope and storage

Unlike the Axum adapter, this integration uses Rocket guards and responders
and has no Redis backend, artifact binding, unsolicited login, IdP-initiated
logout or tenant router. It supports one peer per role. Each SP holds up to
1,024 pending logins and 1,024 pending logouts. Each role keeps up to 10,000
replay entries. Restarting the process loses these records. Use one process
and keep account sessions in a store you control. Multiple workers in
different processes would need atomic shared pending and replay storage.
