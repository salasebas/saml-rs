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

Use `sp-extended` instead of `sp` to advertise SimpleSign and unsolicited
callbacks. To exercise every request and response binding with both Rocket
roles in memory, run the [contract tests](examples/rocket_contract/tests.rs).

```sh
cargo test --locked -p saml-rs-rocket --example rocket_contract
```

Stop the SP before running the [Chromium suite](../../examples/e2e/adapters.md).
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

Use `sp.login_async(jar, path, options).await` in your own route to choose the request binding and
authentication options. The example's `/saml/login/post` asks for fresh
authentication with `StartSso::post().force_authn(ForceAuthn::Required)`.
The adapter replaces any supplied RelayState with a fresh token.

Use `Sp::with_login_options` to enable extra callbacks. Start with
`LoginOptions::default()` and select each option separately.

- `allow_simple_sign()` publishes `/simple-sign`. Require `VerifiedLogin`
  there and at `/acs`. The example's `/saml/login/simple-sign` sends
  `StartSso::simple_sign()` and requests a SimpleSign response with
  `response_binding(SsoResponseBinding::SimpleSign)`.
- `allow_unsolicited_login()` publishes `/unsolicited`. Require
  `UnsolicitedLogin` there. This POST has no browser correlation.
  Apply a separate account policy and choose a fixed local destination.
  The example checks for Alice and starts a correlated login. Only the
  solicited callback creates an account session and returns to
  `/account`. The solicited callbacks never retry as unsolicited.

Reserve each ACS path for its handler across all methods. Rocket can
[reinterpret a form POST](https://rocket.rs/guide/v0.5/requests/#reinterpreting)
before routing. Omit route format filters and guards that forward on failure.
Keep the data guard mandatory. Its errors end routing, including 415 for the
wrong content type, 413 for truncated bodies and 400 for malformed forms.
Set `limits.saml` in Rocket to override the `forms` limit. The POST guard accepts
only `SAMLResponse` and `RelayState`. SimpleSign also accepts `SigAlg`,
`Signature`, and `KeyInfo`. Rocket discards cookie changes when it
runs an error catcher. A consumed request stays consumed on the server.

Local logout revokes the account session. For SP-initiated federated logout,
pass the revoked subject to `sp.logout_async(jar, &subject).await`.
The synchronous `Sp::login` and `Sp::logout` only work with the default local store.
The adapter verifies the
Redirect response at `/slo` and retains replay claims for an hour when the
response has no expiry.

## Mount an IdP

Manage `Idp::new(config, trusted_sp)?`, mount `Idp::routes()` for metadata
and register handlers at the paths in your IdP configuration. The example
uses GET `/sso` for Redirect, POST `/post` for POST and POST `/simple-sign`
for SimpleSign. Give the two POST bindings distinct paths. Require signed
requests in the core policy. Call `Idp::allow_simple_sign_responses()` to
allow SimpleSign replies independently of the request binding.

Use `IdpRequest` as a request guard on GET and a data guard on POST.
Call `request.decide(|login| ...)` to handle protocol refusals before your
account policy runs. Inspect `login.request()` inside the closure. Call
`login.respond(...)` with an approved assertion or
`SsoOutcome::request_denied()`. The original `IdpLogin` request guard
remains available for GET handlers that return HTTP errors on refusal.

## Scope and storage

Unlike the Axum adapter, this integration uses Rocket guards and responders
and has no artifact binding, IdP-initiated
logout or tenant router. It supports one peer per role. By default, each SP holds up to
1,024 pending logins and 1,024 pending logouts. Each role keeps up to 10,000
replay entries. Restarting the process loses these records. Store account sessions separately.

## Share state across replicas

Configure [pending and replay stores](../saml-rs-web/README.md#storage-coverage)
before mounting the SP or IdP. Configured stores return 400 for an absent or
expired relay and secret pair. The default store returns 403 when it finds
the secret but the relay differs or the attempt expired.

The example uses memory unless you set
`SAML_REDIS_URL`. To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-rs-rocket --features redis --example rocket_contract -- sp
```
