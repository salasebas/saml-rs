# Mount SAML in Actix Web

Use Rust 1.89 or newer and Actix Web 4.11 or later in the 4.x series.
This workspace crate is unpublished. The lockfile selects Actix Web 4.24.2.

## Run both roles locally

Follow the [browser setup](../../examples/e2e/adapters.md), then run
`pnpm test:actix` from `examples/e2e`. Playwright starts the
[example](examples/actix_contract.rs) twice. Each process reads trusted
peer metadata from standard input. PySAML2 plays the opposite role.

Use the example only on loopback. It uses public keys and test credentials,
accepts the supplied metadata without a signature, and lets a cookie
simulate the IdP's account decision. In deployment, authenticate metadata,
use private credentials, and protect logout against cross-site requests.

## Add routes to your application

1. Build `Sp::new` with the public mount URL, a trusted `IdpDescriptor`,
   and signing credentials. Use HTTPS. HTTP is available for loopback tests.
2. Put the SP in `web::Data` **before** you call `HttpServer::new`.
   Clone the handle into each app alongside your session store, as in the
   [Actix state guide](https://actix.rs/docs/application/).
3. Under the mount path, register GET handlers for `/metadata`, `/login`,
   and `/slo` with `Sp::metadata`, `Sp::login`, and `Sp::slo`.
   Pass the POST form at `/acs` to `Sp::acs`. Keep repeated fields in order.
   Check the verified issuer and subject against your account policy.
   Create a session only on approval. Add your cookies to `login.redirect()`.
4. For local logout, revoke the session and clear its cookie. For federated
   logout, also pass its saved subject to `Sp::logout` and append the
   clearing cookie even if the remote logout fails.
5. To run an IdP, configure a core `IdentityProvider` and trusted `SpDescriptor`.
   Share `Idp::new` the same way. Mount `Idp::metadata` and call `Idp::sso`
   at the advertised Redirect endpoint. The example requires signed requests.
   Authenticate the user and return a success assertion or a failure status.

## Enable additional browser bindings

Run `cargo test -p saml-rs-actix-web --test browser` to exchange signed forms
between both roles. To expose the extra routes in the loopback example,
set `SAML_EXTRA_BINDINGS=1` when you start each role. The SP starts a POST
request with `ForceAuthn` at `/saml/post`. At `/saml/simple`, it requests
SimpleSign in both directions. The peer must advertise the chosen binding.
Use an HTTPS peer for all outbound forms, even when you run the example on
loopback. HTTP on loopback is available for Redirect requests.

Use `Sp::login_with` with `StartSso::redirect()`, `StartSso::post()`, or
`StartSso::simple_sign()`. Set authentication options on `StartSso`.
The adapter replaces any supplied RelayState with its own token.
To request SimpleSign responses, set
`.response_binding(SsoResponseBinding::SimpleSign)`. Build the SP with
`Sp::with_login_options` and `LoginOptions::default().allow_simple_sign()`.
Pass POSTs at `/simple-sign` under your mount to `Sp::simple_sign_acs`.
Keep plain POST responses at `/acs`.

For IdP-initiated login, enable `LoginOptions::allow_unsolicited_login`.
Register `Sp::unsolicited_acs` at `/unsolicited` with a separate account policy.
The browser has no pending request. The example checks the account and
starts a correlated login before creating a session. Never use the incoming
RelayState as a redirect. Neither solicited callback falls back to this route.

On the IdP, use `Idp::with_mount` with the public base URL, an `IdpConfig`
with signing credentials, and trusted SP metadata. Register `Idp::sso`
for GET and `Idp::sso_form` for POST. Give POST and SimpleSign distinct paths
under the mount. Actix passes the form as `web::Form<Vec<(String, String)>>`.
Check the request authentication and honor fresh or passive authentication
requirements before issuing an assertion. The IdP answers protocol refusals
before it calls your handler. Enable `Idp::allow_simple_sign_responses` only
for a peer with a published SimpleSign consumer.

## Storage and scope

By default, each SP keeps up to 4,096 pending logins and 4,096 pending logouts for five
minutes. A callback needs both RelayState and a browser secret. It consumes
the matching entry once, even if verification then fails. Start again after
a failure. Each role has a replay cache with a limit of 16,384 entries.
Logout responses without expiry use an hour of replay protection.

Workers share these stores within one process. Restarting loses the state.
Supply your own session expiry and revocation policy.
The example keeps sessions until logout or shutdown.

Compared with [Axum](../saml-rs-axum/README.md), this adapter uses Actix
handlers and `web::block`. It supports SP-initiated Redirect logout.
It has no tenant routing, artifact binding, or IdP-initiated logout.

## Share state across replicas

Configure [pending and replay stores](../saml-rs-web/README.md#storage-coverage)
before mounting the SP or IdP. The example uses memory unless you set
`SAML_REDIS_URL`. To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-rs-actix-web --features redis --example actix_contract -- sp
```
