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

## Storage and scope

Each SP keeps up to 4,096 pending logins and 4,096 pending logouts for five
minutes. A callback needs both RelayState and a browser secret. It consumes
the matching entry once, even if verification then fails. Start again after
a failure. Each role has a replay cache with a limit of 16,384 entries.
Logout responses without expiry use an hour of replay protection.

Workers share these stores within one process. Restarting loses the state.
Use a single process and supply your own session expiry and revocation policy.
The example keeps sessions until logout or shutdown.

Compared with [Axum](../saml-rs-axum/README.md), this adapter uses Actix
handlers and `web::block`. It supports Redirect login requests, POST responses,
and SP-initiated Redirect logout. It has no Redis backend, tenant routing,
artifact binding, unsolicited login, or IdP-initiated logout.
