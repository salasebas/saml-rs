# Mount SAML in Actix Web

Use Rust 1.89 or newer and Actix Web 4.11 or later in the 4.x series.
The lockfile selects Actix Web 4.24.2.

Run `cargo add saml-actix-web`. Use the same release of `saml-rs`.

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
3. Build `let routes = Sp::routes_with_logout(sp, acs)?;` before starting
   the server. Register `App::new().service(routes())` in each worker.
   The scope uses the public path and carries the shared SP. It serves
   metadata, Redirect login, POST ACS and the configured GET or POST at
   `/slo`. In your `acs` handler, pass the ordered form fields to `Sp::acs`.
   Check the verified issuer and subject against your account policy.
   Create a session only on approval. Add your cookies to `login.redirect()`.
4. Append `routes().route("/logout", web::post().to(logout))` inside
   `service`. Pass same-origin POST requests at `/logout` to `Sp::local_logout`.
   Revoke the session in the callback. Return its saved subject for
   federated logout or `None` for local logout. Append a clearing cookie
   to the returned response even if the adapter failed to start logout.
5. To run an IdP, configure a core `IdentityProvider` and trusted `SpDescriptor`.
   Share `Idp::new` the same way. Mount `Idp::metadata` and call `Idp::sso`
   at the advertised Redirect endpoint. The example requires signed requests.
   Authenticate the user and return a success assertion or a failure status.

The callback matches the attempt's `__Host-` cookie name byte for byte in the
raw `Cookie` headers. A missing cookie returns HTTP 403 and a repeated one
returns HTTP 400.

## Enable additional browser bindings

Use `Sp::routes(sp, acs)?` for metadata, Redirect login and POST ACS alone.
For login only, pass `LoginOptions::default().without_single_logout_service()`
to `Sp::with_login_options`. This omits `/slo` from metadata and makes
`routes_with_logout` return an error. If you register `Sp::slo` or `Sp::slo_form`
separately, keep the default advertisement.

Mount each group once at the app root. Use nonempty path segments with
ASCII letters, digits or
`-._~`. Register SimpleSign, unsolicited login and Artifact separately
when enabled. Keep individual handlers for custom paths and tenants.

Run `cargo test -p saml-actix-web --test browser` to exchange signed forms
between both roles. To expose the extra routes in the loopback example,
set `SAML_EXTRA_BINDINGS=1` when you start each role. The SP starts a POST
request with `ForceAuthn` at `/saml/post`. At `/saml/simple`, it requests
SimpleSign in both directions. The peer must advertise the chosen binding.
Use an HTTPS peer for all outbound forms, even when you run the example on
loopback. HTTP on loopback is available for Redirect requests.

To resume a [private operation](../saml-web/README.md#private-login-context),
use `Sp::login_with_context(state, req, options, id).await`.
Check `login.context_id()` against the verified account before continuing.
Upgrade all callback replicas before enabling IDs.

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

## Handle Single Logout

The example uses Redirect for requests and responses at `/slo`.
For POST or SimpleSign, select `LogoutBinding::Post` or
`LogoutBinding::SimpleSign` with `LoginOptions::with_logout_binding`.
Register `web::post().to(Sp::slo_form)` at `/slo` in place of the GET route.
Use HTTPS for both form targets.

To accept signed IdP requests, call `Sp::with_logout_hooks` with
`LogoutHooks::new(sessions)` before sharing the SP. Implement
`LogoutSessions` for one connection as in the
[example store](../saml-web/examples_support/sessions.rs).
In one transaction, revoke sessions selected by `matches_sp_session` and
save any record from `outstanding_logout()`. The adapter reads outstanding
records before verifying each login. Check them again when saving a session
so a concurrent logout cannot restore access. The hooks run on Actix
blocking workers.

For SP-initiated logout, `/logout?return_to=/goodbye` saves the local path
until a verified success. Without a path, the browser sees "Signed out".
Only full success calls `LogoutSessions::completed`. To choose the final
response, call `sp.on_logout_complete(|_| HttpResponse::Ok().body("Goodbye"))`
before sharing the SP. The callback receives the validated local URL or
`None`. Actix appends the clearing cookie to the response.

Partial logout returns 403. A peer refusal returns 400. After the adapter
consumes an attempt, use `error.as_error::<LogoutError>()` to inspect its
`outcome()`. Replace the body of `error.error_response()` to keep the
status and cookie deletion. See the [signed logout test](tests/stores.rs).
If your app already validates the request and revokes the session, call
`Sp::logout` with the saved subject.

## Storage and scope

By default, each SP keeps up to 4,096 pending logins and 4,096 pending logouts for five
minutes. A callback needs both RelayState and a browser secret. It consumes
the matching entry once, even if verification then fails. Start again after
a failure. Each role has a replay cache with a limit of 16,384 entries.
By default, logout responses without expiry use an hour of replay protection.

Rate-limit new login attempts at your proxy or in your application.
Abandoned attempts can fill the pending store and block new logins.

Pass `SpSetup` to `Sp::from_config` to set `pending_lifetime` for both
attempts and cookies, `clock_skew` for browser login and logout checks,
and `replay_retention` for replay claims without a protocol expiry.
Set `concurrency` to limit simultaneous SP jobs across workers that share
the same `web::Data<Sp>`. The adapter applies no limit by default.
When all slots are busy, the SP returns 503 before consuming the attempt.
Artifact callbacks use a separate pool of the same size.
Local logout still revokes the host session before starting SAML logout.

Workers share these stores within one process. Restarting loses the state.
Supply your own session expiry and revocation policy.
The example keeps sessions until logout or shutdown.

## Form encoding

Send UTF-8 field names and values. Actix replaces invalid UTF-8 with U+FFFD.
To avoid returning a changed `RelayState`, the adapter rejects POST, SimpleSign
and artifact forms with HTTP 400 if any name or value contains U+FFFD, even
when the sender encoded that character intentionally.

## Limit request bodies

Set `web::FormConfig::default().limit(bytes)` in Actix app data for
browser forms. SOAP handlers cap the body at 1 MiB. To lower that cap
or set a body read deadline, use [Actix middleware](tests/browser.rs)
as in `host_bounds_form_and_soap_bodies_before_handlers`. It reads
`web::Bytes` under `rt::time::timeout` with a `web::PayloadConfig` limit,
then restores the payload for the handler. This deadline ends before
verification starts.

## Exchange artifacts

Run `cargo run --locked -p saml-actix-web --example actix_artifacts`.
The [example](examples/actix_artifacts.rs) sends requests and responses by
GET and POST. Its [in-process transports](../saml-web/examples/artifacts/flow.rs)
use test keys and simulate peer authentication.

Use `Sp::with_artifacts` and `Idp::with_artifacts` to configure each direction.
For request artifacts, start login with `StartSso::artifact`. Pass GET and POST
at the advertised IdP artifact endpoint to `Idp::sso_artifact`. Mount
`Sp::resolve` for POST at the SP's resolution endpoint. Authenticate the IdP
over mutually authenticated TLS and insert `AuthenticatedSoapPeer` into the
request extensions. Derive its identity from the authenticated connection.

For response artifacts, select `SsoResponseBinding::Artifact`. Pass GET and
POST at the SP's `/artifact` to `Sp::artifact_acs`. Mount `Idp::resolve` for
POST at the advertised HTTPS resolution endpoint. The IdP verifies the SP's
signed request. Both resolvers run on blocking workers. Authenticate the
HTTPS server, reject redirects, and bound response size and time in your
transport. Start a new login if resolution fails.

Each role has a separate cache for 65,536 received artifacts.
If you run replicas, share the cache with
`SpArtifacts::replay_cache` and `IdpArtifacts::replay_cache`. See
[how the adapters store artifacts](../saml-web/README.md#http-artifact-coverage).

## Route tenants and rotate keys

Register `web::Data::new(registry.resolver())` as app data. Extract
`Tenant(sp): Tenant<Sp>` once and pass `sp` to the existing handlers.
For callbacks, take `web::Payload` and extract the form inside the handler.
Actix polls handler arguments concurrently, so a separate form argument
can reject the request before lookup completes.
Use `Tenant<Idp>` for the IdP or extract a context with host state.
See the [runnable example](examples/actix_tenants.rs) and
[rotation and isolation rules](../saml-web/README.md#live-tenants).

## Share state across replicas

Configure [pending and replay stores](../saml-web/README.md#storage-coverage)
before mounting the SP or IdP. The example uses memory unless you set
`SAML_REDIS_URL`. To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-actix-web --features redis --example actix_contract -- sp
```

## Observe login and logout

Call [`Sp::on_event`](../saml-web/README.md#observe-sp-routes) before
mounting the SP. The [browser example](../../examples/e2e/adapters.md#run-all-four-hosts)
reports each completed step. Use `event.outcome.action()` for a suggested
operator check when a step fails.
