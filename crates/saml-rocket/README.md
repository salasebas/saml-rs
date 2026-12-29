# SAML for Rocket

Use Rust 1.89 or newer and Rocket 0.5.4.
The core has no Rocket dependency.

Run `cargo add saml-rocket`. Use the same release of `saml-rs`.

## Run both roles

The [example](examples/rocket_contract.rs) runs an SP or an IdP. It reads
trusted peer metadata from stdin. From the checkout root, start the SP alone
to inspect `http://localhost:14980/saml/metadata`.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  cargo run --locked -p saml-rocket --example rocket_contract -- sp
```

Use `sp-extended` instead of `sp` to advertise SimpleSign and unsolicited
callbacks. To exercise the POST, Redirect, and SimpleSign bindings with both Rocket
roles in memory, run the [contract tests](examples/rocket_contract/tests.rs).

```sh
cargo test --locked -p saml-rocket --example rocket_contract
```

Stop the SP before running the [Chromium suite](../../examples/e2e/adapters.md).
Follow its setup steps, then run these commands from the checkout root.

```sh
cargo test --locked -p saml-rocket
cargo build --locked -p saml-rocket --example rocket_contract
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
let sp = Sp::new("https://app.example/saml", idp, credentials)?
    .with_logout_hooks(LogoutHooks::new(sessions.clone()));
let saml_routes = sp.routes_with_logout();
let app = rocket::build()
    .manage(sessions)
    .manage(sp)
    .mount("/saml", saml_routes)
    .mount("/saml", routes![acs, logout])
    .mount("/", routes![account, local]);
```

`GET /saml/login?return_to=/account` redirects to the IdP. The adapter stores
the local target and pending request for five minutes by default. The browser gets an
independent Secure, HttpOnly, SameSite=None cookie per attempt. The POST
handler takes a required `VerifiedLogin` data guard. Authorize the verified
subject before setting your own session cookie and returning
`login.redirect()`. The example links only Alice's NameID at its trusted IdP.

The callback matches the cookie's `__Host-` name byte for byte in the
`Cookie` headers. A missing cookie returns HTTP 403 and a repeated one returns
HTTP 400. Rocket drops each `Cookie` header that is not valid UTF-8 before the
adapter sees it. A login fails with HTTP 403 when the dropped header held its
cookie. Rocket's local test client sends cookies without a header, and then
the adapter reads them from `CookieJar`.

To resume a [private operation](../saml-web/README.md#private-login-context),
use `sp.login_with_context(jar, path, options, id).await`.
Check `login.context_id()` against the verified account before continuing.
Upgrade all callback replicas before enabling IDs.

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

## Bound requests and SP work

Set `limits.saml-soap` to lower the 1 MiB SOAP body limit independently of
`limits.saml`. To return 408 when a form or SOAP data guard stalls, register
`saml_rocket::BodyReadTimeout::new(Duration::from_secs(10))?` with
`rocket::build().manage(...)`. The adapter sets no deadline by default.
Rocket can read the start of a form before routing. Set a proxy deadline
to cover that time too.

Pass `SpSetup` to `Sp::from_config` to tune each connection.

- `concurrency(n)` rejects excess work with 503 before consuming a pending
  request. Clones share slots. Artifact callbacks use a separate
  pool of the same size. By default there is no per-connection cap.
  Rocket still schedules up to six login preparations across tenants on
  blocking threads. Request artifact issuance stays inline.
- `pending_lifetime(duration)` sets the login and logout cookie and store
  lifetime in whole seconds. It does not extend SAML validity.
- `clock_skew(skew)` sets the tolerance for browser callbacks. The default
  is five minutes.
- `replay_retention(duration)` sets fallback replay retention. The default
  is one hour.

## Mount single logout

For login only, pass `LoginOptions::default().without_single_logout_service()`
to `Sp::with_login_options`. Then `sp.routes_with_logout()` mounts only metadata
and login. Mount your ACS separately. The static `Sp::routes()` always includes
a Redirect logout response route.

Use `sp.routes_with_logout()` instead of `Sp::routes()` to accept IdP requests
or form responses. Redirect uses GET and reserves HEAD at `/slo`. Form
bindings use POST. The original `Sp::routes()` accepts only Redirect responses.
Use `LoginOptions::with_logout_binding` to select POST or SimpleSign for
both directions. The adapter checks the method and binding before it
consumes a pending response.

Require the `LocalLogout` request guard on `POST /saml/logout`. The guard
checks for one matching Origin and validates the optional `return_to` query
parameter before the handler runs. Call `start.revoke(...).await` to revoke
the account, remove its cookie, and return the stored logout subject.
Return `None` for local logout only. Return the `LogoutReply` directly so
Rocket sends the cookie removal even if the federated request fails.
By default, full success redirects to the stored path or displays "Signed out"
when you omit the path.

Use `Sp::on_logout_complete` to return your own Rocket `Responder`.
After a verified SP-initiated logout succeeds, the adapter calls
`LogoutSessions::completed` and then passes your callback the validated
`Option<Redirect>`. The [logout tests](examples/rocket_contract/logout.rs)
use `rocket::Either` to follow the redirect or show an HTML page without a
return path. Local logout, partial logout, refusal and replay skip both callbacks.

Register a [Rocket catcher](examples/rocket_contract.rs) on the SAML mount
to handle errors by HTTP status. A verified peer refusal invokes the 403
catcher. Rocket discards the pending cookie deletion, but the server has
consumed the request. Partial logout returns an explicit 403 response that
bypasses the catcher and deletes the correlation cookie.

If your application already handles CSRF and revocation, pass the revoked
subject to `sp.logout_async(jar, &subject).await`. The synchronous
`Sp::login` and `Sp::logout` only work with the default local store.

To accept IdP requests, implement `LogoutSessions` for this connection
and register it with `Sp::with_logout_hooks`. The adapter verifies the
request and claims its replay entry before calling `revoke`. Revoke matching
sessions and save outstanding logouts in the same transaction. Both login
guards check outstanding logouts. Repeat the check when you commit a session
to cover concurrent revocation. The [example store](../saml-web/examples_support/sessions.rs)
uses one lock for these operations. Share the records across replicas in
production. The adapter calls `completed` only after full SP-initiated success.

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

For an [async account lookup](examples/rocket_contract/decision.rs), use
`request.decide_async(async |received| { ... }).await`. Return an
`SsoOutcome` on success. Rocket signs the response and stores any artifact
on a blocking worker. A policy error stops delivery. Both callbacks skip
protocol refusals and keep the tenant selected before authentication.
Git users can drop the lifetime from `IdpRequest` and `IdpLogin`.

Check `received.authentication()` before relying on request data. Authenticate
the user separately. The [session example](../../examples/axum-idp/src/policies/session.rs)
checks ForceAuthn, IsPassive and the requested authentication context.
For a requested subject, compare its `name_id()` with the authenticated
account using `strongly_matches`. Deny unsupported identifiers and mismatches.

## Mount HTTP-Artifact

Run the [in-memory example](examples/rocket_artifacts.rs) from the repository root.

```sh
cargo run --locked -p saml-rocket --example rocket_artifacts
```

Use `Sp::with_artifacts` and `Idp::with_artifacts` to enable each direction
separately. For request artifacts, configure `SpArtifacts::issue_requests`
and `IdpArtifacts::resolve_requests`. Give the IdP a distinct artifact SSO
endpoint. Mount `IdpRequest` there. For response artifacts, configure
`IdpArtifacts::issue_responses` and `SpArtifacts::resolve_responses`.
Mount `VerifiedLogin` at the SP's `/artifact` path. Both endpoints take
a required request guard on GET and a required data guard on POST.
Reserve HEAD on both paths with a handler that returns 405. Otherwise
Rocket retries HEAD as GET and can redeem the artifact.

On each issuer, mount a POST handler at the advertised resolution service
with a required `SoapRequest` data guard. Return the `SoapResponse` from
`Sp::answer` or `Idp::answer`. Require HTTPS. The IdP verifies signed
resolution requests. The SP requires an `AuthenticatedSoapPeer` from
your host's authenticated channel, such as mutual TLS. The example
simulates this channel in memory. Never use its fixed identity on a network.

Each role has a separate cache for 65,536 received artifacts.
If you run replicas, share the cache with
`SpArtifacts::replay_cache` and `IdpArtifacts::replay_cache`. See
[how the adapters store artifacts](../saml-web/README.md#http-artifact-coverage).

## Scope and storage

This integration uses Rocket guards and responders.
By default, each SP holds up to
1,024 pending logins and 1,024 pending logouts. Each role keeps up to 10,000
replay entries. Restarting the process loses these records. Store account sessions separately.

Rate-limit new login attempts at your proxy or in your application.
Abandoned attempts can fill the pending store and block new logins.

## Route tenants and rotate keys

Manage `registry.resolver()` for `Sp` or `Idp` and mount `Sp::tenant_routes()`
at each SP prefix to select the logout binding per request. Use `Tenant<Sp>` in host handlers. The SAML data guards
reuse that selection. A configured resolver takes precedence over fixed state.
See the [runnable example](examples/rocket_tenants.rs) and
[rotation and isolation rules](../saml-web/README.md#live-tenants).

## Share state across replicas

Configure [pending and replay stores](../saml-web/README.md#storage-coverage)
before mounting the SP or IdP. Configured stores return 400 for an absent or
expired relay and secret pair. The default store returns 403 when it finds
the secret but the relay differs or the attempt expired.

The example uses memory unless you set
`SAML_REDIS_URL`. To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-rocket --features redis --example rocket_contract -- sp
```

## Observe login and logout

Call [`Sp::on_event`](../saml-web/README.md#observe-sp-routes) before
mounting the SP. The [browser example](../../examples/e2e/adapters.md#run-all-four-hosts)
reports each completed step. Use `event.outcome.action()` for a suggested
operator check when a step fails.
