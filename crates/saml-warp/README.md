# Mount SAML filters in a Warp application

Use Rust 1.89 or newer, Tokio 1 and
Warp 0.4.3 or later in the 0.4 series. Enable Warp's `server` feature to run
the host. The [example](examples/warp_contract.rs) uses the same account
store for login, protected requests and both logout routes.

Run `cargo add saml-warp`. Use the same release of `saml-rs`.

## Run the example

Run the [in-memory browser example](examples/browser.rs) with
`cargo run --locked -p saml-warp --example browser`. It posts a login
request, submits the IdP's SimpleSign response with the browser cookie,
and prints `303 See Other https://app.example/account`.

Follow the [browser suite setup](../../examples/e2e/adapters.md) for Node,
pnpm, Chromium, uv and xmlsec1. Run these commands at the workspace root.

```sh
cargo test --locked -p saml-warp
cd examples/e2e
SAML_CONTRACT_HOST="cargo run --locked -p saml-warp --example warp_contract --" pnpm exec playwright test -c adapters.config.ts
```

The suite starts both Warp roles on loopback, pipes in PySAML2 metadata
and stops the processes after nine cases. To inspect SP metadata alone,
run this from the root and open http://localhost:14980/saml/metadata.
Press Ctrl-C to stop.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata | cargo run --locked -p saml-warp --example warp_contract -- sp
```

The keys, decision cookie and session count are test fixtures. In production,
authenticate users, provision trusted metadata and keys, protect logout
against CSRF and set secure session cookies in your application.

## Compose the SP with protected routes

Create one `Arc<Sp>` with the public mount URL, trusted IdP and signing
credentials. Use HTTPS without a trailing slash. Loopback also accepts HTTP.
For a base of `https://app.example/saml`, mount the filters like this.

```rust,ignore
let store = sessions.clone();
let saml = sp.routes_with_logout(move |login| {
	let store = store.clone();
	async move { sign_in(login, &store).unwrap_or_else(Reply::into_response) }
})?;
let app = saml.or(account).or(local).or(logout);
```

For metadata, Redirect login and POST ACS alone, replace `routes_with_logout`
with `routes` and keep the same closure.
For login only, pass `LoginOptions::default().without_single_logout_service()`
to `Sp::with_login_options`. This omits `/slo` from metadata and makes
`routes_with_logout` return an error. If you register `sp.slo()`
separately, keep the default advertisement.

Mount each group once at the app root. Use nonempty path segments with
ASCII letters, digits or
`-._~`. Register SimpleSign, unsolicited login and Artifact separately
when enabled. Keep individual handlers for custom paths and tenants.

Start at `/saml/login?return_to=/account`. The SP stores the local target,
then redirects to the IdP. The POST callback matches RelayState and a
separate Secure, HttpOnly, SameSite=None cookie. The `__Host-` name must
match byte for byte. A missing cookie returns HTTP 403 and a repeated one
returns HTTP 400. The SP consumes the attempt before verification. Start
again after a verification failure.

Only a verified login reaches `sign_in`. Link the subject at the trusted
issuer to an authorized account before creating a session. Set your cookie
on `login.redirect()`. The adapter appends its clearing cookie. Check the
account cookie against the store on every protected request. Revoke it on
local logout.

Reserve the callback paths before any catch-all route. The ACS and SLO
filters return HTTP replies for failures on matched paths. Warp's
[`or` and `recover`](https://docs.rs/warp/0.4.4/warp/trait.Filter.html)
can still handle unrelated routes. By default, the ACS reads at most
1 MiB of form data into memory and accepts up to 32 fields. It rejects repeated
binding fields, encoded bodies and ambiguous content types.

## Configure logout

Mount `sp.slo()` at `/saml/slo`. The default binding is Redirect. To use
POST or SimpleSign, pass `LoginOptions::default().with_logout_binding(binding)`
to `Sp::with_login_options`. Choose a binding that the IdP advertises.

For IdP requests, call `sp.with_logout_hooks(LogoutHooks::new(sessions))`
before wrapping the SP in an `Arc`. Without hooks, the SP rejects peer
requests. The [example store](../saml-web/examples_support/sessions.rs)
implements `LogoutSessions`. Its `revoke` method checks the issuer and subject
of each session with `matches_sp_session`. It removes matching sessions and
records outstanding logouts under one lock. Both login flows check these
records. Check them again when you commit a session to cover a concurrent
logout. Share the records across replicas of the same connection.

Mount `sp.local_logout(clear_cookie, revoke)` under the same prefix.
POST to `/saml/logout` with a matching Origin and an optional local
`return_to` query parameter. The filter checks both before it calls
`revoke` on a blocking worker. Use the headers to revoke the local session.
Return `Ok(None)` for a local redirect or `Ok(Some(subject))` to start
federated logout. The filter clears the cookie even if the start fails.
If you already revoke the session in your own route, call
`sp.logout(subject).await` and clear your cookie there.

After the IdP confirms full logout, Warp calls `LogoutSessions::completed`.
By default it redirects to the stored path or returns `Signed out` if the
request had no path. To choose the response, call `sp.on_logout_complete`
before you wrap the SP in `Arc`. The callback receives the validated local
URL or `None`. Warp appends the clearing cookie to your response.
Partial logout returns 403 and a peer refusal returns 400. Neither calls
the completion hooks. Keep the local session revoked in every case.

To show your own error page, use `Filter::map` on the matched routes.
Match on `response.status()` and replace the body in place to keep the
status and cookies. A Warp rejection can let another `or` branch handle
the request. See `error_page` in the [contract example](examples/warp_contract.rs).

## Choose login bindings

To resume a [private operation](../saml-web/README.md#private-login-context),
use `sp.login_with_context(options, context_filter)`.
Supply a filter that selects one server-side `String` per request.
Check `login.context_id()` against the verified account before continuing.
Upgrade all callback replicas before enabling IDs.

Replace `sp.login()` with `sp.login_with(options)`. Choose
`StartSso::redirect()`, `StartSso::post()` or `StartSso::simple_sign()`.
Set authentication requirements such as `.force_authn(ForceAuthn::Required)`
on the request. Warp replaces any supplied RelayState with a fresh token.

For SimpleSign responses, pass `LoginOptions::default().allow_simple_sign()`
to `Sp::with_login_options`. Mount `sp.simple_sign_acs(sign_in)?` alongside
`sp.acs(sign_in)`. Request `.response_binding(SsoResponseBinding::SimpleSign)`
to receive the response at `/simple-sign`. Ordinary POST uses `/acs`.

For IdP-initiated POST, enable `.allow_unsolicited_login()` and mount
`sp.unsolicited_acs(decide)?` at `/unsolicited`. This flow lacks browser
correlation. Require a separate account decision before creating a session.
The handler receives a verified `SsoSession`. Choose a local destination
independently of RelayState. A failed solicited login never enters this handler.

## Serve IdP requests

Wrap `Idp::new(idp, trusted_sp)` in an `Arc`. Combine `idp.metadata()` with
`idp.sso(decide)` at the configured prefix. The example requires signed
Redirect requests. The filter checks the request and published HTTPS POST
endpoint before calling `decide` with the request and headers. Return
`SsoOutcome::Success` or `SsoOutcome::request_denied()` for a signed POST.

For custom routes, call `Idp::with_mount(base, config, trusted_sp)?` with
an HTTPS URL and the result of `build_config()`. Mount the same filters
under that prefix. Configure Redirect, POST and SimpleSign in the IdP
metadata. Give the two POST bindings distinct paths. Use
`.allow_simple_sign_responses()` before wrapping the IdP in an `Arc` to
enable SimpleSign replies. The filter answers protocol refusals before
it calls your decision handler.

## Exchange artifacts

Run the [artifact example](examples/warp_artifacts.rs) with
`cargo run --locked -p saml-warp --example warp_artifacts`. It exercises
GET and POST in both directions with in-memory SOAP transports.

Pass `SpArtifacts` to `Sp::with_artifacts` and `IdpArtifacts` to
`Idp::with_artifacts`. For request artifacts, publish a distinct IdP SSO
path for `idp.sso(decide)`. Start login with
`sp.login_with(StartSso::artifact(delivery))`. Mount `sp.resolve()` at
`/resolve` under the SP prefix. Require mutual TLS and insert an
`AuthenticatedSoapPeer` request extension from the authenticated client
identity. Never derive that identity from browser fields or the SOAP body.

For response artifacts, mount `sp.artifact_acs(sign_in)?` under the SP
prefix and request `.response_binding(SsoResponseBinding::Artifact)`.
Publish and mount `idp.resolve()` at `/resolve` under the IdP prefix.
Serve this endpoint over HTTPS. The IdP checks the SP signature.
Both SOAP filters accept POST with `text/xml`.

Each role has a separate cache for 65,536 received artifacts.
If you run replicas, share the cache with
`SpArtifacts::replay_cache` and `IdpArtifacts::replay_cache`. See
[how the adapters store artifacts](../saml-web/README.md#http-artifact-coverage).

## Set request and connection limits

Warp reads up to 1 MiB per form or SOAP request by default, with no read
deadline. Pass `BodyLimits::new(bytes, Some(duration))?` to
`Sp::with_body_limits` or `Idp::with_body_limits` before mounting the filters.
SOAP keeps a 1 MiB ceiling even with a higher form limit.
Enable Tokio's time driver for deadlines. Warp returns 413 when the body
exceeds the byte limit and 408 when reading the whole body takes too long.

Pass `SpSetup` to `Sp::from_config` to set limits per connection.
`concurrency` bounds simultaneous blocking SAML jobs. By default the host
controls concurrency. When all slots are busy, Warp returns 503 before
consuming a pending attempt. Artifact callbacks use a separate
pool of the same size. Local logout still revokes the session first.

`pending_lifetime` sets the lifetime of login and logout attempts and their
cookies in whole seconds. `clock_skew` sets the validation tolerance, which
defaults to five minutes. `replay_retention` sets the fallback for messages
without an expiry.

## Differences from Axum

Warp uses filters and host callbacks. A refused login returns 403 instead
of Axum's default protocol error page with status 200. The host owns local
logout and the decision to start federated logout.

By default, each SP holds 4,096 pending logins and 4,096 pending
logouts for five minutes. Each role has 16,384 replay entries. Logout
responses without an expiry use a one-hour fallback. Restarting loses this
state. You can persist application sessions separately.

Rate-limit new login attempts at your proxy or in your application.
Abandoned attempts can fill the pending store and block new logins.

## Route tenants and rotate keys

Store boxed filters that return `Response` in `TenantRegistry`. Include
account and logout routes. Pass the resolver and the original HTTP request
to `tenant_routes` at the service boundary before dispatching any filters.
See the [runnable example](examples/warp_tenants.rs) and
[rotation and isolation rules](../saml-web/README.md#live-tenants).

## Share state across replicas

Configure [pending and replay stores](../saml-web/README.md#storage-coverage)
before mounting the SP or IdP. The example uses memory unless you set
`SAML_REDIS_URL`. To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-warp --features redis --example warp_contract -- sp
```

## Observe login and logout

Call [`Sp::on_event`](../saml-web/README.md#observe-sp-routes) before
mounting the SP. The [browser example](../../examples/e2e/adapters.md#run-all-four-hosts)
reports each completed step. Use `event.outcome.action()` for a suggested
operator check when a step fails.
