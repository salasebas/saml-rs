# Mount SAML filters in a Warp application

Use this unpublished workspace crate with Rust 1.89 or newer, Tokio 1 and
Warp 0.4.3 or later in the 0.4 series. Enable Warp's `server` feature to run
the host. The [example](examples/warp_contract.rs) uses the same account
store for login, protected requests and both logout routes.

## Run the example

Run the [in-memory browser example](examples/browser.rs) with
`cargo run --locked -p saml-rs-warp --example browser`. It posts a login
request, submits the IdP's SimpleSign response with the browser cookie,
and prints `303 See Other https://app.example/account`.

Follow the [browser suite setup](../../examples/e2e/adapters.md) for Node,
pnpm, Chromium, uv and xmlsec1. Run these commands at the workspace root.

```sh
cargo test --locked -p saml-rs-warp
cd examples/e2e
SAML_CONTRACT_HOST="cargo run --locked -p saml-rs-warp --example warp_contract --" pnpm exec playwright test -c adapters.config.ts
```

The suite starts both Warp roles on loopback, pipes in PySAML2 metadata
and stops the processes after nine cases. To inspect SP metadata alone,
run this from the root and open http://localhost:14980/saml/metadata.
Press Ctrl-C to stop.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata | cargo run --locked -p saml-rs-warp --example warp_contract -- sp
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
let acs = sp.acs(move |login| {
	let store = store.clone();
	async move { sign_in(login, &store).unwrap_or_else(Reply::into_response) }
});
let saml = warp::path("saml").and(sp.metadata().or(sp.login()).or(acs).or(sp.slo()));
let app = saml.or(account).or(local).or(logout);
```

Start at `/saml/login?return_to=/account`. The SP stores the local target,
then redirects to the IdP. The POST callback matches RelayState and a
separate Secure, HttpOnly, SameSite=None cookie. It consumes the attempt
before verification. Start again after a verification failure.

Only a verified login reaches `sign_in`. Link the subject at the trusted
issuer to an authorized account before creating a session. Set your cookie
on `login.redirect()`. The adapter appends its clearing cookie. Check the
account cookie against the store on every protected request. Revoke it on
local logout. For federated logout, also pass the revoked subject to
`sp.logout(subject).await`. The SP verifies the Redirect response at
`/saml/slo` and returns 403 for partial success.

Reserve the callback paths before any catch-all route. The ACS and SLO
filters return HTTP replies for failures on matched paths. Warp's
[`or` and `recover`](https://docs.rs/warp/0.4.4/warp/trait.Filter.html)
can still handle unrelated routes. The ACS reads at most 1 MiB of form
data into memory and accepts up to 32 fields. It rejects repeated binding
fields, encoded bodies and ambiguous content types.

## Choose login bindings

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

## Differences from Axum

Warp uses filters and host callbacks. A refused login returns 403 instead
of Axum's default protocol error page with status 200. The host owns local
logout and the decision to start federated logout. Warp supports one peer
per role. It lacks Axum's artifacts, peer-initiated logout, live tenant
routing, events and configurable concurrency and read limits.

By default, each SP holds 4,096 pending logins and 4,096 pending
logouts for five minutes. Each role has 16,384 replay entries. Logout
responses without an expiry use a one-hour fallback. Restarting loses this
state. You can persist application sessions separately.

## Share state across replicas

Configure [pending and replay stores](../saml-rs-web/README.md#storage-coverage)
before mounting the SP or IdP. The example uses memory unless you set
`SAML_REDIS_URL`. To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-rs-warp --features redis --example warp_contract -- sp
```
