# Mount SAML filters in a Warp application

Use this unpublished workspace crate with Rust 1.89 or newer, Tokio 1 and
Warp 0.4.3 or later in the 0.4 series. Enable Warp's `server` feature to run
the host. The [example](examples/warp_contract.rs) uses the same account
store for login, protected requests and both logout routes.

## Run the example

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
data into memory and passes up to 32 fields in order, including duplicates,
to the core. It rejects encoded bodies and ambiguous content types.

## Serve IdP requests

Wrap `Idp::new(idp, trusted_sp)` in an `Arc`. Combine `idp.metadata()` with
`idp.sso(decide)` at the configured prefix. The example requires signed
Redirect requests. The filter checks the request and published HTTPS POST
endpoint before calling `decide` with the request and headers. Return
`SsoOutcome::Success` or `SsoOutcome::request_denied()` for a signed POST.

## Differences from Axum

Warp uses filters and host callbacks. A refused login returns 403 instead
of Axum's default protocol error page with status 200. The host owns local
logout and the decision to start federated logout. Warp supports one peer
per role, Redirect requests and POST login responses. It lacks Axum's
unsolicited login, SimpleSign, artifacts, peer-initiated logout, live tenant
routing, events and configurable concurrency and read limits.

Use one process. Each SP holds 4,096 pending logins and 4,096 pending
logouts for five minutes. Each role has 16,384 replay entries. Logout
responses without an expiry use a one-hour fallback. Restarting loses this
state. You can persist application sessions separately. Warp lacks Axum's
shared pending and replay stores for replicas.
