# Axum service provider example

`axum-sp` is a service provider that signs a user in to a protected page
through a local Keycloak, then logs the user out. By default, the handlers
select the configured IdP with `sp.identity_provider(&idp)` for `login`,
`finish_login`, `logout_subject`, or `finish_logout`.

The package is not published, and the `saml-rs` crate does not include it.

You can also test the SP with [PySAML2](pysaml2.md),
[Shibboleth](shibboleth/README.md), or [SimpleSAMLphp](simplesamlphp/README.md).

## Run the in-process tests

The tests need no network, Docker, or Keycloak. An `IdentityProvider` from
`saml-rs` answers the requests in the same process:

```sh
cargo test -p axum-sp
```

## Run the public SPID fixture

Follow the [Docker instructions](../../interop/spid/README.md#public-sp-fixture)
to run `SPID_LEVEL=1`, `2`, or `3` with synthetic metadata and POST login.
The fixture calls [`spid_issuer()`](../../interop/spid/issuer.md) before signing.
Leave `SPID_LEVEL` unset for the ordinary example below.

With `SPID_LEVEL` set, the default `spid_router` runs the generic ACS.
Set `SPID_ACS=strict` to use `strict_spid_router`. It requires signatures
on both the response and assertion, checks the pending minimum level and
applies the [SPID fixture rules](../../interop/spid/README.md#strict-acs-with-a-public-login)
before opening a session. For example, a signed response with an unsigned
assertion previously opened a session and now returns 403 in strict mode.

## Sign in to two tenants in one browser

The default command still runs one SP with one realm. To try two realms,
stop the single SP and Keycloak first. You need Rust, Docker Compose, jq,
OpenSSL, curl with `--retry-all-errors`, and IPv6 loopback.

Run this command from the repository root.

```sh
examples/axum-sp/tenants
```

Open [Alpha](http://127.0.0.1:3000/) in Chromium and sign in with `alice`
and `alice-password`. [Beta](http://[::1]:3000/) returns 404 until you
enable it. In another terminal, set `control` to the path printed after
`Beta control`. The launcher creates this private pipe for local commands.

```sh
control=/path/printed/by/the/launcher/beta
echo enable > "$control"
```

Open Beta in another tab and sign in with the same credentials.
Both pages show `alice@example.com`. The account lines
show different tenants and issuers. Sign out of Alpha and reload Beta.
Beta stays signed in.

To interrupt a login, open Beta in a private window. Before submitting the
Keycloak form, run `echo disable > "$control"`. The callback and existing
Beta sessions now receive 404. Alpha still works. Run `echo enable > "$control"`
to start Beta with empty session, logout, and pending stores. Requests already
in progress can finish against the retired stores. The replay cache survives.
Disabling Beta does not sign the user out of Keycloak.

The [launcher](tenants) generates a signing key for each Keycloak realm and
pins the matching certificate in local metadata. The [SP](examples/tenants.rs)
assigns each listener a fixed tenant key and checks its Host. On every
request, [`TenantRegistry`](../../crates/saml-axum/README.md#resolve-a-tenant-on-each-request)
looks up the current router for that key. The routers use the same paths,
including `/login`, `/saml/acs`,
`/logout`, and `/saml/slo`. Each owns its attempts, replay cache, and
sessions. Distinct hosts keep the cookies separate. Ports alone would share
cookies.

The [verified login handler](src/adapter.rs) uses the tenant from the router.
The [session](src/handlers.rs) identifies an account by that tenant, the
verified issuer, and the NameID value. Neither an issuer query parameter nor
an incoming assertion selects the router. These fixtures use email NameIDs.
Use a stable subject agreed with each IdP before linking real accounts.

Press Ctrl+C to stop the trial. The launcher removes Keycloak and the
temporary keys. Restarting loses all sessions and pending requests.

[Rotate one tenant’s signing key without restarting the SP](../mdq-client/README.md#rotate-one-tenants-idp-signing-key).

### Run the browser trial

With both servers stopped, run the [Playwright test](../e2e/tenants.spec.ts)
from the repository root. It requires Node.js and starts both servers.

```sh
cd examples/e2e
./prepare
node_modules/.bin/playwright test --config tenants.config.ts
```

If a listener fails to bind, free ports 3000 and 8080 and check that
`::1` is available. If you get HTTP 421, use the exact links above.
If the ACS rejects an old tab after a restart, start again at `/login`.
Keep the loopback HTTP exception and the bundled SP key local to this trial.

## Try the adapter with the same application

Leave `SPID_LEVEL` unset because the SPID router takes precedence.
Enable `adapter` to use the [Axum crate](../../crates/saml-axum/README.md).
The [alternative router](src/adapter.rs) keeps the application's URLs, keys,
explicit request signing policy, session store and account page. It calls
`Saml::from_config` and registers each handler at the existing path.

```sh
cargo test -p axum-sp --features adapter
cargo run -p axum-sp --features adapter
```

The adapter manages a browser cookie per attempt for both login and logout.
The application revokes matching sessions on a signed IdP logout and saves
active logout records. It checks them again under the same lock before
issuing a session. The [flow test](tests/flow.rs) covers two sessions for one
account, another account and a login response that arrives after logout.

To run any of the four browser checks with this router, set
`SAML_RS_AXUM_ADAPTER=1`. For example, run the following with ports 3000 and
8080 free.

```sh
SAML_RS_AXUM_ADAPTER=1 examples/axum-sp/check-keycloak
```

### Require a prelinked account

Run the [ACS tests](tests/flow/accounts.rs) with a signing IdP in the same process.

```sh
cargo test -p axum-sp --features adapter --test flow accounts::
```

To try the server, configure an IdP that issues a persistent NameID without
qualifiers. Replace `opaque` with the identifier provisioned for account 42
at that IdP and SP. Leave `SPID_LEVEL` unset.

```sh
PRELINKED_NAME_ID=opaque cargo run -p axum-sp --features adapter
```

The [application](src/main.rs) fixes the tenant and issuer at startup.
For qualified identifiers, store the complete `NameId` on the link.
[Accounts::resolve](src/accounts.rs) requires one active link with the same
tenant, verified issuer and strongly matching persistent NameID. Mail is
display data. The protected page shows the local ID separately from the
SAML subject used for logout.

A verified ACS event means the protocol checks passed. Count a local sign-in
only after session insertion succeeds. The [callback](src/adapter.rs) awaits
the account store before locking logout records. Under the lock it checks
matching revocations and session expiry, then inserts the session before
returning the host cookie. A matching logout during lookup blocks sign-in
while its record is active. The logout handler derives that record with
`logout.outstanding_logout()?` and includes configured clock skew with
`app.saml.outstanding_logout_expires_at(&record)?`.

## Mount SAML routes in an existing app

[Merge `saml_routes()`](src/lib.rs) before calling `with_state` so both routers
share `Arc<AppState>`. Keep login and `POST /saml/acs` outside the session guard.

`GET /login` redirects to the IdP. `GET /login/post` serves a form that posts
the signed request. The handler sets a CSP that allows `PostForm::AUTO_SUBMIT_SCRIPT_HASH`
in `script-src` and the IdP origin in `form-action`.

The [ACS](src/handlers.rs) uses `Inbound::post_pairs` to keep every decoded field.
It looks up the pending login with the unverified `RelayState` and the browser's cookie.
It passes the public ACS URL from `SP_PUBLIC_BASE_URL` to `recipient_endpoint`
and verifies the same input with `inbound(input, &mut replay_cache)`.
Only then does it issue a session cookie. The protected page displays the
NameID and any text values of the URI-format mail attribute. Mail is optional.

This demo assumes the IdP issues assertions without `OneTimeUse`. It stores
mail and the full logout subject with its session indexes. If your IdP can
send `OneTimeUse`, check `session.is_one_time_use()` before you store any
values. Use such assertions immediately and retain none of their contents.
See the [application duties](../../docs/conformance/metadata-and-replay.md#onetimeuse-application-duties).

This app has one IdP. If you support several, store `session.issuer()` with
the subject and select that IdP before you call `logout_subject`.

## Test both login bindings with Keycloak

Install Docker Compose, Bash and Node.js 24 with npm. Leave ports 3000 and
8080 free. From the repository root, run

```sh
examples/axum-sp/check-keycloak
```

The command installs the locked dependencies in `examples/e2e/` and downloads
Chromium to the Playwright cache. On Linux, add `--with-deps` to install
Chromium's system dependencies. This can require root privileges.

Playwright starts the example and Keycloak 26.6.0 with the committed realm.
It checks that `/` sends Alice to Keycloak by HTTP-Redirect and `/login/post`
by HTTP-POST. In each case Alice reaches the protected page, signs out and
sees the Keycloak password prompt again in the same browser session.
The command streams both service logs and stops the services on exit.

The **Axum SP with Keycloak** workflow checks both routers, Redis storage,
and a cross-site session continuation in Chromium. It also verifies an
[IdP login with Nextcloud](../axum-idp/README.md#run-the-same-check-with-the-axum-adapter).
It runs on pull requests that change this example, `examples/e2e/`, the
adapter, the Nextcloud or Redis check, `Cargo.lock`, or the workflow.
You can also run it from Actions.

## Sign in through Keycloak

You need Docker. Run these commands from the repository root.

1. Start Keycloak 26.6.0 with the committed `saml-rs` realm:

   ```sh
   docker compose -f examples/axum-sp/compose.yaml up -d
   ```

   Keycloak is ready when
   `curl -sf http://127.0.0.1:8080/realms/saml-rs/protocol/saml/descriptor`
   prints the realm metadata.

2. Start the service provider:

   ```sh
   cargo run -p axum-sp
   ```

   The log shows `serving listen_address="127.0.0.1:3000"`.

3. Open `http://localhost:3000/` in a browser. The service provider sends you
   to the Keycloak sign-in page.
4. Sign in as `alice` with the password `alice-password`. The browser returns
   to `http://localhost:3000/` and shows `Signed in as alice@example.com`.
5. Click **Sign out**. Keycloak ends its session and returns you to
   `/saml/slo`, which shows `Signed out`.
6. Stop Keycloak:

   ```sh
   docker compose -f examples/axum-sp/compose.yaml down
   ```

The service provider is at `localhost` and Keycloak is at `127.0.0.1`. They are
two sites, so the browser applies its cross-site cookie rules to the POST that
Keycloak sends to the assertion consumer service. Chrome keeps a `Secure`
cookie that `http://localhost` sets. If your browser drops it, sign-in fails
with `Bad request.` at `/saml/acs`. Serve the service provider over HTTPS
instead.

## Read the standalone router's log

Each SAML step logs the operation and outcome. The request ID appears once
the handler has a request. If RelayState extraction fails, the handler logs
the error and returns HTTP 403 before looking up the request. A missing
RelayState returns HTTP 400.

Axum's `Form` extractor replaces invalid UTF-8 with the replacement character
before the ACS receives the POST fields. The logout handler passes the raw
Redirect query to saml-rs, which rejects invalid UTF-8 in SAML parameters.

```text
INFO operation="start_sso" request_id="_38ad91db2d9518826956cb4eed3fd95aa12cad1b" outcome="sent"
INFO operation="finish_sso" request_id="_38ad91db2d9518826956cb4eed3fd95aa12cad1b" outcome="signed_in" issuer="http://127.0.0.1:8080/realms/saml-rs" assertion_id="ID_c14bcc9b-5952-4f62-a8c4-d5d8735e3488"
WARN operation="start_sso" outcome="error" error=MissingMetadata("SingleSignOnService")
WARN operation="finish_sso" outcome="bad_request" reason="missing pending-login cookie"
```

The request ID is the `AuthnRequest` or `LogoutRequest` ID. Keycloak returns it
as `InResponseTo`. The handlers log no `NameID`, attribute value, or RelayState. The
`Debug` form of a `SamlError` can quote values from the message, such as the
`Destination` URL.

## Configure it

Environment variables override the defaults, which match the committed realm.

| Variable | Default |
| --- | --- |
| `SP_PUBLIC_BASE_URL` | `http://localhost:3000/` |
| `LISTEN_ADDRESS` | `127.0.0.1:3000` |
| `IDP_ENTITY_ID` | `http://127.0.0.1:8080/realms/saml-rs` |
| `IDP_METADATA_FILE` | `keycloak/idp-metadata.xml` |
| `SP_CERTIFICATE_FILE` | `keys/sp-cert.pem` |
| `SP_PRIVATE_KEY_FILE` | `keys/sp-key.pem` |
| `SESSION_MAX_LIFETIME_SECONDS` | `28800` |

Set `SESSION_MAX_LIFETIME_SECONDS` to a positive integer.
The demo refuses to start if the deadline exceeds the system clock range.
At sign-in, the earlier of this limit and the IdP's `SessionNotOnOrAfter` applies.
If less than one second remains, the demo refuses sign-in without creating a
session or setting a session cookie. Cookie `Max-Age` uses whole seconds.

The service provider reads the IdP metadata file as trusted, without a
signature. Load it only from a file you control. Logout goes to the IdP's
first `https` `SingleLogoutService`, or to the local Keycloak's `http` one when
the IdP publishes no `https` endpoint.

The keys in `keys/` and in `keycloak/realm.json` are for this example only.
Anyone can read them, so never use them anywhere else. If you change the realm
key, fetch the metadata again:

```sh
curl -sf http://127.0.0.1:8080/realms/saml-rs/protocol/saml/descriptor \
  > examples/axum-sp/keycloak/idp-metadata.xml
```

## Where the standalone router checks each request

| Check | Owner |
| --- | --- |
| Signature, issuer, destination, and `InResponseTo` | `finish_login` and `finish_logout` in `saml-rs` |
| Assertion audience, time windows, and replay | `finish_login` with the shared cache |
| The pending login belongs to the browser that started it | The ACS looks up the request by RelayState and the independent secret in `__Host-saml_pending_<RelayState>` |
| A sibling host cannot supply the pending or session cookie | Browsers restrict `__Host-` names. `src/cookie.rs` matches them byte for byte and refuses a repeated name with HTTP 400 |
| A duplicate RelayState cannot consume a pending request | Both handlers call `Inbound::unverified_relay_state` before the store lookup |
| Each pending login and logout finishes once and expires after ten minutes | `saml_web::MemoryStore` for login and `src/store.rs` for logout |
| The standalone SP limits pending logins to 4,096 and signs up to eight login requests at once | Login returns HTTP 503 without a new cookie or redirect when either limit is reached |
| One replay cache for every ACS request | `main.rs` builds one `InMemoryReplayCache` and passes it to `router` |
| Login returns only to this origin | `src/return_url.rs` resolves `return` with `Url::join` |
| Only a page on this origin can log the user out | The logout handler compares the `Origin` header with `SP_PUBLIC_BASE_URL` |
| A session ends at the maximum lifetime, or at an earlier `SessionNotOnOrAfter` | The ACS handler in `src/handlers.rs` |
| TLS, and limits on how many logins one client may start | The deployment |

## Concurrent logins and replicas

Each login has its own cookie and return URL. Tabs share the last
`__Host-sp_session` the browser accepts. A `__Host-` cookie needs `Path=/`, so
the browser sends each pending cookie to every path for up to ten minutes.
Rate-limit logins to keep abandoned cookies from exceeding browser or header
limits. The standalone SP rejects
a decoded `return` value over 4,096 bytes with HTTP 400 before signing.

The demo loses state on restart. In one process, pass the same `Arc<Stores>`
and replay cache to `router_with_stores`. For multiple processes, use one SP
configuration, synchronize clocks and share state.

- Consume each live pending request atomically, even if validation fails.
  The standalone logout handler uses `ReplayPolicy::NoCache` because it
  consumes the pending request once.
  Protect snapshots and return URLs against tampering. The standalone router
  looks up logins by RelayState and cookie secret, and logouts by RelayState
  alone. The adapter uses both values for each flow.
- Check and insert replay keys atomically. Keep each until its deadline.
- Enforce session expiry and logout on every replica.

### Run two instances with Redis and PostgreSQL

The basic example uses memory. To test shared storage, run Docker Compose
from the repository root on a trusted development machine.

```sh
examples/axum-sp/check-shared
```

Expect `test shared::two_instances ... ok`. The [test](tests/flow/shared.rs)
runs two independent Axum registries in one process against Redis and
PostgreSQL. Each run uses its own loopback ports. On exit, the script runs
`docker compose down -v`. After a forced kill, use the project name from
the log in `docker compose -f examples/axum-sp/compose.shared.yaml -p axum-shared-<pid> down -v`.

- Start an Alpha login on A and finish on B. Only one concurrent callback
  gets a session. Beta cannot claim the login, read the session, or end it.
  Logout on B removes access on A. The test also checks session expiry,
  storage outages, and recovery after restart.
- Rotate Alpha's keys during login. B rejects the new key until it receives
  the overlap revision. It then accepts both keys until it receives the
  retirement revision. An older revision cannot restore the retired key.
- Reject a refresh with the wrong issuer. B accepts the current key until
  `validUntil`, refuses login and callbacks at expiry, and resumes after a
  valid refresh. The test advances only B's SAML clock. A SAML failure
  returns an HTTP 200 error page without a session cookie.
- Disable Alpha on B. New requests return 404 there. A can still finish the
  same callback until you disable Alpha there too. Beta's pending login
  still succeeds across replicas.

Redis and PostgreSQL share login and session state. Each replica reads the
initial trusted metadata at startup. The host must authenticate updates,
persist the latest revision and tenant status, and apply them on every
replica before routing traffic after a restart. The test calls
`replace_identity_provider` on the connection from `shared::live_router`
and removes routes from each `TenantRegistry` separately. There is no
propagation deadline. Requests already dispatched can finish. Removing
routes leaves stored sessions intact. For urgent retirement, drain traffic,
revoke affected sessions, and wait for every serving replica to confirm.

With the `shared` feature, give each [router](src/shared.rs) a PostgreSQL
connection. Replicas of one tenant share a Redis URL and signing key.

```rust
let a = axum_sp::shared::router(db_a, redis_url, Tenant("alpha"), key.clone()).await?;
let b = axum_sp::shared::router(db_b, redis_url, Tenant("alpha"), key).await?;
```

- Bind each tenant to a trusted listener. At startup, the router reads its
  public URL, issuer, and metadata XML from [PostgreSQL](shared.sql).
  Keep the signing key separate.
- The adapter stores sensitive, single-use JSON snapshots in Redis for ten
  minutes per tenant. [Atomic replay claims](../../docs/test-replay-cache.md)
  expire at the library’s deadlines. Configure [durable writes](../../crates/saml-axum/README.md#choose-storage-and-capacity).
- The app stores the verified issuer and NameID in PostgreSQL. The cookie
  holds a random ID. Sessions expire after eight hours or earlier if the IdP
  requires it. Schedule `DELETE FROM sessions WHERE expires <= now()`.
  Local logout deletes the session across replicas and leaves the IdP signed in.

Storage failures return HTTP 503. If saving a session fails, start a new
login. The adapter has already consumed the pending request.
