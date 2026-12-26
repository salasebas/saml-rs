# SAML for Axum

Use `saml-axum` with Axum 0.8 and Rust 1.89 or newer. The adapter
handles HTTP, browser correlation and replay storage. Your handler decides
who can sign in and creates the application session.

Run `cargo add saml-axum`. Use the same release of `saml-rs`.

To try a complete login, start the [session example](examples/session.rs)
and the demo IdP in separate terminals at the repository root.

```sh
cargo run --locked -p saml-axum --example session
```

```sh
curl -fsS http://127.0.0.1:35100/saml/metadata | cargo run --locked -p axum-idp -- --migration
```

Open <http://127.0.0.1:35100/saml/login> in Chromium and choose **Keep Alice**.
The example uses `axum-login` and `tower-sessions`. It accepts the configured
account, rotates the local session and enforces its deadline on each request.
Choosing a different identifier with the same email fails. The keys and
accounts are public test fixtures. Keep both servers on loopback.

To [test the same routes without a server](../saml-rs-test/README.md), run
`cargo test --locked -p saml-axum --example session`.

Run the [browser suite](../../examples/e2e/adapters.md) to check both adapter
roles against PySAML2.

## Check a connection before serving traffic

Keep the `?` on `in_memory()` or `stores()`. Invalid endpoints, limits, bindings
and credentials still stop startup. After the builder succeeds, call
`diagnostics` before mounting the routes, as in the [session example](examples/session.rs).

```rust
use saml_axum::{Deployment, Saml};
use std::time::{Duration, SystemTime};

fn report(saml: &Saml, retrieved_at: SystemTime) {
	let week = Duration::from_secs(7 * 86_400);
	for finding in saml.diagnostics(Deployment::Replicated, week, Some(retrieved_at)) {
		eprintln!("staff {finding}");
	}
}
```

Each line names the field, the warning category and a suggested action.
Use `finding.deadline` for the exact time when available.

Pass the time you originally fetched the IdP metadata. With `None`, the
refresh time is unknown. The adapter still checks the effective `validUntil`.
An earlier refresh deadline tells you when to fetch a new copy. Certificate
dates help you plan rotation. Neither warning changes which messages pass
validation. The check uses the connection clock and performs no network I/O.

Choose `SingleProcess` when one process handles every callback. With
`Replicated`, built-in memory stores produce `ProcessLocal` warnings.
Custom stores produce `Unknown`. Verify that replicas use the same backend
and namespace even when using the built-in Redis adapter. Send findings
only to operators. Use a fixed label for each connection.

## Add login to an app

Obtain the IdP entity ID and metadata publisher certificates through a
trusted channel. Register the SP metadata with that IdP. The following app
authorizes one preconfigured subject for the current request.

```rust
use axum::{extract::State, http::StatusCode, Router};
use saml_rs::{CertificatePem, Credentials, IdpDescriptor, NameId};
use saml_axum::{Error, Saml, VerifiedLogin};

fn app(
	xml: &str,
	publishers: &[CertificatePem],
	keys: Credentials,
	account: NameId,
) -> Result<Router, Error> {
	let idp = IdpDescriptor::from_signed_metadata(
		"https://idp.example.org/metadata", xml, publishers,
	)?;
	let saml = Saml::builder("https://app.example.com/saml", idp)
		.connection("staff")
		.credentials(keys)
		.in_memory()?;
	Ok(Router::new().merge(saml.routes(signed_in)).with_state(account))
}

async fn signed_in(
	State(account): State<NameId>,
	login: VerifiedLogin,
) -> Result<&'static str, StatusCode> {
	if login.connection() != "staff" || login.session().name_id() != Some(&account) {
		return Err(StatusCode::FORBIDDEN);
	}
	Ok("Account verified")
}
```

| Route | Action |
| --- | --- |
| `GET /saml/metadata` | Publish SP metadata. This URL is the default entity ID. |
| `GET /saml/login?return_to=/reports` | Save the attempt and redirect to the IdP. Select POST with `login_binding`. |
| `POST /saml/acs` | Consume the correlated attempt, verify the response and pass the session to `signed_in`. |

Set the public HTTPS mount in configuration, including any proxy prefix.
Forward the configured paths unchanged. The adapter ignores forwarded host
headers. Keep the login and callback paths outside the signed-in guard. Scope
exceptions to your app's CSRF checks to the protocol callbacks.

The handler runs only after verification, even if it takes no `VerifiedLogin`
argument. It can extract your state, headers and middleware session. The adapter
has already consumed the body. To keep the user signed in, rotate the local
session ID and set its deadline to the earlier of your limit and the SAML
session deadline, when present. Refuse a deadline that has passed. Send your
cookie with `login.redirect()` to return the browser to its original local path.

Use a trusted connection key, issuer and stable identifier including its
qualifiers for account lookup. Some deployments identify users through
attributes. Preserve attribute formats, repeated values and explicit nulls.
Require an explicit local policy for membership and roles. A matching email
alone cannot authorize account linking.

## Keep existing routes or request fresh authentication

Use `Saml::from_config(mount, config, idp)` for an existing `SpConfig`. The
selected ACS for each enabled binding must match its public route. Supplying
credentials alone leaves the core's signing policy in effect. To sign every
AuthnRequest, configure `AuthnRequestSigningPolicy::Sign` as in the
[existing SP](../../examples/axum-sp/src/lib.rs).

To keep the private key outside the process, configure
`Credentials::rsa_sha256_signer` for message signing. The synchronous
callback runs on a blocking worker. Set a timeout on any call to an external
service. Metadata signing and decryption need separate PEM credentials.

Register `saml.acs(signed_in)` with `Router::route` at the POST ACS and serve
`saml.metadata()` yourself. Start login in a route that checks the local
session or invitation first. Use `saml.login().redirect().await` for a normal
start. For an operation that requires fresh authentication, save an opaque
operation ID and the original session ID on the server. Configure
`AuthnRequestSigningPolicy::Sign` and require the IdP to verify the request.

```rust
use axum::response::Response;
use saml_rs::{NameId, RequestedAuthnContext};
use saml_axum::{Error, Saml};

async fn confirm(
	saml: &Saml,
	operation: String,
	subject: NameId,
	context: RequestedAuthnContext,
) -> Result<Response, Error> {
	saml.login()
		.context_id(operation)
		.return_to("/billing/continue")
		.send(move |login| {
			login.force_authentication()
				.require_subject(subject)
				.require_exact_authn_context(context)
				.post()
		})
		.await
}
```

Use POST to keep the subject out of the redirect URL. Choose constraints the
IdP supports. If you already have a `StartSso`, pass it to
`send_with_options`. The adapter replaces any supplied RelayState.

`force_authentication()` asks the IdP to authenticate again. A new assertion
can still report an older authentication. Before approving the operation,
check `authn_instant()` on the accepted statement that meets your context
policy. The [billing example](tests/login/continuation.rs) requires exactly
one statement, rejects future times and requires authentication less than
five minutes old. Its approval expires after one minute or when the
authentication reaches five minutes, whichever comes first.

A cross-site POST can arrive without the local `SameSite=Lax` session cookie.
Check `login.context_id()` and the verified account at the ACS. Save a
short-lived, single-use approval for that operation. Require the original
session and account again on the top-level GET after the 303 redirect.
That request can still be [cross-site](https://www.w3.org/TR/fetch-metadata/#redirects),
so a `Strict` cookie may be absent. The [continuation tests](tests/login/continuation.rs)
cover session loss, replacement, expiry, reuse and the browser exchange.

## Connect more than one IdP

Use one trusted descriptor and a separate mount for each connection. The
application selects the connection before login. Use distinct stable keys
even for two connections with the same issuer. By default the normalized
mount URL, including its trailing slash, identifies the connection.

Share both stores across the replicas of a connection. Connections can share
the pending store. Give each connection its own replay store, because a full
store refuses every login that uses it, and a trusted IdP can fill the store
until its records expire. With Redis, use one namespace per connection. These
namespaces still share the memory of their Redis instance. Use separate
instances when one IdP must not affect another. To split a store that is
already in use, [keep its live records](../../docs/migrations/0.11.x-to-0.12.0/replay-deadlines.md#move-a-connection-to-its-own-replay-store).

```rust
use saml_rs::{IdpDescriptor, ReplayCache};
use saml_axum::{Error, PendingStore, Saml};

fn connections(
	staff: IdpDescriptor,
	partners: IdpDescriptor,
	pending: impl PendingStore + Clone + 'static,
	staff_replay: impl ReplayCache + Clone + Send + Sync + 'static,
	partners_replay: impl ReplayCache + Clone + Send + Sync + 'static,
) -> Result<(Saml, Saml), Error> {
	let staff = Saml::builder("https://app.example.com/saml/staff", staff)
		.connection("staff")
		.stores(pending.clone(), staff_replay)?;
	let partners = Saml::builder("https://app.example.com/saml/partners", partners)
		.connection("partners")
		.stores(pending, partners_replay)?;
	Ok((staff, partners))
}
```

Use `staff.routes(staff_login).merge(partners.routes(partner_login))` to
give each connection a separate account policy.

### Rotate an IdP signing key

Keep a clone of the `Saml` connection mounted in `TenantRegistry`.
Start at revision zero and increment it before each fetch. Use the tenant's
publisher pins to verify the download.

```rust
use saml_rs::{CertificatePem, IdpDescriptor};
use saml_axum::{Error, Saml};

fn install(saml: &Saml, revision: u64, xml: &str, pins: &[CertificatePem]) -> Result<bool, Error> {
	let issuer = saml.identity_provider().entity_id();
	let peer = IdpDescriptor::from_signed_metadata(issuer.as_str(), xml, pins)?;
	saml.replace_identity_provider(revision, peer)
}
```

All local clones share the update and keep the connection ID, pending
logins and replay cache. Valid updates with an equal or older revision
return `Ok(false)`.

- **Rotation.** Publish both keys with `Credentials::with_additional_signing_certificate`,
  switch signers, then remove the old key.
- **Pending logins.** The ACS selects keys after matching the callback.
  After retirement, new callbacks need the new key. Verification already
  underway can finish with the keys it selected.
- **Refresh.** Save the retrieval time and schedule the next fetch with
  `saml.current_identity_provider().deadlines(retrieved_at)?`.
  The `identity_provider()` method returns the initial descriptor.
- **Expiry.** A failed refresh never extends the effective `validUntil`.
  Use `require_root_valid_until` at import to require an expiry date.

Use a separate publisher credential with `sign_metadata` for SP metadata.

**Emergency retirement**

1. Stop traffic, drain requests and revoke affected sessions.
2. Remove the key. Block older signed documents that restore it, even
   if the fetch has a newer revision.
3. Send the verified update and revision to every replica. Resume traffic
   only on replicas that confirmed the change.

Shared login stores do not distribute metadata. After a restart, ignore
updates at or below the revision loaded at startup.

### Resolve a tenant on each request

For a fixed listener, serve its prepared router directly. To add and disable
tenants in one process, use `TenantRegistry`. Build each entry from one
trusted `Saml` connection. Include the account, login, ACS, metadata, logout,
and SLO routes in that entry.

```rust
use axum::{Extension, Router};
use saml_axum::{Error, TenantRegistry};

fn mount(alpha: Router) -> Result<(Router, TenantRegistry<&'static str>), Error> {
	let tenants = TenantRegistry::new();
	tenants.insert("alpha", alpha)?;
	let listener = tenants.routes().layer(Extension("alpha"));
	Ok((listener, tenants))
}
```

Use the same key type for `insert` and `Extension`. Set the extension on a
trusted listener or in middleware that validates the route key. A listener
bound to `"alpha"` serves only Alpha. Mount the same registry with Beta’s key
on its listener, then call `tenants.insert("beta", beta)?` to enable it.
Inserting an active key returns `false` and keeps the original router.

Call `tenants.remove("beta")?` to disable Beta. New requests receive 404,
including callbacks and requests with a session cookie. A failed lookup returns 503. Requests
already dispatched can finish on their original router. If revocation must
take effect before a session write, check the active connection ID in the
same transaction as the write.

If your application already resolves tenants, pass its async lookup to
`tenant_routes` instead. Return `Ok(Some(router))` for an active tenant,
`Ok(None)` for a missing or disabled tenant, and an error on failure.
Each process has its own registry. Replicas must agree on active tenants.

Keep the public key separate from the connection ID. When you reuse a key,
give the new owner a fresh ID such as `.connection("staff-2")` on every
replica. Scope sessions and logout records to that ID. The old pending
attempts then expire without matching the new owner. If the mount URL and
the IdP stay the same, keep the replay store too, so that a login from before
the change stays used. The [two-realm example](../../examples/axum-sp/examples/tenants.rs)
uses separate in-memory stores and distinct cookie hosts.

## Run the contract SP with Redis

The [contract SP](examples/contract.rs) uses memory when `SAML_REDIS_URL`
is unset. If you set it, the SP refuses to start without the `redis` feature
or with an empty, non-Unicode or malformed URL. It connects on first use.
To try a local test database, run from the repository root.

```sh
uv run examples/axum-sp/pysaml2_idp.py metadata |
  SAML_REDIS_URL=redis://127.0.0.1/ cargo run --locked -p saml-axum --features redis --example contract -- sp
```

## Choose storage and capacity

`in_memory()` holds up to 4,096 pending attempts and 65,536 replay keys in
one process. A full store refuses new entries. A restart loses both kinds of
state. Received artifacts have [their own cache](#store-received-artifacts-separately).
For multiple processes, use `stores` with a shared `PendingStore` and
`ReplayCache`. Every clone must see the same keys. Configure the same clock
source on every replica. Keep the stored snapshots private and protect them
against modification. Upgrade every reader before relying on new fields in
a snapshot.

With the `redis` feature, `RedisStore` implements both interfaces. This
example uses a single Redis 7 or newer primary. The third argument sets
the pending capacity across all connections in the namespace.

```rust
#[cfg(feature = "redis")]
fn shared(
	idp: saml_rs::IdpDescriptor,
	url: &str,
) -> Result<saml_axum::Saml, saml_axum::Error> {
	use saml_axum::{RedisStore, Saml};

	let store = RedisStore::new(url, "billing", 4096)?;
	Saml::builder("https://app.example.com/saml", idp)
		.stores(store.clone(), store)
}
```

- Use a private Unix socket or a protected transport. The Redis feature
  does not enable TLS. Pending records contain sensitive plaintext.
- Synchronize the Redis and application clocks. Set `maxmemory-policy noeviction`
  and configure durable writes. Eviction or failover that loses a live key
  can permit replay. The adapter stops on storage failure. It never retries
  an uncertain write or switches to local storage.
- Grant the [documented commands](../saml-web/src/redis_store.rs) on every key in the
  namespace. The Lua scripts use [Redis ACL checks](https://redis.io/docs/latest/develop/programmability/lua-api/#redisacl_check_cmdcommand-arg)
  before modifying records. Store clones share a multiplexed connection within
  each Tokio runtime. Run synchronous replay calls on blocking workers, as
  the adapter does.
- A custom cache for signed IdP requests and age-limited logout must implement
  `check_and_store_live`. Return `SamlError::replay_expired()` at or after
  the deadline. See [how to test a shared cache](../../docs/test-replay-cache.md).

## Protect browser requests

For a custom handler that already has a core browser message, use
`BrowserDelivery::HttpsOnly.outbound(&response)`. The [local IdP demo](../../examples/axum-idp/src/main.rs)
opts into `BrowserDelivery::AllowLoopbackHttp` for HTTP on loopback.
For HTTPS IdP routes, store the extracted `IdpLogin` server-side with a
short expiry and a browser session key. Consume it with `accept` or `deny`.

The adapter keeps the return URL and optional context ID on the server.
The browser carries a random RelayState and a separate secret in a
`__Host-` cookie with `Path=/`, `Secure`, `HttpOnly` and `SameSite=None`.
[Cookie prefix rules](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes)
prevent sibling domains from supplying that cookie in supporting browsers.
The adapter matches the name byte for byte in the raw `Cookie` headers. It
returns HTTP 403 when the cookie is missing and HTTP 400 when it is repeated.
Every path on the host receives it. Use a trusted host and exclude cookies
and SAML messages from logs. The lookup key binds the secret and RelayState
to the connection, mount, peer and callback.

Each tab gets a separate attempt. The adapter checks the HTTP method, form
fields and browser cookie before consuming the attempt. After that, a failed
verification or application refusal requires a fresh start. The adapter
clears that cookie and preserves the application's `Set-Cookie` headers.

| Default | Adjustment |
| --- | --- |
| Ten minutes to finish an attempt | `pending_lifetime` |
| Five minutes of clock skew | `clock_skew` |
| One hour of fallback replay retention | `replay_retention`, longer than the IdP's artifact lifetime |
| 2 MiB per request body or SOAP response | `body_limit` |
| Eight concurrent SAML operations per connection, and eight artifact callbacks | `concurrency` |

When all slots are in use, the SP returns `Error::Busy` (HTTP 503)
before it takes a pending attempt, claims a request ID, or calls your logout
handler. You can retry the same request. A slot stays in use during session
revocation. Set deadlines on application I/O. An artifact callback waits up to
ten seconds for the peer, so it takes one of a separate set of slots. Slow
artifact exchanges cannot block other logins. `Idp` also has eight slots of
each kind.

The adapter accepts up to 64 form fields. Rate-limit new attempts at the
proxy or in Tower to bound abandoned cookies and per-client work. Enforce
header limits and timeouts on the HTTP server too.

Only the verified callback indicates success. A SAML refusal, bad signature
or replay returns a generic failure page with HTTP 200, following the
[browser binding rules](../../docs/conformance/browser-bindings.md#application-duties).
Malformed HTTP input, a missing browser cookie, overload and storage failures
have separate status codes. Error pages include the `no-store` directive and
an `x-request-id` for diagnosis. Use `on_error` and `Error::status` to render
your own page. Keep error sources private. Your application can still refuse
an authenticated account with HTTP 403.

## Count verified logins

Register `on_event` on the SP builder before you choose stores. This counter
includes verified assertions even when your handler denies access. Count
sessions separately where your application commits them.

```rust
use saml_axum::{Outcome, SamlBuilder, Stage};
use std::sync::atomic::{AtomicU64, Ordering};

static VERIFIED: AtomicU64 = AtomicU64::new(0);

fn count_logins(builder: SamlBuilder) -> SamlBuilder {
	builder.on_event(|event| {
		if (event.stage, event.outcome) == (Stage::Acs, Outcome::Verified) {
			VERIFIED.fetch_add(1, Ordering::Relaxed);
		}
	})
}
```

Each completed SP login or logout route emits one event. The built-in
start routes report when a request is ready or logout stays local. A direct
`saml.login()` call bypasses the login route. The ACS reports verification
before it calls your handler. SLO reports the result after processing the
response or preparing the reply to a request. A signed refusal or failed
revocation can produce a reply without a successful logout.

`CorrelationFailed` includes missing or expired attempts. Only a confirmed
duplicate yields `ReplayRejected`. Use `stage` and `outcome` as metric labels.
The optional `request_id` matches the failure page's `x-request-id` and trace.
It identifies one HTTP request and never links separate browser visits.
Events omit messages, attributes, subject IDs, cookies, RelayState and secrets.
The callback runs inline. Keep it short and panic-free. Export metrics outside
the adapter.

## Add Single Logout

Configure `slo(LogoutBinding::Redirect)`, POST or SimpleSign with signing
credentials. Merge `saml.logout_routes(local, revoke)?` or register the two
routes separately. The [existing application's handlers](../../examples/axum-sp/src/adapter.rs)
show which decisions belong to the session store.

1. `POST /saml/logout` checks a single same-origin `Origin` header. Authenticate
   the local session and revoke it first. Return `LocalLogout::federated` with
   the stored logout subject, or `LocalLogout::local()` if none applies.
   Use `clear_cookie` to expire the session cookie even if peer logout fails.
2. `/saml/slo` verifies the peer's response against the pending request and
   browser cookie. `on_logout_complete` runs only after confirmed success.
   A partial logout warns that other services can still have sessions.
3. The same endpoint accepts signed IdP requests. In `revoke`, invalidate every
   session selected by `matches_sp_session` on this connection. Persist
   `outstanding_logout()` when present and provide active records through
   `outstanding_logouts`. Serialize session creation with revocation and
   recheck the records before committing the session. Set a deadline on
   storage calls. A browser disconnect does not cancel this revocation.

## Enable other flows

| Need | Setup |
| --- | --- |
| IdP-initiated login | Enable `allow_unsolicited_login()` and mount `unsolicited_acs(handler)?` at `/saml/unsolicited`. Require a separate account policy. This route has no proof that this browser started login. RelayState cannot select the return path. |
| Receive SimpleSign responses as an SP | Enable `allow_simple_sign()` and request `SsoResponseBinding::SimpleSign`. The dedicated callback is `/saml/simple-sign`. |
| Send SimpleSign responses as an IdP | Call `Idp::allow_simple_sign_responses()` before mounting the routes. This applies to refusals too. An inbound SimpleSign endpoint only enables receiving requests. |
| HTTP-Artifact responses | Supply `artifact(resolver)` and request `SsoResponseBinding::Artifact`. The adapter accepts GET or POST at `/saml/artifact` and verifies a signed SOAP response. |
| Host an IdP | Give `Idp::new` a public HTTPS mount, `IdpConfig`, one trusted `SpDescriptor` and a shared replay cache. Use `idp.routes(handler)`. The handler authenticates the user, checks the request and calls `IdpLogin::accept` or `deny` once. |

`routes` mounts the enabled solicited callbacks. Use `acs_for(binding, handler)?`
to mount one without the default login route. For artifact resolution, the
application must supply a confidential HTTPS transport. Verify the peer and
hostname, restrict outbound addresses, disable redirects and retries, and
return the streaming response. `Idp::with_artifacts` requires a shared
single-use artifact store and a protected resolution endpoint. The
[SOAP tests](tests/artifact.rs) connect two routers in process.

### Store received artifacts separately

The adapter records each artifact before it contacts the peer to prevent
reuse. Even a forged artifact takes an entry. The SP and IdP each reserve
65,536 entries for artifacts. A full cache returns HTTP 503 on artifact
callbacks until an entry expires. Other logins continue.

A client without an account can still stop logins by artifact. About 18
forged artifacts per second keep the cache full while each entry stays for one
hour. Each artifact also holds an artifact slot while the adapter asks the
peer, for up to ten seconds, so eight concurrent artifacts take every slot of
the default limit. The IdP accepts an artifact from any client. The SP
accepts one only from a browser that started a login. Limit the request rate
on artifact paths by client at your proxy.

The default cache serves one process. For replicas, supply a shared cache
with `SamlBuilder::artifact_replay_cache` at the SP and
`Idp::with_artifact_replay_cache` at the IdP. Without it, each replica only
refuses the artifacts that it received itself. `RedisStore` sets no limit on
replay keys, so give artifacts a Redis instance with its own memory limit.

The SP keeps an artifact for `replay_retention`, one hour by default. The IdP
keeps it for one hour. The [capacity tests](tests/artifact/budget.rs)
cover full caches and slow peers.

## Send a login request by HTTP-Artifact

By default, the SP sends a Redirect request and receives a POST response.
Use an artifact when the browser should carry a single-use handle instead
of the request XML. The IdP retrieves the XML over SOAP before it calls
your login handler. Both parties must authenticate each other and protect
the confidentiality and integrity of the exchange.

Publish an HTTPS SOAP service in the SP configuration. Publish
`SsoEndpoint::artifact` at a separate IdP path. Exchange trusted metadata.
The example uses index 7 and one process per role.

```rust,no_run
use saml_rs::{ArtifactDelivery, ArtifactResolutionService, EndpointUrl,
    IdpConfig, IdpDescriptor, InMemoryReplayCache, IssuedArtifacts,
    SpConfigBuilder, SpDescriptor};
use saml_axum::{ArtifactResolver, Idp, Saml};
use std::{sync::{Arc, Mutex}, time::Duration};

# fn configure(sp: SpConfigBuilder, trusted_idp: IdpDescriptor,
#     config: IdpConfig, trusted_sp: SpDescriptor, transport: impl ArtifactResolver + 'static)
#     -> Result<(), Box<dyn std::error::Error>> {
let sp = sp.artifact_resolution_service(ArtifactResolutionService::new(
    7, EndpointUrl::try_new("https://app.example.org/saml/resolve")?,
)).build()?;
let app = Saml::from_config("https://app.example.org/saml", sp, trusted_idp)
    .request_artifacts(
        ArtifactDelivery::redirect(7),
        IssuedArtifacts::expire_after(Duration::from_secs(60))
            .with_max_entries(16_384)
            .into(),
    )
    .in_memory()?;

let idp = Idp::new_with_request_artifacts(
    "https://idp.example.org/saml", config, trusted_sp,
    Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(65_536))),
    transport,
)?;
# Ok(())
# }
```

Anyone who starts a login adds a request to the SP's store. When the store
is full, the SP answers HTTP 503 until a request is resolved or expires.

Mount each role with `routes` as before. For a form POST, change
`ArtifactDelivery::redirect(7)` to `ArtifactDelivery::post_form(7)`.
Both keep the pending login, cookie and RelayState. To choose a response
binding separately, pass `StartSso::artifact(delivery).response_binding(binding)`
to `login().send_with_options` and enable the matching consumer.

At the SP, pass the absolute public HTTPS URI of the callback to Axum.
If the server receives only a path, reconstruct the URI from trusted
listener configuration after checking the host and path. At the IdP,
the resolver must establish mutual TLS with the selected SP before it
sends the unsigned SOAP request. Attach the verified remote identity to
the incoming SP request and the resolver's HTTP response at the IdP.

```rust
# use saml_rs::{EntityId, SoapChannel};
# use saml_axum::AuthenticatedSoapPeer;
# fn attest(extensions: &mut axum::http::Extensions, verified_peer: EntityId) {
extensions.insert(AuthenticatedSoapPeer::new(
    verified_peer, SoapChannel::mutually_authenticated_confidential(),
));
# }
```

Map the peer certificate to its trusted entity ID. Never take that ID
from a browser, forwarded header or SOAP body. For multiple replicas,
share the pending and replay stores, share the IdP's
[artifact cache](#store-received-artifacts-separately) and use `IssuedRequestArtifacts::with_store`
for all SPs serving the same index. Keep request and response stores separate.
See the [Shibboleth trial](../../examples/axum-sp/shibboleth/README.md#request-artifacts)
and the [two-router tests](tests/artifact/request.rs).

## Decide which integration to use

The [standalone recipe](../../examples/axum-sp/README.md#mount-saml-routes-in-an-existing-app)
lets the host own each HTTP response, pending cookie, parser and storage
call. The [adapter trial](../../examples/axum-sp/src/adapter.rs) uses the
same SP configuration, local account page and session code. It removes the
host's pending request lookup, signature dispatch, response form rendering
and worker management. The host still implements account authorization,
session expiry, atomic revocation and its own return parameter.

The [local Kellnr trial](../../interop/kellnr/README.md#what-the-host-writes)
compared both SP integrations in the same Axum app. Excluding shared code,
the SP module took [111 lines with the core](../../interop/kellnr/direct.rs)
and [34 with the adapter](../../interop/kellnr/adapter.rs). The adapter
handled the login and callback routes, bound pending requests to the browser,
and managed replay protection. Kellnr still linked identities to accounts,
authorized access, issued session cookies, and handled local logout.
To reproduce the counts, run `wc -l interop/kellnr/{direct,adapter}.rs`
from the repository root in Bash.

[Both paths](../../interop/kellnr/README.md#browser-results) gave Alice one
session. Neither created a session after an IdP denial, a login by an unlinked
user, or a repeated callback after logout. The
[Nextcloud trial](../../examples/axum-idp/README.md#run-the-same-check-with-the-axum-adapter)
tested the adapter on the IdP side. Nextcloud verified the response and
managed the SP session. Neither local trial demonstrates upstream adoption.

The adapter tracks Axum compatibility, the core crypto features, stored
snapshots, and optional Redis support. The core has no Axum dependency.

## Run the checks

Run the following commands at the repository root. The Redis script requires
`redis-server` and `redis-cli` version 7 or newer. It starts a disposable
server on a private Unix socket and checks restricted permissions with a
second account.

Use Node.js 24 with npm for the browser test. `examples/e2e/prepare`
installs the pinned Playwright dependencies and Chromium. On Linux hosts
missing browser libraries, run `examples/e2e/prepare --with-deps` in its
place. Installing system packages can require root privileges.

```sh
cargo test --locked -p saml-axum --all-targets
cargo test --locked -p saml-axum --features redis --doc
scripts/check-axum-redis
examples/e2e/prepare
cargo test --locked -p saml-axum --test login a_cross_site_post -- --ignored
```

To compare the existing app with and without the adapter, follow the
[Keycloak instructions](../../examples/axum-sp/README.md#try-the-adapter-with-the-same-application).
The same switch works with Shibboleth, PySAML2 and SimpleSAMLphp.

For the IdP, follow the [Nextcloud setup](../../examples/axum-idp/README.md#verify-a-nextcloud-session-with-separate-sp-urls)
and run `SAML_RS_AXUM_ADAPTER=1 examples/axum-idp/check-nextcloud`.

The default provider is `crypto-bergshamra`. Disable default features on both
crates to choose `crypto-rustcrypto`, `crypto-aws-lc` or `crypto-fips`. Select
one provider for the entire dependency graph. The FIPS build requires Linux.
