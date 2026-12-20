# What the web adapters share

The unpublished [saml-rs-web](src/lib.rs) crate owns browser helpers and
storage shared by the four adapters. It has no framework dependency.

- Call `token` separately for RelayState and the browser secret. Each call
  produces 32 random bytes as 64 lowercase hex digits. Axum also uses the
  encoder for its pending keys.
- Pass the configured public URL and the decoded path to `local_return`.
  A path must start with a single slash and contain no backslash or control
  character. [URL resolution](https://docs.rs/url/2.5.9/url/struct.Url.html#method.join)
  can remove dot segments. Check the resulting origin and leading slashes
  again before saving the target.
- Validate the POST destination first. Use `post_csp` with that URL for the
  Content Security Policy. It restricts form submission to the destination
  origin and permits the auto-submit script by its hash.

Local copies cost no workspace dependency, but every fix to these rules
would need four edits. A public core API would commit
all users to browser policy. A shared handler would need to reconcile the
different cookie and failure contracts below.

## Storage coverage

| Adapter | Default pending capacity and lifetime | Default SP replay limit | Replica tests | Runnable host |
| --- | --- | --- | --- | --- |
| Axum | 4,096 total for ten minutes with `in_memory()` | 65,536 | [Login](../saml-rs-axum/tests/login.rs), [Redis](../saml-rs-axum/tests/redis.rs) | [Axum SP](../../examples/axum-sp/README.md) |
| Actix Web | 4,096 per flow for five minutes | 16,384 | [Stores](../saml-rs-actix-web/tests/stores.rs) | [Actix Web](../saml-rs-actix-web/examples/actix_contract.rs) |
| Rocket | 1,024 per flow for five minutes | 10,000 | [Contract](../saml-rs-rocket/examples/rocket_contract/tests.rs) | [Rocket](../saml-rs-rocket/examples/rocket_contract.rs) |
| Warp | 4,096 per flow for five minutes | 16,384 | [Contract](../saml-rs-warp/examples/warp_contract/tests.rs) | [Warp](../saml-rs-warp/examples/warp_contract.rs) |

Actix Web, Rocket and Warp use the same default replay limit for the IdP.
Each SP saves a snapshot before sending a login or logout request. The
solicited POST, SimpleSign or Redirect logout callback consumes it once.
IdP-initiated login checks replay without consuming a pending attempt.
The IdP checks signed requests against its own replay cache. The core chooses the keys and deadlines.

Use `Sp::with_stores` before mounting. For one process, share the same handles
between instances. The configured pending capacity covers both flows.

```rust
use saml_rs::InMemoryReplayCache;
use saml_rs_warp::MemoryStore;
use std::sync::{Arc, Mutex};

let pending = MemoryStore::new(500);
let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(8_000)));
let sp = sp.with_stores(pending, replay);
```

For replicas, enable the adapter's `redis` feature. Import the same types
from `saml_rs_actix_web`, `saml_rs_rocket` or `saml_rs_warp`. Use a stable
namespace per deployment and role. All replicas of that role must agree on
the primary, database, namespace, capacity, public URL and trusted peer.

```rust
use saml_rs_warp::RedisStore;

let store = RedisStore::new(&url, "staff-sp", 500)?;
let sp = sp.with_stores(store.clone(), store);
let idp = idp.with_replay_cache(RedisStore::new(&url, "staff-idp", 0)?);
```

Redis 7 or newer must retain live keys. Configure durable writes and
`noeviction`, synchronize clocks and restrict database access. The
[Redis store](src/redis_store.rs) holds sensitive snapshots in plaintext
and does not enable TLS. Use a private socket or protected transport.
The capacity argument limits pending entries only. Redis memory bounds
replay storage. A failed store operation returns 503 without local fallback.

Custom [pending stores](src/store.rs) must atomically insert and consume
entries and protect their contents. Each [replay cache](../../docs/test-replay-cache.md)
clone must share claims, commit the whole SSO batch atomically and check
live deadlines at write time. Session persistence remains the host's job.
Run `scripts/check-axum-redis` for the four adapters against a temporary Redis.

## Live tenants

| Adapter | Resolve a request | Rotation and two-instance example |
| --- | --- | --- |
| Axum | [Router and trusted extension](../saml-rs-axum/src/tenants.rs) | [Rotation](../saml-rs-axum/tests/login/deployment.rs), [two realms](../../examples/axum-sp/examples/tenants.rs) |
| Actix Web | [Tenant extractor](../saml-rs-actix-web/src/tenants.rs) | [Actix Web](../saml-rs-actix-web/examples/actix_tenants.rs) |
| Rocket | [Tenant request guard](../saml-rs-rocket/src/tenants.rs) | [Rocket](../saml-rs-rocket/examples/rocket_tenants.rs) |
| Warp | [Dispatch to a complete filter](../saml-rs-warp/src/tenants.rs) | [Warp](../saml-rs-warp/examples/warp_tenants.rs) |

Actix Web, Rocket and Warp share a [process-local registry](src/tenants.rs).
Use `registry.resolver()` for exact mount paths such as `/alpha` in
`/alpha/acs`. To consult an application directory, use `TenantResolver::new`.
Select a prepared connection from a trusted listener or an allowlist of paths.
Never select trust from a SAML message, a forwarded header or a return URL.
Missing and disabled tenants return 404. A lookup failure returns 503.
Replacing or removing an entry affects new requests. Dispatched requests
keep their handle.

Build each SP separately. Set `with_connection` before mounting. Use the
same ID across replicas and a new one when reassigning a URL. Without an
explicit ID, pending keys retain their original mount and peer scope.
Use separate session and replay namespaces per tenant. Share each namespace
across its replicas. Check the session's connection before granting access
or revoking it. An ID alone cannot distinguish unsolicited messages that
share an issuer, audience, destination and signing keys.

Authenticate metadata against the tenant's publisher before calling
`sp.replace_identity_provider(revision, descriptor)`. Allocate increasing
revisions before starting fetches. Each process starts at zero. A stale
revision returns false. Invalid updates leave current trust and its expiry
unchanged. Publish both signing keys during rollover, then remove the old
key. A callback uses the keys current at verification, even if login began
before rotation. Apply removals and rotations on every replica. Shared
stores do not propagate configuration.

The [shared exercise](examples/tenants/flow.rs) uses two in-process hosts,
synthetic users and local keys. It checks signed login, unsolicited replay
and Redirect logout from either role. Each tenant keeps its own outstanding
logout records. The example has no persistent account sessions. Run from the workspace root. Each command exits on
success and needs no external services or cleanup.

```sh
cargo run --locked -p saml-rs-actix-web --example actix_tenants
cargo run --locked -p saml-rs-rocket --example rocket_tenants
cargo run --locked -p saml-rs-warp --example warp_tenants
```

## Browser SSO coverage

These adapters use the same core operations as [Axum login](../saml-rs-axum/src/login.rs)
and [Axum IdP](../saml-rs-axum/src/idp.rs). The default SP sends Redirect
and accepts solicited POST. Each request binding can ask for an enabled response
binding. The host must publish and mount the chosen endpoints.

| Operation | Actix Web | Rocket | Warp |
| --- | --- | --- | --- |
| SP starts Redirect, POST or SimpleSign with `StartSso` | `Sp::login_with` | `Sp::login` | `Sp::login_with` |
| IdP receives Redirect | `Idp::sso` | `IdpRequest` request guard | `Idp::sso` |
| IdP receives POST or SimpleSign | `Idp::sso_form` | `IdpRequest` data guard | `Idp::sso` |
| IdP selects a published ACS or sends a protocol refusal | `Idp::with_mount` | `Idp::new` and `IdpRequest::decide` | `Idp::with_mount` |
| SP accepts solicited POST at `/acs` | `Sp::acs` | `VerifiedLogin` | `Sp::acs` |
| SP accepts solicited SimpleSign at `/simple-sign` | `Sp::simple_sign_acs` | `VerifiedLogin` | `Sp::simple_sign_acs` |
| SP accepts IdP-initiated POST at `/unsolicited` | `Sp::unsolicited_acs` | `UnsolicitedLogin` | `Sp::unsolicited_acs` |
| Tests with custom mounts | [Actix Web](../saml-rs-actix-web/tests/browser.rs) | [Rocket](../saml-rs-rocket/examples/rocket_contract/tests.rs) | [Warp](../saml-rs-warp/tests/login.rs) |
| Run the example | [Actix Web](../saml-rs-actix-web/README.md) | [Rocket](../saml-rs-rocket/README.md) | [Warp](../saml-rs-warp/README.md) |

Configure request bindings in IdP metadata. POST and SimpleSign need distinct
paths because both use HTTP POST. To receive SimpleSign responses, pass
`LoginOptions::default().allow_simple_sign()` to `Sp::with_login_options`.
The IdP must separately call `allow_simple_sign_responses()`. The same
selection applies when it refuses a request. The host must enforce fresh
authentication, passive login, subject and context requirements.

Use `allow_unsolicited_login()` only with a separate account policy. Configure
the peer to send IdP-initiated responses to the full `/unsolicited` URL.
That route ignores RelayState for navigation. A missing browser secret on
a solicited callback rejects that submission. It never selects this route.

The [shared login rules](src/login.rs) check binding fields before the
adapter consumes state. They restrict solicited requests to the mounted ACS
for the selected binding, even when the host specifies an index. They use
the core to select a response target before the host authenticates anyone.
The adapters still own HTTP extraction, transport checks, cookies and store configuration.

## HTTP-Artifact coverage

Enable each direction separately with `Sp::with_artifacts` and
`Idp::with_artifacts`. The default constructors keep Redirect requests and
POST responses. Publish the metadata generated by each configured provider.

| Operation | Actix Web | Rocket | Warp |
| --- | --- | --- | --- |
| SP sends `StartSso::artifact` | `Sp::login_with` | `Sp::login_async` | `Sp::login_with` |
| IdP receives GET or POST at its artifact SSO endpoint | `Idp::sso_artifact` | `IdpRequest` | `Idp::sso` |
| SP answers the authenticated SOAP POST at `/resolve` | `Sp::resolve` | `Sp::answer` | `Sp::resolve` |
| IdP issues success or refusal by artifact | `IdpArtifacts::issue_responses` | `IdpArtifacts::issue_responses` | `IdpArtifacts::issue_responses` |
| SP receives solicited GET or POST at `/artifact` | `Sp::artifact_acs` | `VerifiedLogin` | `Sp::artifact_acs` |
| IdP answers the signed SOAP POST | `Idp::resolve` | `Idp::answer` | `Idp::resolve` |
| Runnable example and tests | [Actix Web](../saml-rs-actix-web/examples/actix_artifacts.rs) | [Rocket](../saml-rs-rocket/examples/rocket_artifacts.rs) | [Warp](../saml-rs-warp/examples/warp_artifacts.rs) |

The [shared code](src/artifact.rs) uses the core's SOAP and SSO verification
as in [Axum](../saml-rs-axum/tests/artifact.rs). For request artifacts,
authenticate both parties over a confidential channel. Supply the peer
identity from the connection at both ends. For response artifacts, the SP
signs the resolution request and verifies the signed response. Protect both
SOAP endpoints with HTTPS. Accept requests only on the configured public host and path. Forward all binding headers, enforce a deadline,
reject redirects and limit the XML reply to 1 MiB in the host's synchronous
transport. A failed exchange ends login. Start a new attempt to retry.

The [example transport](examples/artifacts/flow.rs) runs in memory with test
keys and simulated peer identities. It stores artifacts for one minute in
the successful flows. For replicas, use `SpArtifacts::with_request_store`
and a shared response store with atomic redemption. Configure artifact
lifetimes shorter than the one-hour replay retention.

## Browser logout coverage

Each SP publishes one binding at `/slo`. Redirect is the default. To use POST
or SimpleSign, pass `LoginOptions::default().with_logout_binding(binding)`
to `Sp::with_login_options`. The IdP must publish the same binding.

| Operation | Actix Web | Rocket | Warp |
| --- | --- | --- | --- |
| Same-origin POST to `/logout` | `Sp::local_logout` | `LocalLogout::revoke` | `Sp::local_logout` |
| Redirect request or response | `Sp::slo` | `Sp::routes_with_logout` | `Sp::slo` |
| POST or SimpleSign request or response | `Sp::slo_form` | `Sp::routes_with_logout` | `Sp::slo` |
| Session targeting, replay, late login, partial logout, and failed starts | [Actix Web](../saml-rs-actix-web/tests/stores.rs) | [Rocket](../saml-rs-rocket/examples/rocket_contract/logout.rs) | [Warp](../saml-rs-warp/examples/warp_contract/tests.rs) |

The local handler checks a single matching `Origin` and the optional local
`return_to` path before it calls the host. Revoke the browser session and
return its stored logout subject. Keep the session revoked if delivery or
verification fails. Only a verified full success calls `completed` and
returns to the saved path. Without a path, the browser sees Signed out.
Both success and error responses with `PartialLogout` return 403.

To accept IdP requests, configure one [session store](examples_support/sessions.rs)
per connection. Share that store with the login handler and across replicas
of the same connection. The examples use an in-memory store for one process.

```rust
let sessions = Sessions::default();
let sp = sp.with_logout_hooks(LogoutHooks::new(sessions.clone()));
```

The [logout handler](src/logout.rs) verifies the request and claims it once
before calling `LogoutSessions::revoke`. A failed revocation produces a signed
`Responder` reply. Use `matches_sp_session` with the stored issuer and subject.
Without a session index, revoke every matching session on that connection.
Save the outstanding record with the revocation when the request supplies
a readable NameID and a deadline.

Both login paths load outstanding records before validation. A logout can
still arrive between validation and session creation. Check again in the
transaction that inserts the session. Retain records through the deadline
plus clock skew.

## Where the responsibilities differ

The core already [checks binding parameters](../../src/binding/parameters.rs),
validates messages, determines replay claims, and supplies binding headers.
[PostForm](../../src/browser/forms.rs) owns HTML escaping, the script, and its
hash. Each adapter passes the original Redirect query or ordered POST fields
to the core. The host decides trust, account access, and session lifetime.

| Responsibility | Axum | Actix Web | Rocket |
| --- | --- | --- | --- |
| Browser correlation | [Attempt](../saml-rs-axum/src/pending.rs) checks lowercase tokens and duplicate cookies. It hashes connection, mount, peer, callback, relay, and secret. | [Pending](../saml-rs-actix-web/src/pending.rs) rejects duplicate cookies and looks up the relay and secret together. | [Pending](../saml-rs-rocket/src/sp.rs) reads CookieJar. Local storage checks relay and age before removal. Configured stores look up relay and secret together. |
| Return path | [HTTP helpers](../saml-rs-axum/src/http.rs) reject duplicates, U+FFFD, and paths over 4,096 bytes. They recheck stored URLs. | [Sp::login](../saml-rs-actix-web/src/sp.rs) takes the first value, allows U+FFFD, and limits paths to 4,096 bytes. | [login](../saml-rs-rocket/src/sp.rs) rejects duplicates and U+FFFD. The query guard limits input to 8,192 bytes and 32 parts. Rocket parses the result as a URI reference. |
| POST delivery | [outbound](../saml-rs-axum/src/http.rs) builds an HTML response. SP loopback HTTP needs opt-in. | [outbound](../saml-rs-actix-web/src/lib.rs) requires HTTPS for POST and appends headers to HttpResponse. | [Delivery](../saml-rs-rocket/src/lib.rs) permits loopback HTTP and sets headers in a responder. |
| ACS failure | [The ACS](../saml-rs-axum/src/login.rs) clears consumed cookies on failure. [Error](../saml-rs-axum/src/error.rs) normally renders protocol failures with 200, no-store, and a request ID. | [Sp::acs](../saml-rs-actix-web/src/sp.rs) maps refusals to 403 and other verification errors to 400. It appends the clearing cookie when the host returns a response. | [VerifiedLogin](../saml-rs-rocket/src/sp.rs) ends routing on error. Rocket discards cookie changes on catcher paths. |

All four adapters consume a matching attempt before SAML verification. A failed
verification requires a new start even when a cookie remains. Pending state
does not replace the core's replay cache. The one-hour fallback for logout
responses is configurable on the Axum SP and fixed in the other three.

## What the browser suite does not prove

The [same nine cases](../../examples/e2e/adapters.md) passed before and after
extraction on each real server with PySAML2 in both roles. The extra
[Actix race](../../examples/e2e/actix.spec.ts) also passed both times.
The [Axum host](../saml-rs-axum/examples/contract.rs) maps RequestDenied to
403 and overrides logout completion. These results describe those hosts.

The other adapters still lack these Axum capabilities.

- [SP configuration](../saml-rs-axum/src/config.rs) accepts an existing
  SpConfig, a separate entity ID, signed metadata, and
  a clock. [Login](../saml-rs-axum/src/login.rs) carries an operation ID.
- [Axum logout](../saml-rs-axum/src/logout.rs) can render a custom completion
  page. The other adapters notify the host and can redirect to a local page.
- [Diagnostics](../saml-rs-axum/src/diagnostics.rs),
  [SP events](../saml-rs-axum/src/event.rs), and custom error pages are
  separate capabilities. The Axum SP also exposes concurrency, skew,
  pending lifetime, replay retention, and body limits.
- Axum checks the callback path and rejects POST queries, encoded bodies,
  and repeated content types. It bounds form fields and body read time.
  Actix delegates extraction to the host's ordered form extractor.
  Rocket checks the method, path, content type and body limit.
  Neither has Axum's per-connection blocking work limit.

## Decision for Warp

Reuse the shared browser rules and the core's public binding and validation
APIs. Keep filters, body limits, ordered form extraction, cookie handling,
and rejection recovery in Warp. The adapters share the atomic storage contract. A refused callback must
never fall through to a handler that grants access. Test that property with
composed routes. Run the same independent browser suite with a Warp host.

The [Warp host](../saml-rs-warp/README.md) runs the nine cases against
PySAML2. Its [composition test](../saml-rs-warp/examples/warp_contract/tests.rs)
also covers permissive fallback routes and recovery.
