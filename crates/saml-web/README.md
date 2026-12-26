# What the web adapters share

The [saml-web](src/lib.rs) crate owns browser helpers and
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
| Axum | 4,096 total for ten minutes with `in_memory()` | 65,536 | [Login](../saml-axum/tests/login.rs), [Redis](../saml-axum/tests/redis.rs) | [Axum SP](../../examples/axum-sp/README.md) |
| Actix Web | 4,096 per flow for five minutes | 16,384 | [Stores](../saml-actix-web/tests/stores.rs) | [Actix Web](../saml-actix-web/examples/actix_contract.rs) |
| Rocket | 1,024 per flow for five minutes | 10,000 | [Contract](../saml-rocket/examples/rocket_contract/tests.rs) | [Rocket](../saml-rocket/examples/rocket_contract.rs) |
| Warp | 4,096 per flow for five minutes | 16,384 | [Contract](../saml-warp/examples/warp_contract/tests.rs) | [Warp](../saml-warp/examples/warp_contract.rs) |

The replay limit covers no artifacts. Received artifacts have
[a cache of their own](#http-artifact-coverage).

Rate-limit new login attempts at your proxy or in your application.
Abandoned attempts can fill the pending store and block new logins.

Actix Web, Rocket and Warp use the same default replay limit for the IdP.
Each SP saves a snapshot before sending a login or logout request. The
solicited POST, SimpleSign or Redirect logout callback consumes it once.
IdP-initiated login checks replay without consuming a pending attempt.
The IdP checks signed requests against its own replay cache. The core chooses the keys and deadlines.

Use `Sp::with_stores` before mounting. For one process, share the same handles
between instances. The configured pending capacity covers both flows.

```rust
use saml_rs::InMemoryReplayCache;
use saml_warp::MemoryStore;
use std::sync::{Arc, Mutex};

let pending = MemoryStore::new(500);
let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(8_000)));
let sp = sp.with_stores(pending, replay);
```

For replicas, enable the adapter's `redis` feature. Import the same types
from `saml_actix_web`, `saml_rocket` or `saml_warp`. Use a stable
namespace per deployment and role. All replicas of that role must agree on
the primary, database, namespace, capacity, public URL and trusted peer.

```rust
use saml_warp::RedisStore;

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
| Axum | [Router and trusted extension](../saml-axum/src/tenants.rs) | [Rotation](../saml-axum/tests/login/deployment.rs), [two realms](../../examples/axum-sp/examples/tenants.rs) |
| Actix Web | [Tenant extractor](../saml-actix-web/src/tenants.rs) | [Actix Web](../saml-actix-web/examples/actix_tenants.rs) |
| Rocket | [Tenant request guard](../saml-rocket/src/tenants.rs) | [Rocket](../saml-rocket/examples/rocket_tenants.rs) |
| Warp | [Dispatch to a complete filter](../saml-warp/src/tenants.rs) | [Warp](../saml-warp/examples/warp_tenants.rs) |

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
Use separate session and replay namespaces per tenant. A full replay store
refuses every login that uses it, and a trusted IdP can fill the store until
its records expire. Redis namespaces share the memory of their instance. Use
separate instances when one tenant must not affect another. Share each
namespace across its replicas. Check the session's connection before granting access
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
cargo run --locked -p saml-actix-web --example actix_tenants
cargo run --locked -p saml-rocket --example rocket_tenants
cargo run --locked -p saml-warp --example warp_tenants
```

### Replicas with Redis and PostgreSQL

Run this command from the workspace root with Docker Compose available.

```sh
scripts/check-web-replicas
```

Expect `shared::two_instances ... ok` for [Axum](../../examples/axum-sp/tests/flow/shared.rs)
and `shared_replicas ... ok` once for each adapter below. Each runs the
[same scenario](examples/tenants/shared.rs) through two in-process apps
with independent registries and database connections. Redis 7 holds pending
requests and replay keys. Only the host writes sessions to PostgreSQL 16.

| SP host | Redirect login and POST ACS | Expired trust at login / ACS | Local POST logout |
| --- | --- | --- | --- |
| [Actix Web](../saml-actix-web/examples/actix_tenants.rs) | Tenant extractor and verified callback | 500 / 400 | Host handler |
| [Rocket](../saml-rocket/examples/rocket_tenants.rs) | Tenant and verified login guards | 400 / 400 | Host route |
| [Warp](../saml-warp/examples/warp_tenants.rs) | Tenant filter and verified callback | 500 / 400 | Host filter |

Alpha starts login on A. B rejects the new key until it receives the
overlap revision, then accepts both keys. B still accepts the old key
after A retires it. Once updated, B rejects the old key and ignores a
stale revision. A wrong issuer leaves trust intact until `validUntil`.
The test advances B's clock to that boundary and installs fresh metadata
to recover. The host delivers each revision and removal explicitly.

A can revoke a session that B issued. Beta cannot read or revoke it.
After both hosts disable Alpha, two concurrent submissions of one Beta
response produce one 303, one 400 and one session row. Use the in-memory
examples above for protocol logout. The replica test covers local logout
with synthetic cookies. It skips browser cookie and CSRF enforcement
because the test clients call the handlers directly.

The script removes containers and volumes on exit. After a forced stop,
replace PROJECT with the exact `axum-shared-<pid>` or `web-replicas-<pid>`
project name from the log and run this command.

```sh
docker compose -f examples/axum-sp/compose.shared.yaml -p PROJECT down -v
```

## Browser SSO coverage

These adapters use the same core operations as [Axum login](../saml-axum/src/login.rs)
and [Axum IdP](../saml-axum/src/idp.rs). The default SP sends Redirect
and accepts solicited POST. Each request binding can ask for an enabled response
binding. The host must publish and mount the chosen endpoints.

| Operation | Actix Web | Rocket | Warp |
| --- | --- | --- | --- |
| SP starts Redirect, POST or SimpleSign with `StartSso` | `Sp::login_with` | `Sp::login_async` | `Sp::login_with` |
| IdP receives Redirect | `Idp::sso` | `IdpRequest` request guard | `Idp::sso` |
| IdP receives POST or SimpleSign | `Idp::sso_form` | `IdpRequest` data guard | `Idp::sso` |
| IdP selects a published ACS or sends a protocol refusal | `Idp::with_mount` | `Idp::new` and `IdpRequest::decide` | `Idp::with_mount` |
| SP accepts solicited POST at `/acs` | `Sp::acs` | `VerifiedLogin` | `Sp::acs` |
| SP accepts solicited SimpleSign at `/simple-sign` | `Sp::simple_sign_acs` | `VerifiedLogin` | `Sp::simple_sign_acs` |
| SP accepts IdP-initiated POST at `/unsolicited` | `Sp::unsolicited_acs` | `UnsolicitedLogin` | `Sp::unsolicited_acs` |
| Tests with custom mounts | [Actix Web](../saml-actix-web/tests/browser.rs) | [Rocket](../saml-rocket/examples/rocket_contract/tests.rs) | [Warp](../saml-warp/tests/login.rs) |
| Run the example | [Actix Web](../saml-actix-web/README.md) | [Rocket](../saml-rocket/README.md) | [Warp](../saml-warp/README.md) |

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

[`request_cookie`](src/cookie.rs) reads one cookie from the raw `Cookie` headers.
All four adapters use it to find the browser secret of an attempt. The name
must match byte for byte, because browsers apply the `__Host-` rules to the
name as sent. A framework that decodes or trims names can turn a cookie from
a sibling host into a `__Host-` name. Use `request_cookie` for your own
`__Host-` session cookie too. Do not decode and rebuild the `Cookie` header
in middleware.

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
| Runnable example and tests | [Actix Web](../saml-actix-web/examples/actix_artifacts.rs) | [Rocket](../saml-rocket/examples/rocket_artifacts.rs) | [Warp](../saml-warp/examples/warp_artifacts.rs) |

The [shared code](src/artifact.rs) uses the core's SOAP and SSO verification
as in [Axum](../saml-axum/tests/artifact.rs). For request artifacts,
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
lifetimes shorter than the replay retention, which defaults to one hour.

Each SP and IdP records artifacts before contacting the issuer to prevent
reuse. Even a forged artifact takes an entry. Each process reserves 65,536
entries per role. A full cache returns HTTP 503 for new artifacts until an
entry expires. Other logins continue.

A client without an account can still stop logins by artifact. About 18
forged artifacts per second keep the cache full while each entry stays for one
hour. Each artifact also holds an artifact slot while the SP asks the IdP, so
with `concurrency(n)`, `n` concurrent artifacts take every artifact slot. An
IdP accepts an artifact from any client. An SP accepts one only from a
browser that started a login. Limit the request rate on artifact paths by
client at your proxy.

For replicas, supply shared caches with `SpArtifacts::replay_cache` and
`IdpArtifacts::replay_cache`. Without them, each replica only refuses the
artifacts that it received itself.

```rust,ignore
let sp_artifacts = sp_artifacts.replay_cache(RedisStore::new(&artifact_url, "staff-sp", 0)?);
let idp_artifacts = idp_artifacts.replay_cache(RedisStore::new(&artifact_url, "staff-idp", 0)?);
```

`RedisStore` sets no limit on replay keys. Point `artifact_url` at a Redis
instance with its own memory limit.

`SpArtifacts::issue_requests` holds up to 16,384 outstanding requests. When
it is full, starting another login by artifact returns HTTP 503.

## Browser logout coverage

For login only, pass `LoginOptions::default().without_single_logout_service()`
to `Sp::with_login_options`. This omits `SingleLogoutService` even if you set
a browser binding before or after that call. Keep the service enabled for manual
logout routes. The SP checks its own metadata when it receives logout messages.

By default, each SP publishes one binding at `/slo`. Redirect is the default. To use POST
or SimpleSign, pass `LoginOptions::default().with_logout_binding(binding)`
to `Sp::with_login_options`. The IdP must publish the same binding.

| Operation | Actix Web | Rocket | Warp |
| --- | --- | --- | --- |
| Same-origin POST to `/logout` | `Sp::local_logout` | `LocalLogout::revoke` | `Sp::local_logout` |
| Redirect request or response | `Sp::slo` | `Sp::routes_with_logout` | `Sp::slo` |
| POST or SimpleSign request or response | `Sp::slo_form` | `Sp::routes_with_logout` | `Sp::slo` |
| Session targeting, replay, late login, partial logout, and failed starts | [Actix Web](../saml-actix-web/tests/stores.rs) | [Rocket](../saml-rocket/examples/rocket_contract/logout.rs) | [Warp](../saml-warp/examples/warp_contract/tests.rs) |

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

| Responsibility | Axum | Actix Web | Rocket | Warp |
| --- | --- | --- | --- | --- |
| Browser correlation | [Attempt](../saml-axum/src/pending.rs) checks lowercase tokens. It hashes connection, mount, peer, callback, relay, and secret. | [Pending](../saml-actix-web/src/pending.rs) looks up the relay and secret together. | [Pending](../saml-rocket/src/sp/pending.rs) reads the `Cookie` headers that Rocket keeps, or CookieJar when a local test client sends none. Local storage checks relay and age before removal. Configured stores look up relay and secret together. | [Pending](../saml-warp/src/pending.rs) matches relay and secret together. |
| Return path | [HTTP helpers](../saml-axum/src/http.rs) reject duplicates, U+FFFD, and paths over 4,096 bytes. They recheck stored URLs. | [Sp::login](../saml-actix-web/src/sp.rs) takes the first value, allows U+FFFD, and limits paths to 4,096 bytes. | [login](../saml-rocket/src/sp.rs) rejects duplicates and U+FFFD. The query guard limits input to 8,192 bytes and 32 parts. Rocket parses the result as a URI reference. | [Login](../saml-warp/src/sp/start_login.rs) rejects duplicates, U+FFFD and paths over 4,096 bytes. |
| POST delivery | [outbound](../saml-axum/src/http.rs) builds an HTML response. SP loopback HTTP needs opt-in. | [outbound](../saml-actix-web/src/lib.rs) requires HTTPS for POST and appends headers to HttpResponse. | [Delivery](../saml-rocket/src/lib.rs) permits loopback HTTP and sets headers in a responder. | [Outbound](../saml-warp/src/lib.rs) requires HTTPS for POST and appends binding headers. |
| ACS failure | [The ACS](../saml-axum/src/login.rs) clears consumed cookies on failure. [Error](../saml-axum/src/error.rs) normally renders protocol failures with 200, no-store, and a request ID. | [Sp::acs](../saml-actix-web/src/sp.rs) maps peer refusals to 403, unavailable pending, replay or outstanding logout stores to 503, and other verification errors to 400. It appends the clearing cookie when the host returns a response. | [VerifiedLogin](../saml-rocket/src/sp.rs) ends routing on error. Rocket discards cookie changes on catcher paths. | [Filters](../saml-warp/src/sp.rs) return failures inside the matched route. Only the host response gets the clearing cookie. |

All four adapters consume a matching attempt before SAML verification. A failed
verification requires a new start even when a cookie remains. Pending state
does not replace the core's replay cache. All four SPs default to one hour of replay
protection for logout responses. Set `replay_retention` to change it.

## Observe SP routes

Register the callback before sharing the SP with workers or mounting routes.
The [Actix Web, Rocket and Warp hosts](../../examples/e2e/adapters.md) print the stage and
outcome to standard error. To report only failures, use the suggested check.

```rust
use saml_warp::Sp;

fn observe(sp: Sp) -> Sp {
	sp.on_event(|event| {
		if let Some(action) = event.outcome.action() {
			eprintln!("{:?} {:?}: {action}", event.stage, event.outcome);
		}
	})
}
```

Change the import to `saml_actix_web::Sp` or `saml_rocket::Sp` for the
other hosts. The callback runs inline. Keep it short and panic-free.
The [event](src/event.rs) contains only two enums. Use those as metric labels.
Keep raw errors, SAML messages, identifiers, cookies and credentials out of logs.

| SP step | What one completed operation reports |
| --- | --- |
| `Login` | `Started` when the request is ready for delivery |
| `Acs` | `Verified` before host authorization, including unsolicited and artifact login |
| `Logout` | `LocalLogout` when the host returns no subject, or `Started` for federated logout |
| `Slo` | `Verified` after a full success or a successful reply to a peer request |

Failures replace the success event. A missing attempt yields
`CorrelationFailed`. Only a duplicate detected by the replay cache yields
`ReplayRejected`. A peer refusal yields `PeerRefused`. A signed reply can
report `RequestRefused` or `StorageFailed` even when delivery succeeds.
Keep the local session revoked after `PartialLogout`. Other failures yield
`Failed`. Count sessions where the host commits them.

Routing and extraction failures before the SP runs have no observer.
Metadata, SOAP resolution, IdP policy and host-only routes such as `/local`
are separate. The browser suite checks session effects. The adapter tests
below also check event counts.

| Capability | Axum | Actix Web | Rocket | Warp |
| --- | --- | --- | --- | --- |
| Register | [SamlBuilder::on_event](../saml-axum/src/config.rs) | [Sp::on_event](../saml-actix-web/src/sp.rs) | [Sp::on_event](../saml-rocket/src/sp.rs) | [Sp::on_event](../saml-warp/src/sp.rs) |
| Login options and custom mounts | [Login::send_with_options](../saml-axum/src/login.rs) | `Sp::login_with` in a scope | `Sp::login_async` under a mount | `Sp::login_with` under a path filter |
| SP metadata and ACS | `Saml::routes`, `acs_for`, `unsolicited_acs` | `Sp::routes` or `Sp::metadata` and individual ACS handlers | `Sp::routes` and login guards | `Sp::routes` or `Sp::metadata` and individual ACS filters |
| IdP login and refusal | [Idp::routes](../saml-axum/src/idp.rs), `IdpLogin::deny` | `Idp::sso` and form handlers | `IdpRequest::decide` | `Idp::sso` |
| Logout | [Saml::logout_routes](../saml-axum/src/logout.rs) | `Sp::local_logout` plus `Sp::routes_with_logout` or `slo` / `slo_form` | `LocalLogout::revoke`, `Sp::routes_with_logout` | `Sp::local_logout` plus `Sp::routes_with_logout` or `slo` |
| Event tests | [Login](../saml-axum/tests/login.rs), [logout](../saml-axum/tests/logout.rs) | [Login](../saml-actix-web/tests/browser.rs), [logout](../saml-actix-web/tests/stores.rs) | [Login](../saml-rocket/examples/rocket_contract/tests.rs), [logout](../saml-rocket/examples/rocket_contract/logout.rs) | [Contract](../saml-warp/examples/warp_contract/tests.rs) |
| Runnable usage | [Counter](../saml-axum/README.md#count-verified-logins) | [Actix Web](../saml-actix-web/examples/actix_contract.rs) | [Rocket](../saml-rocket/examples/rocket_contract.rs) | [Warp](../saml-warp/examples/warp_contract.rs) |

Axum emits login starts from its built-in route. Direct `saml.login()`
calls bypass it. Its event also carries an optional failure page ID.
The other adapters observe their public start operations directly.
Use `StartSso` to request fresh or passive authentication. The host
must enforce the requested policy.

## Choose the response after SP logout

In Actix Web, Rocket and Warp, call `Sp::on_logout_complete` before sharing
the SP. The callback runs
after `LogoutSessions::completed` if you installed a session store.
Only verified full success runs either callback. Without a renderer the
browser follows the saved local URL or sees "Signed out". Keep the
account revoked on failure. Never redirect from an incoming RelayState.

| Host and signed tests | Success callback input and output | Application error page and correlation cookie |
| --- | --- | --- |
| [Axum](../saml-axum/tests/logout.rs) | `SamlBuilder::on_logout_complete` takes a renderer from `Redirect` to `Response` | `on_error` receives `&Error`. Axum clears consumed attempts. |
| [Actix Web](../saml-actix-web/tests/stores.rs) | `Option<Url>` to `HttpResponse` | Match `LogoutError::outcome` after consumption. Replace the response body to keep the clearing cookie. |
| [Rocket](../saml-rocket/examples/rocket_contract/logout.rs) | `Option<Redirect>` to a Rocket `Responder` | A [403 catcher](../saml-rocket/examples/rocket_contract.rs) handles peer refusal. Rocket resets cookie changes on catcher paths. Partial logout sends an explicit 403 with cookie removal. |
| [Warp](../saml-warp/examples/warp_contract/tests.rs) | `Option<Url>` to `Response` | [Map the matched reply](../saml-warp/examples/warp_contract.rs) by `StatusCode`. Keep its clearing cookie. Rejection could select a fallback route. |

The three adapters reject repeated or off-site `return_to` values before
revocation. Their tests also replay the signed callback after consumption.
A stale browser cookie cannot restore a consumed attempt. Use native
error handling to keep each framework's status and routing rules.
A status alone cannot identify the SAML cause.

## SP configuration

Use `Sp::new(base, idp, credentials)?` for the default entity ID at
`{base}/metadata`. Use `Sp::from_config(base, idp, config)?` for an existing
`SpConfig`. Its entity ID can stay the same when the public mount moves.
Actix Web and Warp take a `Url`. Rocket takes a `&str`.

For a separate metadata publisher or clock, pass
`SpSetup::from(config).sign_metadata(publisher).clock(now)` as the third
argument. Use `SpSetup::new(credentials)` to keep the derived entity ID.
Signing runs once at startup. Supply the same clock to external replay caches.

| SP capability | Actix Web | Rocket | Warp |
| --- | --- | --- | --- |
| Default and registered entity, signed metadata, clock and Redirect login | [actix_setup](../saml-actix-web/examples/actix_setup.rs) | [rocket_setup](../saml-rocket/examples/rocket_setup.rs) | [warp_setup](../saml-warp/examples/warp_setup.rs) |
| POST ACS correlation, expiry, replay and tenant isolation | [actix_tenants](../saml-actix-web/examples/actix_tenants.rs) | [rocket_tenants](../saml-rocket/examples/rocket_tenants.rs) | [warp_tenants](../saml-warp/examples/warp_tenants.rs) |

Run each example with `cargo run -p <adapter-crate> --example <name>`.
The [shared checks](src/setup.rs) require the configured ACS, logout and
artifact resolution endpoints to match the selected routes. Use
`login_options` and `artifacts` to enable optional callbacks. Unlike
[Axum](../saml-axum/src/config.rs), these adapters reject extra endpoints
in those sets to avoid advertising callbacks outside the mount. ACS indexes
can vary. The selected POST consumer must be `{base}/acs`.

## Bound SP work and request reads

On Actix Web, Rocket and Warp, pass these settings to `Sp::from_config`.
Both `SpSetup::new(credentials)` and `SpSetup::from(config)` accept them.

```rust,ignore
let setup = SpSetup::from(config)
    .concurrency(4)
    .clock_skew(ClockSkew::strict())
    .pending_lifetime(Duration::from_secs(120))
    .replay_retention(Duration::from_secs(900));
```

Clones share a connection's slots. A busy SP returns 503 before it takes
a pending attempt. Artifact callbacks wait for the IdP, so they use a separate
set of the same size. For local logout, Axum reserves a slot before calling
the host, so the session stays active if the SP is busy. Actix Web, Rocket
and Warp take the logout subject after the host revokes the session.
A blocking job keeps its slot if the handler disconnects. Rocket retains
its six global login preparation slots and inline artifact issuance.

| SP | Default slots per connection | Body limits and read deadlines | Tests |
| --- | --- | --- | --- |
| Axum | 8 | `body_limit` defaults to 2 MiB. Reads time out after 15 seconds. | [Limits and cancellation](../saml-axum/tests/login/limits.rs) |
| Actix Web | No cap | Set `FormConfig` for forms. Use `PayloadConfig` and a timeout in middleware before extraction. | [Admission and expiry](../saml-actix-web/tests/stores.rs), [middleware](../saml-actix-web/tests/browser.rs) |
| Rocket | No cap | Set `limits.saml` or `limits.forms`, and `limits.saml-soap`. Manage `BodyReadTimeout` for data guards. | [Admission and expiry](../saml-rocket/examples/rocket_contract/limits.rs), [forms](../saml-rocket/examples/rocket_contract/tests.rs), [SOAP and timeout](../saml-rocket/src/body.rs) |
| Warp | No cap | `with_body_limits(BodyLimits::new(bytes, Some(timeout))?)` bounds streamed forms and SOAP on either role. Default 1 MiB. | [Admission, expiry and reads](../saml-warp/tests/login.rs) |

The three adapters leave read deadlines off by default. Set a proxy
deadline for reads before routing, including Rocket's initial form peek.
The shared [artifact exchange](src/artifact.rs) caps SOAP at 1 MiB even
if a host allows larger forms. The adapters reject POST queries and
encoded form bodies and check at most 32 fields. Rocket and Warp also
reject repeated content types.

The default clock tolerance is five minutes. The pending lifetime sets
cookie and store expiry in whole seconds. It cannot extend a signed
deadline or the five-minute age limit for undated logout requests.
Keep fallback replay claims longer than the peer accepts artifacts.
The [three tenant examples](examples/tenants/flow.rs) compare strict and
tolerant validation of the same signed response. They also check a logout
response claim just before expiry and at its deadline.

## SP startup diagnostics

Call `diagnostics` after configuring the stores and before mounting each SP.
All four adapters use the [same checks](src/diagnostics.rs). The examples
send findings to the operator log. Keep them out of browser responses.

| Adapter | Startup example | Test evidence |
| --- | --- | --- |
| Axum | [Saml](../saml-axum/examples/session.rs) | [Clock boundaries and mixed stores](../saml-axum/tests/login/diagnostics.rs) |
| Actix Web | [Sp before route registration](../saml-actix-web/src/sp.rs#L136) | [Actix Web diagnostics](../saml-actix-web/tests/diagnostics.rs) |
| Rocket | [Sp before mount](../saml-rocket/src/sp.rs#L170) | [Rocket diagnostics](../saml-rocket/tests/diagnostics.rs) |
| Warp | [Sp before building filters](../saml-warp/src/sp.rs#L230) | [Warp diagnostics](../saml-warp/tests/diagnostics.rs) |

The [shared tests](tests_support/diagnostics.rs)
run through each adapter's public API. They cover healthy and expired
settings, overlapping certificates, metadata replacement and replica storage.
Run `cargo test -p saml-rocket --test diagnostics --features redis` or
substitute `saml-actix-web` or `saml-warp`.

Supply the retrieval time of the active trusted IdP metadata. Pass `None`
if you lack it. Refresh timing then stays unknown, but the effective expiry
still applies. Certificate dates help schedule rotation. They never grant
trust or override a failed configuration or metadata update.

Choose `SingleProcess` only if one process handles the entire exchange.
With `Replicated`, replace local stores with shared pending and replay
stores such as Redis. For request artifacts use `SpArtifacts::with_request_store`.
For received response artifacts use `SpArtifacts::replay_cache`, or
`SamlBuilder::artifact_replay_cache` in Axum. An IdP has no such check.
Check custom stores marked `Unknown` yourself. Even for Redis the host must
verify connectivity, namespace, live entries and session sharing. A local
check cannot observe other processes or prove a live rotation.

## Private login context

When two tabs start different operations, give each login its own opaque ID.
Choose it on the server. Keep the operation and its owner in application
storage. The adapter stores the ID with the pending request and local path.
RelayState remains a random token. Never put the ID in the URL or cookie.

| SP | Start one attempt | Runnable example |
| --- | --- | --- |
| Axum | `saml.login().context_id(id)` | [Approve an invoice](../saml-axum/tests/login/continuation.rs) |
| Actix Web | `Sp::login_with_context(state, req, options, id).await` | [Resume an order](../saml-actix-web/tests/stores.rs) |
| Rocket | `sp.login_with_context(jar, "/account", options, id).await` | [Check the owner in a route](../saml-rocket/examples/rocket_contract/context.rs) |
| Warp | `sp.login_with_context(options, context_filter)` | [Select an operation per request](../saml-warp/tests/login.rs) |

Pass the usual `StartSso` options and a `String` of 1 to 1024 UTF-8 bytes.
Rocket's async method works with local and shared stores. In Warp, mount
the filter instead of the default login route. Extract one `String` from
trusted application state for each request. Reject unknown operations.

After a verified, correlated response, look up `login.context_id()` in the
current tenant and verify that the authenticated account still owns the
operation before committing it. Existing calls return `None`. Reject a
missing ID when the operation requires one. Keep unsolicited login separate.

Run these examples with the local test IdP. Each starts two operations
and completes them in reverse order. They also exercise swapped cookies,
the wrong tenant, expiry, failed verification, replay and ownership denial.

```sh
cargo test -p saml-actix-web --test stores
cargo test -p saml-rocket --example rocket_contract context::
cargo test -p saml-warp --test login private_operations
```

### Upgrade replicas

Actix Web, Rocket and Warp read existing JSON pairs `[snapshot, path]`
and keep writing pairs for logins without an ID. Upgrade all callback
replicas before enabling `login_with_context`. It writes
`[snapshot, path, id]`. An old reader consumes that record before it
fails to decode it. To roll back, stop starting logins with IDs and wait
for those requests to finish or expire before restoring old readers.

## Remaining differences from Axum

- When active IdP metadata expires, the [replica tests](#replicas-with-redis-and-postgresql)
  see 400 at the ACS in Actix Web, Rocket and Warp. The
  [Axum example](../../examples/axum-sp/tests/flow/shared.rs) renders a
  failure page with 200. All four refuse the login.
