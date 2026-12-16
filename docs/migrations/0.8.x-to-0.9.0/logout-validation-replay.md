# Upgrade logout, validation, and replay code

[How to upgrade from 0.8 to 0.9](README.md)

This guide covers typed API callers of `saml-rs`, `opensaml`, `samlify`, and
`samlet`. Apply the sections that match your integration.

## Verify every signature on SSO responses

This affects service providers that selected
`XmlSignatureProfile::AllowProviderSupportedForCompatibility` in 0.8, directly
or through `SpValidationPolicy::compatibility()`. The raw service provider
also used this profile by default.

With its new name, `AllowWeakAlgorithms`, this profile still accepts the
algorithms and key sizes the crypto provider supports. If a signature on the
response or any assertion fails verification, the SP returns
`SamlError::SignatureVerification`, even when another signature verifies.
This includes embedded signatures delivered with HTTP-POST-SimpleSign and
signatures on decrypted assertions. A response signature that verifies only
after decryption now fails on the delivered response.

If your IdP signs both elements, sign the assertion first. If you also encrypt
the assertion, encrypt the signed assertion before signing the response.
For SimpleSign, create the detached signature after the XML is final.
Configure the SP with each signing key the IdP uses.

## Use one request age policy type

Replace imports and type annotations for `AuthnRequestAgePolicy` and
`ManageNameIdRequestAgePolicy` with `RequestAgePolicy`. The two setters keep
their names. Both getters, `authn_request_age()` and
`manage_name_id_request_age()`, return `RequestAgePolicy`.

Before the upgrade, the setters take different policy types.

```rust,ignore
let validation = SamlValidationContext::new(now, replay)
	.with_authn_request_age(AuthnRequestAgePolicy::Bounded { max_age })
	.with_manage_name_id_request_age(ManageNameIdRequestAgePolicy::Disabled);
```

After the upgrade, pass `RequestAgePolicy` to both.

```rust
use std::time::{Duration, SystemTime};
use saml_rs::{ReplayPolicy, RequestAgePolicy, SamlValidationContext};

fn configure(now: SystemTime, replay: ReplayPolicy<'_>, max_age: Duration) {
	let validation = SamlValidationContext::new(now, replay)
		.with_authn_request_age(RequestAgePolicy::Bounded { max_age })
		.with_manage_name_id_request_age(RequestAgePolicy::Disabled);
	let authn_age: RequestAgePolicy = validation.authn_request_age();
	let manage_name_id_age: RequestAgePolicy = validation.manage_name_id_request_age();
}
```

Configure the settings independently. Both start disabled, and `Bounded`
keeps the same inclusive time window. The new enum is non-exhaustive. Add a
wildcard arm to matches outside the crate so they handle future variants.

## Select and read clock skew explicitly

`ClockSkew` no longer implements `Default`. Replace `ClockSkew::default()`
and other calls that relied on its `Default` implementation with
`ClockSkew::strict()` to preserve zero tolerance. If your configuration derived
`Default` with a `ClockSkew` field, implement `Default` on your configuration
and initialize that field with `ClockSkew::strict()`. A new `SamlValidationContext`
still uses `ClockSkew::five_minutes()`.

Replace `with_not_before_millis` and `with_not_on_or_after_millis` with one
call to `from_millis`. When changing only one value, pass the other value
from a named getter.

Before the upgrade, set and read both components as follows.

```rust,ignore
let skew = ClockSkew::strict()
	.with_not_before_millis(-30_000)
	.with_not_on_or_after_millis(120_000);
let (not_before, not_on_or_after) = skew.as_millis();
```

After the upgrade, use the two named getters.

```rust
use saml_rs::ClockSkew;

let skew = ClockSkew::from_millis(-30_000, 120_000);
let not_before = skew.not_before_millis();
let not_on_or_after = skew.not_on_or_after_millis();
```

`as_millis()` is removed. A negative `NotBefore` value permits early acceptance. A positive
`NotOnOrAfter` value permits late acceptance.

## Build a logout subject with session indexes

Start with `LogoutSubject::new(name_id)`. Append one index with
`with_session_index` or pass a collection to `with_session_indexes`.

| Before | After |
| --- | --- |
| `LogoutSubject::from_name_id(name_id)` | `LogoutSubject::new(name_id)` |
| `LogoutSubject::with_session_index(name_id, index)` | `LogoutSubject::new(name_id).with_session_index(index)` |
| `LogoutSubject::new(name_id, indexes)` | `LogoutSubject::new(name_id).with_session_indexes(indexes)` |
| `subject.session_index()` | `subject.session_indexes().first()` |

```rust
use saml_rs::{LogoutSubject, NameId, SessionIndex};

fn subject(name_id: NameId, index: SessionIndex, indexes: Vec<SessionIndex>) -> LogoutSubject {
	LogoutSubject::new(name_id)
		.with_session_index(index)
		.with_session_indexes(indexes)
}
```

The plural method accepts any `IntoIterator<Item = SessionIndex>`. Both
methods append in order and keep duplicates. An empty iterator leaves the
selection alone. A session authority may omit all indexes to end every applicable session
for the NameID. A service provider must always supply at least one index.

On `OutstandingLogout`, change `principal()` to `name_id()` and `sessions()`
to `session_indexes()`. The types returned by those methods stay the same.

## Borrow the logout subject

Pass `&LogoutSubject` as the second argument to `ServiceProvider::start_slo`
and `IdentityProvider::start_slo`. The new `ServiceProvider::start_async_slo`
uses the same argument order. Keep passing `StartSlo` by value.

Replace `subject` or `subject.clone()` with `&subject`. If you already have
a reference, pass it directly. Borrow a temporary at the call site too.
The asynchronous example applies only if you used a development revision.

| Before | After |
| --- | --- |
| `sp.start_slo(idp_peer, subject.clone(), options)?` | `sp.start_slo(idp_peer, &subject, options)?` |
| `idp.start_slo(sp_peer, subject, options)?` | `idp.start_slo(sp_peer, &subject, options)?` |
| `sp.start_async_slo(idp_peer, subject, options)?` | `sp.start_async_slo(idp_peer, &subject, options)?` |
| `idp.start_slo(sp_peer, make_subject()?, options)?` | `idp.start_slo(sp_peer, &make_subject()?, options)?` |

The borrow ends when the call returns. You can still send the message
and save any pending state after you drop the subject.

```rust
use saml_rs::{
	IdentityProvider, IdpDescriptor, LogoutSubject, NameId, SamlError,
	ServiceProvider, SpDescriptor, StartSlo,
};

fn start_at_sp(
	sp: &ServiceProvider, idp: &IdpDescriptor, subject: LogoutSubject,
) -> Result<(), SamlError> {
	let started = sp.start_slo(idp, &subject, StartSlo::redirect())?;
	drop(subject);
	let snapshot = started.pending.snapshot();
	Ok(())
}

fn start_at_idp(
	idp: &IdentityProvider, sp: &SpDescriptor, name_id: NameId,
) -> Result<(), SamlError> {
	let request = idp.start_slo(sp, &LogoutSubject::new(name_id), StartSlo::post())?;
	let form = request.outbound.post_form()?;
	Ok(())
}
```

If you store a method as a function pointer, change its subject parameter
from `LogoutSubject` to `&LogoutSubject`. Keep the return type.

Before the change, these pointers took ownership of the subject.

```rust,ignore
let start: fn(&ServiceProvider, &IdpDescriptor, LogoutSubject, StartSlo)
    -> Result<Started<LogoutRequest>, SamlError> = ServiceProvider::start_slo;
let start_idp: fn(&IdentityProvider, &SpDescriptor, LogoutSubject, StartSlo)
    -> Result<Started<LogoutRequest>, SamlError> = IdentityProvider::start_slo;
let start_async: fn(&ServiceProvider, &IdpDescriptor, LogoutSubject, StartSlo)
    -> Result<Outbound<LogoutRequest>, SamlError> = ServiceProvider::start_async_slo;
```

After the change, all three take a shared reference.

```rust
use saml_rs::{
	IdentityProvider, IdpDescriptor, LogoutRequest, LogoutSubject, Outbound,
	SamlError, ServiceProvider, SpDescriptor, Started, StartSlo,
};

let start: fn(&ServiceProvider, &IdpDescriptor, &LogoutSubject, StartSlo)
    -> Result<Started<LogoutRequest>, SamlError> = ServiceProvider::start_slo;
let start_idp: fn(&IdentityProvider, &SpDescriptor, &LogoutSubject, StartSlo)
    -> Result<Started<LogoutRequest>, SamlError> = IdentityProvider::start_slo;
let start_async: fn(&ServiceProvider, &IdpDescriptor, &LogoutSubject, StartSlo)
    -> Result<Outbound<LogoutRequest>, SamlError> = ServiceProvider::start_async_slo;
```

## Obtain the completed response through `finish_slo`

`LogoutCompleted::new(peer)` and `LogoutCompleted::from_response(peer, response)`
are removed from the public API. Call `finish_slo` on either role to obtain a
completion with the response and received RelayState. Use a logout exchange
in tests that previously constructed a completion by hand.

`response()` now returns a reference directly, and `raw_flow()` is removed
with the raw API. Replace the
removed `LogoutCompleted::status()` with `completed.response().status()` to
read the typed status, including any subordinate code such as `PartialLogout`.

Before the upgrade, callers unwrap the optional fields.

```rust,ignore
let response = completed.response().ok_or("missing response")?;
let raw = completed.raw_flow().ok_or("missing raw flow")?;
let top_level_uri = completed.status().ok_or("missing status")?;
```

After the upgrade, read the fields from the completion returned by `finish_slo`.

```rust
use saml_rs::{IdpDescriptor, Inbound, LogoutResponse, PendingLogoutRequest, SamlError, SamlValidationContext, ServiceProvider};

fn finish(
    sp: &ServiceProvider,
    idp: &IdpDescriptor,
    pending: &PendingLogoutRequest,
    input: Inbound<LogoutResponse>,
    validation: SamlValidationContext<'_>,
) -> Result<(), SamlError> {
    let completed = sp.finish_slo(idp, pending, input, validation)?;
    let response = completed.response();
    let status = response.status();
    let top_level_uri = status.top_level().as_uri();
    let subordinate = status.subordinate();
    Ok(())
}
```

`peer_entity_id()` reads the response issuer. `LogoutCompleted` no longer
implements `PartialEq` or `Eq`. The old equality compared only the peer.
Use `first.peer_entity_id() == second.peer_entity_id()` for that same
comparison. Use the response ID and request correlation to distinguish exchanges.

## Supply replay storage for HTTP-POST SSO

Pass a shared cache to every `finish_sso` and `accept_unsolicited_sso` call
that receives an HTTP-POST response, including the outstanding-logout variants.
With `ReplayPolicy::NoCache`, these calls now return `SamlError::ReplayCacheRequired`.

```rust
use saml_rs::{ReplayCache, ReplayPolicy, SamlValidationContext};
use std::time::SystemTime;

fn receive(now: SystemTime, cache: &mut dyn ReplayCache) {
    let validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(cache));
}
```

Keep the cache across requests. For multiple nodes or protection across
restarts, use durable storage that checks and inserts each ID atomically.
If you implement `ReplayCache`, return `SamlError::ReplayCacheUnavailable`
with the cause when your store cannot retain an assertion ID through its
deadline. `InMemoryReplayCache` now returns that error for a new assertion
ID whose deadline its clock has passed. Before, it accepted the ID without
storing it. An assertion deadline at or before the validation instant
returns `TimeWindowInvalid` before the cache is called. The cache reads its
clock later, so an assertion whose deadline falls between the two readings
gets `ReplayCacheUnavailable`. A cache clock that runs ahead of the
validation clock widens that gap.

## Keep SSO replay writes together

If you already use the replay methods from 0.8.4, keep them.
`InMemoryReplayCache` stores all live keys for a session together, including
when shared through a mutex. A duplicate or a storage failure leaves no
new keys.

If your cache implements only `ReplayCache::check_and_store`, expect the
session assertion first, then other assertions, then the response. A repeat
can report an assertion key even when the response also repeats. Override
`check_and_store_sso` to commit all keys in one transaction. Otherwise a
later failure can leave earlier writes in place.

## Limit logout requests without an expiry

By default, neither role limits the age of a request without `NotOnOrAfter`.
Cache retention alone allows the same request again once the entry expires.
To limit acceptance, set a maximum age on the context you pass to `receive_slo`.

```rust
use saml_rs::{InMemoryReplayCache, ReplayPolicy, SamlValidationContext};
use std::time::{Duration, SystemTime};

let mut cache = InMemoryReplayCache::new();
let validation = SamlValidationContext::new(
	SystemTime::now(), ReplayPolicy::RequireCache(&mut cache),
)
.with_logout_request_fallback_max_age(Duration::from_secs(60));
```

The limit includes the configured clock skew. An out-of-window request
returns `SamlError::TimeWindowInvalid` with `TimeWindowField::LogoutRequestIssueInstant`.
A present `NotOnOrAfter` takes precedence.

If you supply a custom cache with this option, implement
`ReplayCache::check_and_store_live`. Check the deadline against the cache
clock in the same transaction that checks and stores the ID. An elapsed
deadline returns `TimeWindowField::ReplayExpiration` in the time window
error. The default method returns `SamlError::Unsupported`.

## Update replay keys and cache access

Rename the variants you construct or match on.

| Before | After |
| --- | --- |
| `ReplayKey::AuthnRequestId` | `ReplayKey::AuthnRequest` |
| `ReplayKey::LogoutRequestId` | `ReplayKey::LogoutRequest` |
| `ReplayKey::LogoutResponseId` | `ReplayKey::LogoutResponse` |
| `ReplayKey::ManageNameIdRequestId` | `ReplayKey::ManageNameIdRequest` |
| `ReplayKey::ManageNameIdResponseId` | `ReplayKey::ManageNameIdResponse` |
| `ReplayKey::ResponseId` | `ReplayKey::SsoResponse` |
| `ReplayKey::AssertionId` | `ReplayKey::Assertion` |

Variant payloads, `kind()` and `cache_key()` strings, and replay deadlines
stay the same. Keep any existing cache entries during the upgrade.

`SamlValidationContext::replay_retention()` is removed. Keep the duration
in your application's configuration if you need to read it elsewhere.
Continue to set it with `with_replay_retention(retention)`.

If you share an `Arc<Mutex<InMemoryReplayCache>>`, you can pass a mutable
reference to the handle directly. The borrowed mutex form still works.

Before the upgrade, borrow the mutex from the `Arc`.

```rust,ignore
let mut shared = cache.as_ref();
let validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut shared));
```

After the upgrade, pass the handle directly.

```rust
use std::{sync::{Arc, Mutex}, time::SystemTime};
use saml_rs::{InMemoryReplayCache, ReplayPolicy, SamlValidationContext};

fn configure(now: SystemTime, cache: &Arc<Mutex<InMemoryReplayCache>>) {
    let mut handle = Arc::clone(cache);
    let validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut handle));
}
```

`InMemoryReplayCache`, `ReplayPolicy`, and `SamlValidationContext` now
implement `Debug`. The cache reports entry count and capacity. Formatting
omits replay identifiers and leaves the cache clock untouched.
