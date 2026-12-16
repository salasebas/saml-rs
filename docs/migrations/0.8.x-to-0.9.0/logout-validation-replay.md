# Upgrade logout, validation, and replay protection

[Upgrade guide](README.md)

## Authenticate logout messages

Remove `StartSlo::signing`, `LogoutSigning`, `LogoutPolicy`,
`LogoutSignaturePolicy`, and the `logout` field from both validation policies.
Both roles sign logout requests. Configure signing credentials, peer
verification keys, and a crypto provider. Without one, browser `receive_slo`
and `finish_slo` return `SamlError::Unsupported`.

Require peers to sign requests and responses. Unsigned POST and Redirect
messages fail with `SignatureMissing`. SimpleSign requires `Signature` and
`SigAlg`, or an XML signature if `Signature` is absent.

For SOAP, pass the actual channel protection to `Inbound::soap`. Unsigned
messages require mutual peer authentication and message integrity. The
receiver verifies every present message signature.

## Start and finish logout

Pass `&LogoutSubject` to `start_slo` on either role and to the SP's
`start_async_slo`. Keep `StartSlo` by value.

| Before | After |
| --- | --- |
| `LogoutSubject::from_name_id(id)` | `LogoutSubject::new(id)` |
| `LogoutSubject::with_session_index(id, index)` | `LogoutSubject::new(id).with_session_index(index)` |
| `LogoutSubject::new(id, indexes)` | `LogoutSubject::new(id).with_session_indexes(indexes)` |
| `subject.session_index()` | `subject.session_indexes().first()` |

Both setters append in order and keep duplicates. The session authority can
omit indexes to end all applicable sessions. The SP needs at least one
index or gets `SamlError::ProtocolProfile`.

```rust
use saml_rs::{IdpDescriptor, ServiceProvider, SsoSession, StartSlo};

fn start(
	sp: &ServiceProvider,
	idp: &IdpDescriptor,
	session: &SsoSession,
) -> Result<(), Box<dyn std::error::Error>> {
	let subject = session.logout_subject().ok_or("missing logout subject")?;
	let started = sp.start_slo(idp, &subject, StartSlo::post())?;
	Ok(())
}
```

Only the IdP can send `urn:oasis:names:tc:SAML:2.0:logout:global-timeout`
or `urn:oasis:names:tc:SAML:2.0:logout:sp-timeout`. At the SP, omit
`StartSlo::reason` for local timeouts or agree on a custom URI with the IdP.
Both reserved values return `SamlError::Invalid`.

Send exactly one direct `BaseID`, `NameID`, or `EncryptedID` child.
Otherwise `receive_slo` returns `LogoutRequestRefused` with `Requester`
for authenticated requests. A single `BaseID` or undecryptable `EncryptedID`
still gives `None` from `name_id()`. See [response options](typed-operations.md).

Replace `LogoutCompleted::new` and `from_response` with a real exchange
through `finish_slo`, including in tests. Remove `raw_flow()`. Read
`completed.response().status()` directly for the top-level and subordinate
codes. To reproduce the old equality check, compare `peer_entity_id()` values.

## Check outstanding logouts at the SP

After `receive_slo` succeeds, persist the authenticated issuer with the full
`NameId`, indexes, and deadline from that request. Recover older issuers
from trusted records or discard the affected entries.

```diff
-OutstandingLogout::try_new(name_id, indexes, deadline)?
+OutstandingLogout::try_new(request.issuer().clone(), name_id, indexes, deadline)?
```

Rename `principal()` to `name_id()` and `sessions()` to `session_indexes()`.
Preserve all qualifiers and `SPProvidedID`. Matching checks the assertion
issuer and full identifier. An absent `Format` means `unspecified`.

Pass all records together to `finish_sso_with_outstanding_logout` or
`accept_unsolicited_sso_with_outstanding_logout`. The last argument is now
`&[OutstandingLogout]`. Use `std::slice::from_ref(&logout)` for one record.
An empty slice skips the check. Any unexpired match rejects login, and
the cache still records the assertion ID.

## Update SSO signatures and time limits

Rename `XmlSignatureProfile::AllowProviderSupportedForCompatibility` to
`AllowWeakAlgorithms`. Even this profile requires every signature to verify,
including signatures on decrypted assertions. Configure all IdP verification
keys. Sign assertions before encryption, sign the response after encryption,
and apply SimpleSign last. A failed signature returns `SignatureVerification`.

Replace `AuthnRequestAgePolicy` and `ManageNameIdRequestAgePolicy` with
`RequestAgePolicy`. Keep a wildcard match arm. Both settings default to
`Disabled` independently. `Bounded { max_age }` includes both limits.

Replace `ClockSkew::default()` with `ClockSkew::strict()` for zero tolerance.
A new `SamlValidationContext` still uses `five_minutes()`. Replace
`with_not_before_millis`, `with_not_on_or_after_millis`, and `as_millis()`
with the constructor and named getters.

```rust
use saml_rs::ClockSkew;

let skew = ClockSkew::from_millis(-30_000, 120_000);
let not_before = skew.not_before_millis();
let not_on_or_after = skew.not_on_or_after_millis();
```

## Share the replay cache

For HTTP-POST, pass `ReplayPolicy::RequireCache(cache)` to the validation
context for `finish_sso`, `accept_unsolicited_sso`, and both outstanding
logout variants. `NoCache` returns `ReplayCacheRequired`. Keep entries across
requests. Use durable shared storage across nodes and restarts.

Drop the `Id` suffix from `ReplayKey` variants `AuthnRequestId`,
`LogoutRequestId`, `LogoutResponseId`, `ManageNameIdRequestId`,
`ManageNameIdResponseId`, and `AssertionId`. Rename `ResponseId` to
`SsoResponse`. Keep existing entries and serialized keys. Replace
`SamlValidationContext::replay_retention()` with your own copy of the
duration passed to `with_replay_retention`.

Unsigned `AuthnRequest` messages no longer need retention or enter the cache.
To reject them, set `IdpValidationPolicy::authn_request_signatures` to
`AuthnRequestValidationPolicy::RequireSigned`. Repeated Redirect requests
for NameID management with `VersionMismatch` now get the same refusal.

Without `NotOnOrAfter`, logout requests have no default age limit and can
replay after cache expiry. Set `with_logout_request_fallback_max_age` on
the `receive_slo` context to limit acceptance. The limit includes clock skew.
An expired request returns `TimeWindowInvalid` with
`TimeWindowField::LogoutRequestIssueInstant`.

If you implement `ReplayCache`, update these operations.

- Check and insert each ID atomically. Return `ReplayCacheUnavailable` with
  the cause if storage cannot retain an assertion through its deadline.
  This includes deadlines that pass after validation but before insertion.
- Override `check_and_store_sso` to commit all IDs together, as
  `InMemoryReplayCache` does. The default writes the session assertion,
  other assertions, then the response. Earlier writes can survive failure.
- For the logout age limit, implement `check_and_store_live`. The default
  returns `Unsupported`. Check the cache clock in the same transaction.
  Report expired entries as `TimeWindowInvalid` with `ReplayExpiration`.
