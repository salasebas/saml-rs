# Update SSO results and identities

[Upgrade guide](README.md)

## Issue an SSO response

In `respond_sso`, `initiate_sso`, and their `_artifact` variants, replace
`Subject` with an `SsoAssertion` for success or `SsoOutcome::Failure(status)`
for failure. Remove `RespondSso::status`. Success cannot carry a subordinate
code. Failure needs no subject and rejects a top-level success code.

Move `RespondSso::attributes` and `authn_context` to the assertion.
Replace `RespondSso::authn_instant` with the required second argument of
`SsoAssertion::new`. Pass the actual login time, even for a reused session.
Defaulting to the response time could make an old login appear fresh.

```rust
use saml_rs::{AuthnRequest, Attributes, NameId, NameIdFormat, Received, RespondSso, SamlError, SpDescriptor, SsoAssertion, SsoOutcome, Status, IdentityProvider};
use std::time::SystemTime;

fn respond(
	idp: &IdentityProvider,
	sp: &SpDescriptor,
	request: &Received<AuthnRequest>,
	attributes: Attributes,
	authenticated_at: SystemTime,
) -> Result<(), SamlError> {
	let name_id = NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress);
	let response = idp.respond_sso(
		sp,
		request,
		SsoAssertion::new(name_id, authenticated_at).attributes(attributes),
		RespondSso::post(),
	)?;
	let denied = idp.respond_sso(
		sp,
		request,
		SsoOutcome::Failure(Status::responder()),
		RespondSso::post(),
	)?;
	Ok(())
}
```

Issuance, including refusals where applicable, returns `SamlError::Invalid`
for invalid values. Check these before you send them.

- Supply an authentication time no earlier than year 1 and at most 180
  whole seconds after the response `IssueInstant`.
- Use absolute URI references for authentication contexts and subordinate
  status codes. Validate forwarded values with `AuthnContextReference::class`
  or `SubordinateStatusCode::try_new`. Omit blank `status_message` values.
- For an `entity` NameID, use an absolute URI reference of at most 1,024
  characters with whitespace already collapsed. Omit both qualifiers and
  `SPProvidedID`. An omitted format defaults to the first configured format.

Remove `.sign_response()` and `.allow_unsigned_encrypted_cbc()` from
`RespondSso`. POST and artifact responses now always carry a signature,
even with CBC encryption. Check that the SP accepts it. If any SAML 2.0
`SPSSODescriptor` requests signed assertions, the IdP also signs the assertion.
SimpleSign keeps its detached signature. `issue_artifact` stores supplied XML
unchanged. The incoming SP policy `AllowUnsignedEncryptedCbc` still applies.

## Build identifiers and attributes

Replace `NameId::new(value, format)` and `NameId::with_qualifiers` with
`NameId::new(value)`. For each present argument, call `with_format`,
`with_name_qualifier`, `with_sp_name_qualifier`, or `with_sp_provided_id`.
Store the value of `NameId::generate_persistent()` per principal and
affiliation. Restore it with `NameId::persistent(stored)?` and reapply
the same qualifiers.

| Before | After |
| --- | --- |
| `Attribute::new(name, None, values)` | `Attribute::new(name, values)` |
| `Attribute::new(name, Some(uri), values)` | `Attribute::new(name, values).with_name_format(AttributeNameFormat::Custom(uri))` |
| `Attribute::with_name_format(name, format, values)` | `Attribute::new(name, values).with_name_format(format)` |
| `attribute.format()` | `attribute.name_format()` |
| `attribute.name_format()` for the URI | `attribute.name_format().map(AttributeNameFormat::as_uri)` |

Pass iterators directly to `Attribute::new`, `Attributes::new`, and
`RequestedAuthnContext::try_new`. Remove `.collect()` if type inference fails.

## Request authentication

Replace `RequestedAuthnContext::new` with `try_new`. To enforce a match
locally, use `AuthnContextComparison::Exact` and call
`StartSso::require_exact_authn_context(context)` once. This replaces the
zero-argument call plus `requested_authn_context(context)`. Repeating the
requirement, combining both methods in either order, or requiring a non-exact
comparison makes `start_sso` return `SamlError::Invalid`. To request a context
without enforcing it locally, call only `requested_authn_context(context)`.

Configure outgoing `NameIDPolicy` on `SpConfig`. Replace `NameIdPolicy`
constructors and builders with `AuthnRequest::name_id_policy()` in tests.
Replace `policy.allow_create()` with `policy.creation_request()` and
`request.is_passive()` with `request.passive()`.

## Select the assertion and check its audience

`finish_sso` and the unsolicited SSO methods use the first bearer assertion
with an `AuthnStatement`. Put all required attributes there. If none qualifies,
a successful response fails with `SamlError::ProtocolProfile`. For artifacts,
handle these checks at `finish_sso` after resolution.

Other assertions can differ in subject, confirmation, audience, conditions,
and session expiry. Delete `SamlError::PrincipalMismatch` arms. All issuers
must still match and all signatures must verify. Check embedded signatures
against `XmlSignatureProfile` even with SimpleSign or an outer signature.
Duplicate assertion IDs after XML whitespace collapse or decryption return
`SamlError::PotentialWrappingAttack`.

Replace `SpValidationPolicy::compatibility()` with `SpValidationPolicy::default()`
and remove `AudienceValidationPolicy::SkipForCompatibility`. The default
`EvaluatePresentRestrictions` allows absent restrictions. Choose
`RequireRestriction` to require one. Include the SP entity ID in every
restriction of the selected assertion to avoid `SamlError::AudienceMismatch`.
Replace `session.audience()` with `session.audience_restrictions()` and read
each restriction's `audiences()` separately.

## Handle rejected assertions

Ask the IdP to correct these values in the selected assertion.

| Requirement | `SamlError` on failure |
| --- | --- |
| Send one `Subject` and one `Issuer`. | `Invalid` for a second subject, `ProtocolProfile` for a second issuer |
| Use text only in `Issuer`, `NameID`, `Audience`, `AuthnContextClassRef`, `AuthnContextDeclRef`, and `AuthenticatingAuthority`. | `ProtocolProfile`. Issuer checks can return `IssuerMismatch` or `IdpResolution` first. |
| Each statement needs a UTC `AuthnInstant`, at most one `SubjectLocality`, and exactly one `AuthnContext`. Supply a class reference, one declaration or declaration reference, or a class reference followed by either form. | `ProtocolProfile`, or `Invalid` if schema validation fails first |
| Allow only `NotBefore` and `NotOnOrAfter` on `Conditions`, `Count` on `ProxyRestriction`, and no attributes on `AudienceRestriction` or `OneTimeUse`. Namespace declarations and XML Schema instance attributes remain valid. | `UnrecognizedCondition { element, attribute, .. }`. Unknown elements have `attribute: None`. Qualified time bounds return `ProtocolProfile`. |

Use UTC dates such as `2026-01-01T12:00:00Z` for all bounds. Surrounding
XML whitespace is trimmed. Keep `NotBefore` strictly earlier than
`NotOnOrAfter` regardless of clock skew. Invalid conditions or
`SessionNotOnOrAfter` return `SamlError::TimeWindowInvalid` with the
corresponding `TimeWindowField`. Omit bearer `NotBefore`. Invalid bearer
windows fail that confirmation with `SubjectConfirmationReason::TimeWindowInvalid`.

## Read the accepted session

`SsoSession::name_id()` returns `Option<&NameId>`. If the subject contains
only confirmations, identify the user by trusted attributes or refuse login.
Without a NameID, `logout_subject()` returns `None`, Single Logout cannot start,
and `OutstandingLogout` does not block login.

Match `SamlError::Unsupported` for `BaseID` or an undecrypted `EncryptedID`,
`Crypto` for failed decryption, and `ProtocolProfile` for unexpected subject
children or a decrypted blank or non-NameID element. A cleartext
whitespace-only NameID still passes.

| Before | After |
| --- | --- |
| `session.subject().name_id()`, `subject().confirmations()` | `session.name_id()`, `session.subject_confirmations()` |
| `session.assertion()` or `Assertion` | `session.assertion_id()`, `issuer()`, and `name_id()` |
| `AuthnSession`, `session.authn_sessions()`, `session.authn_session()` | `AuthnStatement`, `session.authn_statements()`, `session.authn_statements().first()` |
| Optional `authn_context()` and `authn_instant()` | Read `&AuthnContext` and `&SamlInstant` directly on each statement |
| `authn_session.not_on_or_after()` | `statement.session_not_on_or_after()` for the text |
| `session.sig_alg()` | `session.binding_signature_algorithm_uri()` for SimpleSign, `verified_xml_signatures()` for XML |
| `SsoResponse` accessors | Read `response_id()`, `issuer()`, and `in_response_to()` on the session. Replace `issue_instant()` with `response_issue_instant()`. |

Cap your local deadline with the earliest statement deadline before clock
skew. Fractions below platform precision round down. The separate
`session.not_on_or_after()` still reads the assertion's conditions.

```rust
fn run(session: saml_rs::SsoSession, local_deadline: std::time::SystemTime) {
	let expires_at = match session.session_not_on_or_after() {
		Some(bound) => local_deadline.min(bound),
		None => local_deadline,
	};
}
```

Replace `AuthnSession::new` and `SubjectConfirmation::from_raw_xml` in tests
with received session values. Drop `raw_flow` from debug snapshots.
Debug output still contains personal data.

## Check correlation and replay

For unsolicited SSO, any `InResponseTo`, even empty, invalidates only its
bearer confirmation. Another confirmation can succeed. If all fail, match
`SamlError::SubjectConfirmationInvalid` on the last reason, including
`SubjectConfirmationReason::InResponseToMismatch`. On the successful response
itself, the attribute still causes `SamlError::InResponseToMismatch`.

Expect XML whitespace collapse in `AuthnRequest::id()`, replay keys, and
`InResponseTo` comparisons across bindings, including logout, NameID management,
SOAP artifact responses, and SSO errors. Session and logout accessors return
trimmed values. Use unqualified message attributes, assertion `ID` and
`IssueInstant`, and confirmation `Method`. A durable cache with old padded
request IDs can accept a replay before expiry. Normalize those keys on upgrade.

Replace `TryFrom<FlowResult>` and `SsoResponse::raw_flow()` with `receive_sso`,
`finish_sso`, or `accept_unsolicited_sso`. Remove `session.replay_keys()` and
`check_and_store_replay()` on requests and sessions. With
`ReplayPolicy::RequireCache`, receiving methods store all assertion IDs.
For a discarded assertion whose latest bearer deadline expired or cannot
be parsed, the cache uses the selected assertion's replay deadline.
