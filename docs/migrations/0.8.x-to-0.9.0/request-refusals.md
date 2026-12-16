# Sign authentication requests and handle refusals

[Upgrade guide](README.md)

## Send browser SSO requests

Set `SpValidationPolicy::authn_request_signing`. When IdP metadata sets
`WantAuthnRequestsSigned`, `start_sso` no longer returns `Invalid` for a missing
signature. Remove checks for `ERR_METADATA_CONFLICT_REQUEST_SIGNED_FLAG`.

| `AuthnRequestSigningPolicy` | When the SP signs |
| --- | --- |
| `SignWhenIdpWants` (default) | Only when the IdP asks and the signing credential or HMAC secret is available |
| `Sign` | Always. Only this policy publishes `AuthnRequestsSigned="true"` and fails at build time with `MissingKey` without the key. |
| `DoNotSign` (formerly `DoNotSignForCompatibility`) | Never |

If the IdP refuses unsigned requests, login fails there or `finish_sso`
returns `StatusNotSuccess`. To reject locally, check
`IdpMetadata::want_authn_requests_signed` before `start_sso`.
`IdpMetadata::from_xml` requires a single entity. A descriptor from an
aggregate returns the whole aggregate as `metadata_xml`.

- Omit `StartSso::provider_name` or include visible text. Blank names now
  return `Invalid`.
- Give `StartSso::extension` a root in your own namespace.
  `ExtensionElement::from_xml` rejects unqualified roots and SAML schema
  namespaces, including authentication context and ECP. Approved SAML
  extension namespaces remain valid.
- Omit `SubjectConfirmation` for browser SSO. Send
  `AttributeConsumingServiceIndex` unqualified, from 0 through 65535, or omit it.

## Receive browser SSO requests

Rename `IdpValidationPolicy::authn_requests` to `authn_request_signatures`.
Replace `AllowUnsignedVerifyIfPresent` and `AllowUnsignedForCompatibility` with
`AuthnRequestValidationPolicy::AllowUnsigned`, the default. It enforces
`AuthnRequestsSigned` in SP metadata. Use `RequireSigned` for all SPs.
Publish every signing key in SP metadata. Both XML and detached signatures
must verify when present.

In `receive_sso` and `receive_sso_with_resolver`, handle
`SamlError::AuthnRequestRefused` before other errors. Use the same SP
descriptor and send the result to the browser.

```rust
use saml_rs::{AuthnRequest, IdentityProvider, Inbound, RespondSso, SamlError, SamlValidationContext, SpDescriptor};

fn run(
	idp: IdentityProvider,
	sp: SpDescriptor,
	input: Inbound<AuthnRequest>,
	validation: SamlValidationContext<'_>,
) -> Result<(), SamlError> {
	match idp.receive_sso(&sp, input, validation) {
		Err(SamlError::AuthnRequestRefused { refusal, .. }) => {
			let response = idp.respond_sso_refusal(&sp, &refusal, RespondSso::post())?;
			// Send response.post_form()? to the browser.
		}
		Ok(request) => {
			// Authenticate the user.
		}
		Err(error) => return Err(error),
	}
	Ok(())
}
```

For SimpleSign, change the delivery options. For HTTP-Artifact, use
`respond_sso_refusal_artifact` with your store. Inspect `refusal.reason()` and
log parsing errors from `refusal.content_error()` locally.

| Previous result | `AuthnRequestRefusalReason` | Trigger |
| --- | --- | --- |
| `SignatureMissing` | `Unsigned` | Required signature missing, even if too old |
| `TimeWindowInvalid` | `OutsideAgeWindow` | `IssueInstant` outside `with_authn_request_age` |
| `UndefinedBinding` or `Invalid` | `UnsupportedProtocolBinding` | Requested binding other than POST, SimpleSign, or Artifact |
| `Invalid` or ignored index | `MalformedRequest` | Invalid subject, authentication context, flags, indices, or assertion consumer service URL |
| `ProtocolProfile` | `VersionMismatch` | Version above 2.0 |

The refusal uses the default assertion consumer service (ACS) for the selected
binding if the ACS details are unreadable or the version exceeds 2.0.
Handle response creation failures locally. Invalid signatures, wrong issuers
or destinations, qualified index attributes, malformed versions, and unsigned
later major versions that require signatures yield no refusal.

For accepted requests, check these cases before issuing success.

- Handle `UnknownIndex` from `attribute_consuming_service` separately.
  You choose which attributes to release.
- If the ACS index disappeared from metadata, success returns `MissingMetadata`.
  Send `SsoOutcome::Failure(Status::requester())` through a published ACS.
- If `RequestedSubject::confirmations` is nonempty, at least one bearer
  confirmation must omit both identifier and `SubjectConfirmationData`.
  Otherwise send `SsoOutcome::Failure(Status::responder())`. Both
  `respond_sso` and `respond_sso_artifact` reject success with `Invalid`.

## Answer logout requests

On either provider, match `SamlError::LogoutRequestRefused` from `receive_slo`
before ending sessions. Pass the same peer descriptor, refusal, and
`RespondSlo` options to `respond_slo_refusal`. Send the result on the selected
binding. For SOAP, return HTTP 200.

| `LogoutRequestRefusalReason` | When to expect it |
| --- | --- |
| `VersionMismatch` | Authenticated request above 2.0 |
| `MalformedRequest` | Missing or malformed version, missing `IssueInstant`, invalid UTC timestamps, blank `SessionIndex`, missing or duplicate identifier, or malformed `EncryptedID` with a configured key |
| `Expired` | At or past `NotOnOrAfter` after clock skew, formerly `TimeWindowInvalid` |
| `RequestDenied` | Failed signature on a mutually authenticated, integrity-protected SOAP channel with matching issuer and endpoint and major version 2 or no parseable version |

Inspect `refusal.content_error()` or `refusal.signature_error()` locally.
With a decryption key, malformed `EncryptedID` structure causes refusal
after replay registration. A retry returns `ReplayDetected`.

Keep handling unauthenticated requests, wrong peers or destinations,
unsupported signature verification, unrepresentable timestamps, work limits,
pre-decryption XML limits, and key loading failures as errors.
Send no reply for asynchronous logout. An expired asynchronous request
still returns `TimeWindowInvalid`.

## Answer name identifier management requests

For age failures, replace `TimeWindowInvalid` handling with
`NameIdManagementReceipt::Refused` over SOAP or
`NameIdManagementRedirectReceipt::Refused` over Redirect.
Check `refused.reason()` for `NameIdManagementRefusal::RequestAgeOutsideWindow`
and send `refused.response()`.

## Handle unreadable encrypted identifiers

Since 0.8.1, treat invalid or blank decrypted identifiers like decryption
failures. Keep the response independent of whether the plaintext parsed.

- For SSO, send an error status for `RequestedSubjectIdentifier::EncryptedId`.
- For logout, if `name_id()` returns `None`, use `respond_slo` with the
  status for an unknown session.
- For name identifier management, handle blank decrypted values as
  `UndecryptableIdentifier` or `UndecryptableNewIdentifier`.

## Check request IDs and versions

Generate an `xs:NCName` for each request ID. Prefix UUIDs that start with a digit with
`_`. Surrounding XML whitespace remains acceptable.

For invalid IDs, browser SSO, logout, and name identifier management return
`ProtocolProfile` before replay registration. Send no response.
Over SOAP, send the `Requester` response without `InResponseTo`.
Logout also follows these rules for a missing ID.
Name identifier management reports `MalformedRequest`. Artifact resolution
omits the message and leaves the artifact outstanding.

A declared version below 2.0 returns `ProtocolProfile`. For newer versions,
send the 2.0 `VersionMismatch` response when available. A newer major
version adds `RequestVersionTooHigh`.
