# Match `SamlError` variants and send SOAP replies

[Upgrade guide](README.md)

If you only propagate `SamlError`, update log filters that rely on `ERR_*`
codes or exact messages. In code, match variants and include a wildcard
arm. End named field patterns with `..`. Only `ReplayDetected`,
`ReplayCacheUnavailable`, and `ArtifactStoreUnavailable` still let you
construct variants with named fields outside the crate.

`Xml(message)` and `Crypto(message)` become `Xml { message, .. }` and
`Crypto { message, .. }`. Read the underlying cause through
`std::error::Error::source`. The message and `Display` omit it.

`Base64` and `Deflate` now hold a boxed `source`. If you use `?` on
`base64::DecodeError` or `std::io::Error`, return an application error
that accepts those types. `SamlError` no longer converts them.

## Replace removed variants

You can import reason enums and `ResourceLimit` from `saml_rs` or
`saml_rs::error`.

| Removed | Match instead |
| --- | --- |
| `UnmatchIssuer` | `IssuerMismatch` |
| `UnmatchAudience` | `AudienceMismatch` |
| `UnmatchDestination` | `DestinationMismatch` |
| `ExpiredSession` | `TimeWindowInvalid` |
| `SubjectUnconfirmed` | `SubjectConfirmationInvalid` |
| `FailedStatus` | `StatusNotSuccess` |
| `UndefinedStatus` | `StatusMissing` |
| `FailedMessageSignatureVerification` | `SignatureVerification` with reason `BindingSignature` |
| `FailedToVerifySignature`, `UnmatchCertificate`, `CertificateMismatch` | `SignatureVerification` with reason `XmlSignature` |
| `MissingSigAlg` | `MissingBindingParameter { name: "SigAlg", .. }` when SimpleSign has `Signature`. Without either field, handle HTTP-POST. |
| `UndefinedBinding` | `UnsupportedBinding` for conversions and inbound messages, `Invalid` for unknown snapshot bindings, or `OutboundDeliveryMismatch { actual, .. }` for the wrong accessor |

Choose the accessor with `Outbound::delivery()`. An artifact in a form
reports `Binding::Post`.

## Read response status

Replace `StatusNotSuccess { top, second }` with a typed status check.

```rust
use saml_rs::{SamlError, SubordinateStatusCode, TopLevelStatusCode};

fn authentication_failed(error: &SamlError) -> bool {
	matches!(
		error,
		SamlError::StatusNotSuccess { status, .. }
			if status.top_level() == TopLevelStatusCode::Responder
				&& status.subordinate().map(SubordinateStatusCode::as_uri)
					== Some(saml_rs::constants::status_code::AUTHN_FAILED)
	)
}
```

For SSO, logout, NameID management, and artifact responses, ask peers to
nest the subordinate `StatusCode` inside the top-level code. Only an
unqualified `Value` counts. The receiver trims XML Schema whitespace and
reads two levels.

| Received XML | Result |
| --- | --- |
| Missing `Status` or top-level `StatusCode`, or a missing or blank top-level `Value` | `StatusMissing` |
| Repeated `Status`, `StatusCode` siblings, unknown top-level code, or missing subordinate `Value` | `ProtocolProfile` |
| Blank subordinate `Value` | No subordinate code |
| Repeated `Issuer`, including on selected assertions and requests that allow one | `ProtocolProfile` even if both issuers match |

A signed SSO error response that passes validation returns
`StatusNotSuccess` even when the SP requires encrypted assertions.
For a successful response without an assertion, handle `AssertionMissing`
instead of `IssuerMismatch` or `ERR_EMPTY_ASSERTION`. Replace
`ERR_UNDEFINED_ENCRYPTED_ASSERTION` with `AssertionMissing` for absence
or `EncryptionRequired { element: "Assertion", .. }` for plaintext.

## Distinguish signature failures

Match `SamlError::SignatureVerification { reason, .. }` for the following
`SignatureVerificationReason` values.

| Reason | When to match |
| --- | --- |
| `BindingSignature` replaces `DetachedMessageSignature` | HTTP-Redirect or HTTP-POST-SimpleSign signature fails |
| `ReferenceDigest` replaces `XmlSignature` for digest failures | Signed content changed or canonicalizes differently. The verifier checks digests before keys. |
| `XmlSignature` | No trusted key verifies the embedded signature, or duplicate identifiers fall outside `PotentialWrappingAttack` |

A wrong key type or malformed signature now gives the corresponding reason
even on paths that returned `Crypto`. Malformed base64 in a binding
signature gives `Base64`. XML parse failures during verification or
decryption give `Xml`.

- For `AlgorithmUnsupported`, choose an algorithm both the profile and
  provider support. This replaces some `Crypto` and `XmlSignature` failures.
- If no certificate loads or all keys fail size checks, handle `Crypto`.
  Only RustCrypto with `crypto-legacy-algorithms` can verify RSA keys below
  2048 bits under `AllowWeakAlgorithms`.
- Required metadata signatures that are absent give `SignatureMissing`,
  even without pinned certificates. Never retry with
  `MetadataTrustPolicy::Unverified`. Use that policy only when another
  channel authenticates the document.

## Match binding and resource errors

Replace `Invalid` message checks with these variants.

| Failure | Match |
| --- | --- |
| Ambiguous or missing binding field | `DuplicateBindingParameter { name, .. }` or `MissingBindingParameter { name, .. }` |
| Unpublished recipient URL or no selection among several endpoints | `RecipientEndpointNotPublished` or `RecipientEndpointAmbiguous` |
| XML, base64, DEFLATE, or decryption limit | `LimitExceeded { limit, maximum, .. }` with the XML limit, `Base64DecodedBytes`, `InflatedBytes`, or `DecryptionWork` |

Excessive depth now gives `ResourceLimit::XmlDepth` instead of `Xml` or
`Crypto`. The maximum is 65,535 for parsing and 128 for XML security operations.

Replace `SignatureVerificationReason::RelayStateCorrelation` with
`RelayStateMismatch { expected, actual, .. }` for different signed and
consumed Redirect values. If either exceeds 4,096 bytes, match
`LimitExceeded` with `ResourceLimit::RelayStateBytes`. The 80-byte limit
applies when sending.

## Handle login failures

- On `RequestInitiationIdpMismatch`, ask for a new selection. Never switch
  IdPs silently.
- With `receive_sso_with_resolver` or `accept_unsolicited_sso_with_resolver`,
  resolve unauthenticated issuers only against trusted descriptors. Inspect
  `SpResolution` or `IdpResolution` reasons for missing, ambiguous, invalid,
  or unknown issuers. A different SP descriptor gives `IssuerMismatch`.
- With `StartSso::require_exact_authn_context`, handle
  `AuthnContextMismatch { expected, actual, .. }`. Older instances ignore
  the requirements in pending snapshots. Upgrade all login handlers before
  enabling the check. Drain or invalidate pending step-up logins before rollback.

## Report storage failures

Return `ReplayDetected { key }` only for a replay. Match the
non-exhaustive `ReplayKey` by variant, such as `Assertion(id)` or
`Artifact(value)`. Use `key.cache_key()` for the `kind:value` string.
Artifact resolution now uses the validation context's cache. Older versions
reported the bare artifact.

For backend failures, replace `Invalid` with
`ReplayCacheUnavailable { source: Box::new(error) }` or
`ArtifactStoreUnavailable { source: Box::new(error) }`. Treat these as
server errors, including a full replay cache or poisoned lock.
`answer_artifact_resolve` instead answers without the stored message.

## Authenticate artifact replies and return SOAP faults

Pass the protection your transport provides to `answer_artifact_resolve`.
Unless the channel provides both mutual authentication and integrity,
sign `ArtifactResolve` and configure the IdP to sign every answer, even
one without a message. On these weaker channels, unsigned requests give
`SoapChannelProtection`. `ArtifactWithheld::InsufficientChannelProtection`
now means the stored message requires confidentiality and the channel lacks it.

For SOAP processing failures, match `SoapEnvelope` instead of `Xml`,
`ProtocolProfile`, or `LimitExceeded`. Recover the original error with
`source.downcast_ref::<SamlError>()`. Return the supplied fault with HTTP 500.
Send SAML status replies with HTTP 200 and refuse unprotected exchanges
with HTTP 403.

```rust,ignore
match idp.answer_artifact_resolve(&sp, envelope, &received_at, &mut issued, channel) {
	Ok(answer) => reply(200, answer.response().envelope()),
	Err(SamlError::SoapChannelProtection) => reply(403, ""),
	Err(SamlError::SoapEnvelope { fault, .. }) => reply(500, SoapFault::new(fault).envelope()),
	Err(_) => reply(500, SoapFault::new(SoapFaultCode::Server).envelope()),
}
```

Expect `VersionMismatch` for a wrong envelope namespace, `MustUnderstand`
for a mandatory header addressed to the receiver, and `Client` for other
envelope errors. For other failures without a SAML response, choose
`Client` only if the request must change. Otherwise use `Server`.
