# Match typed `SamlError` variants

[How to upgrade from 0.8 to 0.9](README.md)

**Affects:** code that matches `SamlError` variants or compares error text,
code that converts `base64::DecodeError` or `std::io::Error` into `SamlError`
with `?`, and `ReplayCache` implementations. Code that only propagates
`SamlError` still compiles, but its log text changed: the `ERR_*` codes are
gone.

| You use | What changed | Section |
| --- | --- | --- |
| `StatusNotSuccess { top, second }` | Carries `status: Status` | [Read the status](#read-the-status-from-statusnotsuccess) |
| `ReplayDetected { key }` with `key: String` | `key` is a `ReplayKey` | [Read the replay key](#read-the-replay-key-from-replaydetected) |
| A `ReplayCache` that returns `Invalid` | Return `ReplayCacheUnavailable` | [Report cache failures](#report-replay-cache-failures-with-replaycacheunavailable) |
| `Invalid(message)` or `Xml(message)` compared with an `ERR_*` code or a fixed message | A typed variant | [Match the new variants](#match-the-new-variants-instead-of-message-text) |
| `UndefinedBinding`, `UndefinedStatus` | Removed or renamed | [Replace the binding and status variants](#replace-the-binding-and-status-variants) |
| `SignatureVerificationReason::DetachedMessageSignature` | Renamed `BindingSignature` | [Match `BindingSignature`](#match-bindingsignature) |
| `SignatureVerificationReason::XmlSignature` for an embedded signature over changed content | Now `ReferenceDigest` | [Match `ReferenceDigest`](#match-referencedigest-for-changed-signed-content) |
| `SignatureVerificationReason::XmlSignature` for imported metadata without a signature | Now `SignatureMissing` | [Match `SignatureMissing` for unsigned metadata](#match-signaturemissing-for-unsigned-metadata) |
| `Crypto` for a metadata or HTTP-Redirect signature that no trusted key can check | Now `SignatureVerification`, or `AlgorithmUnsupported` for an algorithm that the crypto provider does not implement | [Match `SignatureVerification` or `AlgorithmUnsupported`](#match-signatureverification-or-algorithmunsupported-when-no-key-can-check-the-signature) |
| `SignatureVerificationReason::XmlSignature` for an SSO response or logout message signed with an algorithm that the crypto provider does not implement | Now `AlgorithmUnsupported` | [Match `SignatureVerification` or `AlgorithmUnsupported`](#match-signatureverification-or-algorithmunsupported-when-no-key-can-check-the-signature) |
| `SignatureVerificationReason::RelayStateCorrelation` | Removed. Match `RelayStateMismatch` or `LimitExceeded` for `RelayStateBytes` | [Handle Redirect RelayState errors](#handle-redirect-relaystate-errors) |
| `Xml(message)`, `Crypto(message)` | Struct variants with a source | [Read the cause](#read-the-cause-from-source) |
| `Base64(error)`, `Deflate(error)`, or `?` on a `base64::DecodeError` or `std::io::Error` | Opaque sources, no `From` | [Convert the errors yourself](#convert-base64-and-io-errors-yourself) |
| A pattern that lists every field of a `SamlError` variant, or code that builds a variant such as `SamlError::IssuerMismatch { .. }` | Variants with fields are non-exhaustive | [End field patterns with `..`](#end-field-patterns-with-) |
| `saml_rs::error::SignatureVerificationReason` and the other reason enums | Also exported at the crate root | [Import the reason enums](#import-the-reason-enums-from-the-crate-root) |

## Handle a sign-in link for another IdP

If you adopt `RequestInitiation::start_sso`, handle the new
`SamlError::RequestInitiationIdpMismatch` variant. The link selected an IdP
other than the configured descriptor you supplied. Explain the failure or
ask for a new selection. Do not silently switch IdPs.

Existing calls to `ServiceProvider::start_sso` need no changes.

## Handle SP lookup errors at a shared login URL

If you adopt `IdentityProvider::receive_sso_with_resolver`, match the new
`SamlError::SpResolution { reason, .. }` variant. Use `SpResolutionReason`
to distinguish missing, ambiguous, invalid, and unknown issuers. A descriptor
for another SP returns `SamlError::IssuerMismatch`.

If you already know the SP, keep calling `IdentityProvider::receive_sso`.
It never returns `SpResolution`.

## Handle IdP lookup errors for unsolicited HTTP-POST

If you adopt `ServiceProvider::accept_unsolicited_sso_with_resolver`, match
`SamlError::IdpResolution { reason, .. }` to distinguish missing, ambiguous,
invalid, and unknown issuers. The lookup uses the message's unauthenticated
issuer. Resolve it against your configured trusted IdPs. Keep using
`ServiceProvider::accept_unsolicited_sso` when you already know which
`IdpDescriptor` to use.

## Handle exact authentication context mismatches

If you [require an exact authentication context](sso-results-and-identities.md#require-an-exact-authentication-context), match
`SamlError::AuthnContextMismatch { expected, actual, .. }` from
`ServiceProvider::finish_sso` or
`ServiceProvider::finish_sso_with_outstanding_logout`. `expected` holds the
required references from the pending request, and `actual` holds the class and
declaration references reported by the consumed assertion's authentication
statements (empty when none were present). Callers and stored snapshots without
the opt-in keep their existing behavior.

Older releases ignore `required_authn_context_class_refs` and
`required_authn_context_decl_refs` when reading stored
`PendingAuthnRequestSnapshot` JSON. Upgrade every instance that can finish a
login before enabling `StartSso::require_exact_authn_context`, and drain or
invalidate pending step-up logins before rolling back to an older release.

## Read the status from `StatusNotSuccess`

`StatusNotSuccess` carries the same `Status` that `SsoOutcome::Failure` takes
and that you pass to `respond_slo`. Before the upgrade, it held two strings:

```rust,ignore
match error {
	SamlError::StatusNotSuccess { top, second } => {
		let denied = top == status_code::RESPONDER
			&& second.as_deref() == Some(status_code::AUTH_FAILED);
	}
	_ => {}
}
```

After the upgrade, compare the typed codes:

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

`status.top_level().as_uri()` and
`status.subordinate().map(SubordinateStatusCode::as_uri)` return the strings
for the status codes. The receiver strips surrounding XML Schema whitespace
from each received code. An empty or whitespace-only top-level `Value`
returns `SamlError::StatusMissing`. An empty or whitespace-only subordinate
`Value` reads as no subordinate code.

`SubordinateStatusCode::try_new` now accepts `&` and `'` in absolute URI
references, such as `https://idp.example/status?a=1&b=2`.

A top-level code outside the four that Core §3.2.2.2 lists, such as
`urn:example:status:Unknown`, now returns `ProtocolProfile` instead of
`StatusNotSuccess`. The response is rejected as before, after the same
signature, `Issuer`, `InResponseTo`, and `Destination` checks.

## Read the replay key from `ReplayDetected`

`ReplayDetected` carries the `ReplayKey` that was already accepted, not its
cache string. Before the upgrade:

```rust,ignore
SamlError::ReplayDetected { key } if key.starts_with("assertion_id:") => {}
```

After the upgrade, match the key family, or call `cache_key()` for the old
`kind:value` string:

```rust
use saml_rs::{ReplayKey, SamlError};

fn replayed_assertion(error: &SamlError) -> Option<&str> {
	match error {
		SamlError::ReplayDetected {
			key: ReplayKey::Assertion(id),
		} => Some(id.as_str()),
		_ => None,
	}
}
```

A second resolution of the same artifact with a replay cache returns
`ReplayKey::Artifact` with the artifact. Before the upgrade, `key` held the
bare artifact value. The cache is now the `ReplayCache` of the validation
context. See
[Resolve an artifact](soap-artifact-discovery.md#resolve-an-artifact-with-a-channel-and-a-validation-context).
`ReplayKey` is non-exhaustive, so a `match` on it needs a wildcard arm.

## Report artifact store failures with `ArtifactStoreUnavailable`

If you adopt a shared `ArtifactStore` or share an
`Arc<Mutex<IssuedArtifacts>>`, match `SamlError::ArtifactStoreUnavailable { .. }`
for backend failures and poisoned locks. Custom `ArtifactStore` implementations
return `SamlError::ArtifactStoreUnavailable { source }` directly when they
cannot store, look up, or atomically consume an entry. Treat it as a
server-side failure (such as HTTP 503) when issuing an artifact.
`answer_artifact_resolve` does not return it: a store failure there gives an
answer without the message, as
[Send the ArtifactResponse for store, signature, and request failures](artifact-resolve-answers.md#handle-a-failing-artifact-store)
describes. The identity provider never releases an unconsumed artifact when
the store fails.

## Report replay cache failures with `ReplayCacheUnavailable`

A cache that cannot check or store a key returns
`ReplayCacheUnavailable` with the storage error as its source. Before the
upgrade, an implementation had only `Invalid(String)` for this:

```rust,ignore
let stored = self.store.insert(key.cache_key(), expires_at)
	.map_err(|error| SamlError::Invalid(error.to_string()))?;
```

After the upgrade:

```rust
use std::time::SystemTime;
use saml_rs::{ReplayCache, ReplayKey, SamlError};

struct SharedCache;

impl SharedCache {
	fn insert(&mut self, _key: String, _expires_at: SystemTime) -> Result<bool, std::io::Error> {
		Ok(true)
	}
}

impl ReplayCache for SharedCache {
	fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
		let inserted = self
			.insert(key.cache_key(), expires_at)
			.map_err(|error| SamlError::ReplayCacheUnavailable {
				source: Box::new(error),
			})?;
		if inserted {
			Ok(())
		} else {
			Err(SamlError::ReplayDetected { key })
		}
	}
}
```

`InMemoryReplayCache` returns `ReplayCacheUnavailable` when its entry limit
is reached, and its `Mutex` adapters return it for a poisoned lock. Treat the
variant as a server-side failure: the message itself can be genuine.

## Match the new variants instead of message text

These failures returned `Invalid`, `Xml`, or `Crypto` with a message. Match
the variant in the right column:

| Before | After |
| --- | --- |
| `Invalid` with `ERR_XML_LIMIT_EXCEEDED` | `LimitExceeded` with the corresponding `ResourceLimit` and its `maximum`. See [signature processing limits](signature-reference-shape.md#handle-signature-processing-limits) and [namespace limits](namespace-name-references.md). |
| `Invalid` with `ERR_BASE64_OUTPUT_LIMIT_EXCEEDED` | `LimitExceeded` with `ResourceLimit::Base64DecodedBytes` |
| `Invalid` with `ERR_DEFLATE_OUTPUT_LIMIT_EXCEEDED` | `LimitExceeded` with `ResourceLimit::InflatedBytes` |
| `Invalid` with `ERR_DECRYPTION_LIMIT_EXCEEDED` | `LimitExceeded` with `ResourceLimit::DecryptionWork` |
| `Invalid` for a received `RelayState` over 4096 bytes | `LimitExceeded` with `ResourceLimit::RelayStateBytes` |
| `Invalid` for a full or poisoned `InMemoryReplayCache` | `ReplayCacheUnavailable` |
| `Invalid` when the `with_recipient_endpoint` URL is not published | `RecipientEndpointNotPublished` |
| `Invalid` when several receiving endpoints are published and none is selected | `RecipientEndpointAmbiguous` |
| `Invalid` with `ERR_AMBIGUOUS_FLOW_INPUT`, `ambiguous form field`, `ambiguous Redirect field {name}`, `ambiguous SAMLart`, or `ambiguous RelayState` | `DuplicateBindingParameter { name, .. }` |
| `Invalid` with `missing form field {name}`, `missing Redirect field {name}`, or `missing SAMLart` | `MissingBindingParameter { name, .. }` |
| `Xml` for elements nested deeper than 65,535 levels, with `XmlLimits::max_depth` above 65,535 | `LimitExceeded` with `ResourceLimit::XmlDepth` and `maximum` 65,535 |
| `Crypto` from signing or signature verification, or `Xml` from encryption or decryption, for elements nested deeper than 128 levels | `LimitExceeded` with `ResourceLimit::XmlDepth` and `maximum` 128 |
| `Xml` with `ERR_EMPTY_ASSERTION` | `AssertionMissing` |
| `Crypto` with `ERR_UNDEFINED_ENCRYPTED_ASSERTION` | `EncryptionRequired { element: "Assertion", .. }` for a plaintext assertion that `XmlEncryptionPolicy` requires in encrypted form, `AssertionMissing` for none. For an unsigned response with a plaintext and an encrypted assertion, see [unsigned responses whose assertions are each signed](assertion-signatures-in-unsigned-responses.md) |
| `Crypto` for XML that signature verification or decryption could not parse | `Xml` with the parser error as `source` |

Before the upgrade, a limit check compared text:

```rust,ignore
let too_large = matches!(&error, SamlError::Invalid(message)
	if message.contains("ERR_XML_LIMIT_EXCEEDED"));
```

After the upgrade:

```rust
use saml_rs::{ResourceLimit, SamlError};

fn http_status(error: &SamlError) -> u16 {
	match error {
		SamlError::LimitExceeded {
			limit: ResourceLimit::XmlBytes | ResourceLimit::InflatedBytes,
			..
		} => 413,
		SamlError::ReplayCacheUnavailable { .. } => 503,
		_ => 400,
	}
}
```

A signed success `Response` without an assertion used to return
`IssuerMismatch { actual: None, .. }`. It now returns `AssertionMissing`.

A received `Response`, selected assertion, `AuthnRequest`, `LogoutRequest`,
`LogoutResponse`, `ManageNameIDRequest`, or `ManageNameIDResponse` with a
second `Issuer` used to return `IssuerMismatch { actual: None, .. }`, the
value of a missing `Issuer`, even when both name the expected peer. It now
returns `ProtocolProfile` with the message
`<element> allows at most one Issuer`, at the same point in the checks. The
message is still rejected. If you count `IssuerMismatch` as a trust or
configuration failure, a repeated `Issuer` no longer reaches that count.

A signed error `Response` sent to a service provider that requires encrypted
assertions used to fail with `Crypto` and
`ERR_UNDEFINED_ENCRYPTED_ASSERTION`, which hid the identity provider's status.
It now returns `StatusNotSuccess` after the same signature, `Issuer`,
`InResponseTo`, and `Destination` checks as an unencrypted one.

These messages changed text and keep their variant:

| Variant | Old message | New message |
| --- | --- | --- |
| `Invalid` | `ERR_UNSAFE_POST_BINDING_ACTION_URL` | `POST form action must be an absolute HTTP(S) URL` |
| `Invalid` | `ERR_PARTIAL_POST_BINDING_SIGNATURE` | `POST form needs both SigAlg and Signature, or neither` |
| `Invalid` | `ERR_UNDEFINED_PARSERTYPE` | `flow options name no parser type` |
| `Xml` | `ERR_MULTIPLE_METADATA_ENTITYDESCRIPTOR` | `metadata has more than one EntityDescriptor` |

The `Display` text of `InvalidInResponseTo` is now
`request ID for response correlation is empty`, and that of
`PotentialWrappingAttack` is `signature wrapping attempt detected`.

## Replace the binding and status variants

`UndefinedBinding` is removed. Each case it covered returns a variant that
names the binding or the mistake:

| Case | After |
| --- | --- |
| `SsoRequestBinding`, `SsoResponseBinding`, `LogoutBinding`, or `NameIdManagementBinding` `try_from` a binding it does not support | `UnsupportedBinding { binding, .. }` |
| An `Inbound` whose binding the operation does not handle | `UnsupportedBinding { binding, .. }` |
| `Outbound::redirect_url`, `post_form`, `soap_request`, or `soap_response` on a different delivery action | `OutboundDeliveryMismatch { actual, .. }` |
| A pending snapshot whose binding name is not a SAML binding | `Invalid` |

Match on `Outbound::delivery()` to choose how to send any `Outbound`. In an
accessor error, `actual` describes the delivery action. An artifact delivered
in a form reports `Binding::Post`.

`UndefinedStatus` is renamed `StatusMissing`. Its `Display` text is
`response status code is missing`.

```rust
use saml_rs::constants::Binding;
use saml_rs::{AuthnRequest, Outbound, SamlError};

fn redirect_location(outbound: &Outbound<AuthnRequest>) -> Result<&str, String> {
	match outbound.redirect_url() {
		Ok(url) => Ok(url),
		Err(SamlError::OutboundDeliveryMismatch {
			actual: Binding::Post | Binding::SimpleSign,
			..
		}) => Err("render this request with post_form()".into()),
		Err(error) => Err(error.to_string()),
	}
}
```

## Match `BindingSignature`

`SignatureVerificationReason::DetachedMessageSignature` is renamed
`BindingSignature`. It still means that the `Signature` parameter of an
HTTP-Redirect or HTTP-POST-SimpleSign message failed verification. The new
name matches `SsoSession::binding_signature_algorithm_uri()`. XML-DSig uses
"detached" for a kind of XML signature, which this one is not. The `Display`
text is `binding signature`.

```rust
use saml_rs::{SamlError, SignatureVerificationReason};

fn binding_signature_failed(error: &SamlError) -> bool {
	matches!(
		error,
		SamlError::SignatureVerification {
			reason: SignatureVerificationReason::BindingSignature,
			..
		}
	)
}
```

For HTTP-Redirect and HTTP-POST-SimpleSign, handle a malformed base64
`Signature` as `SamlError::Base64`. If any usable certificate rejects the
signature and none verifies it, the error is still `BindingSignature`.
If no configured certificate can be loaded, or each key is refused because
the `XmlSignatureProfile` or the crypto provider does not verify with a key of
its size, the verifier returns the first of those errors, a
`SamlError::Crypto`, so you can fix the configuration.

## Match `ReferenceDigest` for changed signed content

An embedded XML signature fails in one of two ways. A `DigestValue` does not
match the referenced content as received, or no trusted key verifies
`SignatureValue`. Before the
upgrade, both returned `SignatureVerificationReason::XmlSignature`, and
`ReferenceDigest` was never returned.

Now each failure has its own reason:

| Failure | Reason |
| --- | --- |
| The signed content changed after signing | `ReferenceDigest` |
| The content canonicalizes differently in the received document, such as a message signed alone with Canonical XML and then wrapped in SOAP | `ReferenceDigest` |
| The configured certificate is not the signer's, or `SignatureValue` changed | `XmlSignature` |

The verifier checks the digests before it tries a key. A message signed by
another key whose content also changed returns `ReferenceDigest`.

The change applies to SSO responses and assertions, logout and NameID
Management messages, `AuthnRequest` signatures, SOAP messages, and signed
metadata. Both reasons still reject the message.

If your code matches `XmlSignature` to detect any failed embedded signature,
match `ReferenceDigest` too:

```rust
use saml_rs::{SamlError, SignatureVerificationReason};

fn embedded_signature_failed(error: &SamlError) -> bool {
	matches!(
		error,
		SamlError::SignatureVerification {
			reason: SignatureVerificationReason::XmlSignature
				| SignatureVerificationReason::ReferenceDigest,
			..
		}
	)
}
```

The `Display` text of the new case is
`signature verification failed: reference digest`. Update log filters that
look for `xml signature`.

## Match `SignatureVerification` or `AlgorithmUnsupported` when no key can check the signature

A trusted key can fail to check a signature before it compares the signature
value:

- The key has another type than the signature algorithm, such as an EC
  certificate for an RSA signature.
- The signature value is malformed, such as a `SignatureValue` that is not
  base64, or an ECDSA `Signature` parameter of the wrong length.
- The crypto provider does not implement the `SignatureMethod`, `SigAlg`, or
  `DigestMethod`, such as RSA-SHA1 on `crypto-fips`.

In 0.8, these cases returned `SamlError::Crypto` from a signed metadata import
and from the `Signature` parameter of HTTP-Redirect and HTTP-POST-SimpleSign.
SSO responses and logout messages returned
`SignatureVerificationReason::XmlSignature` for the same signature.

Now each case returns the same error on every path. A key of another type or
a malformed signature value returns `SamlError::SignatureVerification`:

| Signature | Reason |
| --- | --- |
| Metadata that `IdpDescriptor::from_metadata_xml`, `SpDescriptor::from_metadata_xml`, or `MetadataAggregate::from_xml` imports | `XmlSignature` |
| HTTP-Redirect or HTTP-POST-SimpleSign `Signature` parameter | `BindingSignature` |
| SSO response, logout message, or SOAP message | `XmlSignature` |

The error no longer carries the provider's message, such as which
`SignatureMethod` no trusted key fits. Compare the configured certificates
with the peer's signature algorithm instead.

An algorithm that the crypto provider does not implement returns
`SamlError::AlgorithmUnsupported`, the error that a signature outside the
`XmlSignatureProfile` returns. The configured certificate can be the signer's.
Ask the peer to sign with an algorithm that the provider implements, or build
with a provider that implements the peer's algorithm.

A document in which two elements share an identifier value that
`PotentialWrappingAttack` does not cover, such as an `id` attribute, also
returns `XmlSignature` now, on every path. It returned `Crypto` before.

When no configured certificate can be used, because each fails to load or
the `XmlSignatureProfile` refuses its key, the error is still
`SamlError::Crypto`. An RSA certificate shorter than 2048 bits under
`AllowWeakAlgorithms` is now refused the same way on a build that cannot
verify with it, which is every build except RustCrypto with
`crypto-legacy-algorithms`. When it was the only certificate, SSO responses
and logout messages returned `XmlSignature` for it in 0.8. Every case still
rejects the message.

If your code matched `Crypto` or `XmlSignature` to report a peer whose key
or algorithm does not fit, match these errors instead:

```rust
use saml_rs::{SamlError, SignatureVerificationReason};

fn signature_refusal(error: &SamlError) -> &'static str {
	match error {
		SamlError::AlgorithmUnsupported => "the peer's signature algorithm is not accepted",
		SamlError::SignatureVerification {
			reason:
				SignatureVerificationReason::XmlSignature
				| SignatureVerificationReason::BindingSignature,
			..
		} => "no trusted key verifies the signature",
		SamlError::Crypto { .. } => "a configured certificate cannot be used",
		_ => "the message was refused",
	}
}
```

## Match `SignatureMissing` for unsigned metadata

In 0.8, `IdpDescriptor::from_metadata_xml` and `SpDescriptor::from_metadata_xml`
returned `SignatureVerificationReason::XmlSignature` for metadata without a
signature when the `MetadataTrustPolicy` requires one. The same reason meant
that no pinned certificate verifies the signature, so a log could not tell an
unsigned document from a wrong pinned certificate.

The imports now return `SamlError::SignatureMissing` for metadata without a
signature, also when `trusted_certificates` is empty.
`MetadataAggregate::from_xml` returns the same error. A signature that no
pinned certificate verifies still returns `SamlError::SignatureVerification`.
Both errors still refuse the import.

Before the upgrade, one arm caught both failures:

```rust,ignore
SamlError::SignatureVerification {
	reason: SignatureVerificationReason::XmlSignature,
	..
} => "metadata signature is missing or does not verify",
```

After the upgrade, match each failure:

```rust
use saml_rs::{SamlError, SignatureVerificationReason};

fn metadata_refusal(error: &SamlError) -> &'static str {
	match error {
		SamlError::SignatureMissing => "the metadata has no signature",
		SamlError::SignatureVerification {
			reason: SignatureVerificationReason::XmlSignature,
			..
		} => "no pinned certificate verifies the metadata signature",
		_ => "the metadata import failed",
	}
}
```

When an import returns `SignatureMissing`, do not retry it with
`MetadataTrustPolicy::Unverified`. Anyone who can change the document in
transit can also remove its signature. Select `Unverified` only when another
channel authenticates the document.

The `Display` text is `signature missing where required`. Update log filters
that look for `xml signature`.

## Handle Redirect RelayState errors

If you matched `SignatureVerificationReason::RelayStateCorrelation`, replace
that arm with the two errors for mismatched signed and consumed HTTP-Redirect
`RelayState` values. When both values fit the receive limit, match
`SamlError::RelayStateMismatch { expected, actual, .. }`, including when a
value exceeds the 80-byte send limit. When either exceeds the receive limit,
match `SamlError::LimitExceeded { limit: ResourceLimit::RelayStateBytes, .. }`.

## Read the cause from `source`

`Xml` and `Crypto` are struct variants. `message` says what failed. When a
parser or the XML security backend caused the failure, `source` holds that
error, and `std::error::Error::source` returns it. The cause is no longer
copied into `message` or into the `Display` text.

```rust,ignore
// Before
SamlError::Xml(message) => log::warn!("bad XML: {message}"),
```

```rust
use std::error::Error;
use saml_rs::SamlError;

fn log_line(error: &SamlError) -> String {
	let mut line = error.to_string();
	let mut cause = error.source();
	while let Some(next) = cause {
		line.push_str(": ");
		line.push_str(&next.to_string());
		cause = next.source();
	}
	line
}

fn is_xml(error: &SamlError) -> bool {
	matches!(error, SamlError::Xml { .. })
}
```

An error reporter such as `anyhow` prints the same chain with `{:#}`.

## Convert base64 and I/O errors yourself

`SamlError` no longer implements `From<base64::DecodeError>` or
`From<std::io::Error>`. `Base64` and `Deflate` are struct variants whose
`source` is an opaque `Box<dyn Error + Send + Sync>`, so neither type is part
of the public API. A function that used `?` on those errors and returned
`SamlError` no longer compiles:

```rust,ignore
fn decode(field: &str) -> Result<Vec<u8>, SamlError> {
	Ok(STANDARD.decode(field)?)
}
```

Return an error type that can carry the decoder's error.

```rust
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

fn decode(field: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
	Ok(STANDARD.decode(field)?)
}
```

## End field patterns with `..`

Every `SamlError` variant with named fields is `#[non_exhaustive]`, except
`ReplayDetected`, `ReplayCacheUnavailable`, and `ArtifactStoreUnavailable`. A
later release can add a field to such a variant without breaking you. Outside
`saml-rs`, a pattern on one of these variants ends with `..`, and code cannot
build one.

Before the upgrade, a pattern could list every field:

```rust,ignore
SamlError::IssuerMismatch { expected, actual } => log_issuer(expected, actual),
```

After the upgrade:

```rust
use saml_rs::SamlError;

fn issuer(error: &SamlError) -> Option<(&str, Option<&str>)> {
	match error {
		SamlError::IssuerMismatch {
			expected, actual, ..
		} => Some((expected, actual.as_deref())),
		_ => None,
	}
}
```

A test that built one of these variants as a fake error builds its own error
type instead. A `ReplayCache` implementation still returns
`SamlError::ReplayDetected { key }` and
`SamlError::ReplayCacheUnavailable { source }` directly, and an `ArtifactStore`
implementation returns `SamlError::ArtifactStoreUnavailable { source }`
directly.

## Import the reason enums from the crate root

`SignatureVerificationReason`, `ReferenceResolutionReason`,
`SubjectConfirmationReason`, `TimeWindowField`, and the new `ResourceLimit`
are exported next to `SamlError`. The `saml_rs::error` paths still work.

```rust
use saml_rs::{ResourceLimit, SamlError, SignatureVerificationReason, TimeWindowField};
```
