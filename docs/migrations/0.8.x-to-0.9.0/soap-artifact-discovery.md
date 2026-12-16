# Upgrade SOAP, artifact resolution, and discovery cookies

[Upgrade guide](README.md)

## Build and send messages

| Before | After |
| --- | --- |
| `SoapProtocolMessage` | `SoapBodyElement`. Read with `from_envelope` and validate with the typed receive operation. |
| `SoapProtocolMessage::request(endpoint, xml)?` | `SoapRequest::try_new(endpoint, xml)?` |
| `SoapProtocolMessage::response_envelope(xml)?` | `SoapResponse::try_new(xml)?.envelope().to_string()` |
| `answer.envelope()` on `AnsweredArtifact` | `answer.response().envelope()` |
| `Absent` in `PartyAuthentication`, `MessageIntegrity`, or `MessageConfidentiality` | `Unattested`. Use `SoapChannel::unattested()` if you attest none. |
| `Artifact::try_from_encoded` | `Artifact::try_new` |

Replace `soap_action()`, `cache_control()`, `pragma()`, and `content_type()`
with `headers()` on the SOAP request or response. Copy every header.

```rust,ignore
let request = resolution.request();
let mut post = client.post(request.endpoint().as_str());
for header in request.headers() {
	post = post.header(header.name(), header.value());
}
let response = post.body(request.envelope().to_string()).send()?;
```

Replace `ArtifactDelivery::CACHE_CONTROL` and `ArtifactDelivery::PRAGMA` with
`Outbound::headers()` for every redirect, POST form, and SOAP logout.
Set `Location` from `redirect_url()` or the form page's `Content-Type` separately.

## Prepare SOAP XML

- Use SOAP 1.1 `soap:mustUnderstand="1"` without padding. Omit `soap:actor`
  for the ultimate destination or use
  `http://schemas.xmlsoap.org/soap/actor/next` for the next node.
  Receivers ignore headers for other actors.
- Omit processing instructions inside SAML elements before signing.
  Regenerate and sign affected messages. SOAP constructors and
  `issue_artifact` return `SamlError::Xml` for these instructions.
  A leading XML declaration is valid.
- Send the exact entity ID in `Issuer`. Extra whitespace causes
  `IssuerMismatch` or `ArtifactWithheld::DifferentPresenter` on resolution requests.

## Verify SOAP signatures

Keep each nonempty `ID` and `AssertionID` value unique outside the SOAP
header. The duplicate check now includes every matching attribute, even
when two attributes on one element use different namespace prefixes.

Artifact resolution and name identifier management now verify every present
message signature, even on mutually authenticated channels. Enable a crypto
provider and import current signing certificates into the peer's
`SpDescriptor` or `IdpDescriptor`. For HMAC, use `with_hmac_secret`.
After key rotation, start a new exchange with the updated descriptor.
Both `finish` methods use the original keys and return verification errors directly.

On mutually authenticated channels with integrity protection, unsigned
messages remain valid. For signed requests, handle these refusals in
`ArtifactRelease` and `NameIdManagementRefusal`.

| Failure | Variant | Status |
| --- | --- | --- |
| Invalid signature | `RequestDenied` | `Requester` with `RequestDenied` |
| Crypto provider missing or unable to start | `VerificationUnavailable` | `Responder` |

For `NameIdManagementReceipt::Refused`, send `refused.response()` and log
`refused.signature_error()`. Signature refusals allow retries.
If authentication depends on the signature or the request's major version
exceeds 2, verification failures return errors. Send a SOAP fault.

### Check logout signatures in the envelope

`receive_slo` and `finish_slo` now include inherited XML attributes such as
`xml:lang` in inclusive canonicalization. Sign in the final envelope or use
exclusive canonicalization. Require one `ds:Reference` to `#ID` and the
enveloped-signature transform, optionally followed by one canonicalization
transform. Whole-document references, XPointer, and incorrect transform order
cause `SignedReferenceMismatch`. Other transforms cause `AlgorithmUnsupported`.

On an unattested channel, expect `SignatureMissing` for unsigned logout
after schema and profile checks but before logout checks. Without a crypto
provider, signed messages still return `Unsupported`.

## Issue artifacts

Replace both `IssuedMessage::protocol` and
`IssuedMessage::web_browser_sso_response` with the SAML protocol XML itself.

```rust,ignore
let artifact = idp.issue_artifact(&sp, &xml, 0, &mut issued)?;
```

Issuance and resolution accept a mutable `ArtifactStore`. Keep
`IssuedArtifacts`. For custom wrappers, pass `&mut *wrapper` or implement
`ArtifactStore`. Issuance reports store errors as `ArtifactStoreUnavailable`.

Reduce message size on `SamlError::LimitExceeded`. Issuance checks the
unsigned SOAP response against default `XmlLimits` and stores nothing on
failure. Older entries or an added response signature can exceed the limit
at resolution. The artifact stays outstanding.

Issuance requires a published SOAP `ArtifactResolutionService` at the given
index. Retiring that endpoint still allows resolution through another
published endpoint. Revoke outstanding artifacts with `IssuedArtifacts::remove`
or wait for expiry.

## Resolve artifacts

Replace `ArtifactDereference` and `ArtifactUses` with a `SoapChannel` and
`SamlValidationContext`. The context time controls metadata validity.
The SP requires confidentiality for every artifact. The IdP requires it
for a `Response`. Both require mutual authentication and integrity.
If the channel lacks either, use `resolve_artifact_with_signed_request`
and a signed `ArtifactResponse`. Insufficient protection causes
`SoapChannelProtection`. Check the returned element type because
`ArtifactResolution::finish` now accepts any protocol element.

Replace `enforce_single_use` with `ReplayPolicy::RequireCache`. Set retention
longer than the IdP's artifact lifetime.

```rust
use std::time::{Duration, SystemTime};
use saml_rs::{
	DeliveredArtifact, IdpDescriptor, InMemoryReplayCache, ReplayPolicy, SamlError,
	SamlValidationContext, ServiceProvider, SoapChannel,
};

fn resolve(
	sp: &ServiceProvider,
	idp: &IdpDescriptor,
	delivered: &DeliveredArtifact,
	replay_cache: &mut InMemoryReplayCache,
) -> Result<(), SamlError> {
	let channel = SoapChannel::mutually_authenticated_confidential();
	let resolution = sp.resolve_artifact(
		idp,
		delivered.artifact(),
		channel,
		SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(replay_cache))
			.with_replay_retention(Duration::from_secs(10 * 60)),
	)?;
	Ok(())
}
```

Missing retention causes `TimeWindowInvalid`. The SP stores
`ReplayKey::Artifact` before sending the request. Size the cache for forged
artifacts too, or isolate it from `finish_sso`. A full cache returns
`ReplayCacheUnavailable`. To retain `allow_reuse()` behavior, use
`ReplayPolicy::NoCache`. The IdP still releases each message once.

## Answer artifact requests

For every `AnsweredArtifact` from `answer_artifact_resolve`, send
`answer.response()` with HTTP 200 and log any `answer.error()`.
Add a wildcard arm for `ArtifactRelease`. Compare `release()` and `response()`
because `AnsweredArtifact` lost `Clone`, `PartialEq`, and `Eq`.

These outcomes leave the message outstanding, as do signature refusals.

| Cause | `release()` | Status |
| --- | --- | --- |
| Store failure | `Withheld(StoreUnavailable)` | `Success` |
| Empty or invalid base64 artifact, including non-ASCII whitespace | `Withheld(NotOutstanding)` | `Success` |
| Missing or duplicate `Artifact`, duplicate `Issuer`, invalid or missing `ID`, `Version`, or UTC `IssueInstant` | `MalformedRequest` | `Requester` |

Rename `ArtifactWithheld::Channel` to `InsufficientChannelProtection` and
`ArtifactWithheld::Destination` to `DestinationMismatch`.

Use an `xs:NCName` for `ID`. An absent or invalid ID omits `InResponseTo`,
so `finish` returns `InResponseToMismatch` before `StatusNotSuccess`.
Use `major.minor` for `Version`. Major versions below 2 cause
`ProtocolProfile`. Later versions take precedence over malformed fields
and get `VersionMismatch`, with `RequestVersionTooHigh` for major versions
above 2. Configured schema validation runs first.

## Update the discovery cookie

Use `CommonDomainCookie::set_cookie_header()` or replace `name()` and `path()`
with `CommonDomainCookie::NAME` and `CommonDomainCookie::PATH`. Replace
`secure()` with `true`.

Rename `RememberIdentityProvider::with_existing_cookie` to `existing_cookie`.
Pass the original `_saml_idp` value. `common_domain_cookie` treats malformed
percent escapes literally and drops entries that fail to decode as base64
URIs of at most 1024 characters.

To avoid `SamlError::Invalid`, keep the existing cookie within 8192 bytes
and use a valid URI for your IdP entity ID. Choose a shared DNS name such as
`example.org`. The last label cannot be all digits or `0x` or `0X` followed
by zero or more hexadecimal digits.
