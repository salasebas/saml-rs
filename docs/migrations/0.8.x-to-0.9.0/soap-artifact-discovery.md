# Upgrade SOAP, artifact resolution, and discovery cookie code

[How to upgrade from 0.8 to 0.9](README.md)

This guide covers callers of `saml-rs`, `opensaml`, `samlify`, and `samlet`
that send SAML messages over SOAP or through the browser, resolve or answer
artifacts, or write the `_saml_idp` cookie. Apply the sections that match your
integration.

## Address mandatory SOAP headers to their receiver

This affects SOAP receivers for artifact resolution, logout, and name
identifier management.

If your deployment relies on a SOAP receiver to reject an unsupported header,
qualify `mustUnderstand="1"` with the SOAP 1.1 envelope namespace. Omit
`soap:actor` to address the ultimate destination, or set it to
`http://schemas.xmlsoap.org/soap/actor/next` to address the next SOAP node.
Previously an unprefixed attribute could trigger the rejection, and the actor
had no effect. Receivers now ignore headers addressed to other actors. If
your peer sends `&#xA0;1`, have it send `1`. The receivers now treat a value
padded with U+00A0 as optional. Rust call sites stay the same.

## Send a SOAP `Issuer` without surrounding whitespace

**Affects:** deployments whose peer writes whitespace around the entity ID in
the `<saml:Issuer>` of an `ArtifactResolve`, `ArtifactResponse`,
`ManageNameIDRequest`, or `ManageNameIDResponse` sent over SOAP.

**Before:** the SOAP receivers trimmed the `Issuer` content before they
compared it with the peer's entity ID. Web Browser SSO, Single Logout, and
HTTP-Redirect name identifier management already compared it exactly.

**Now:** every flow compares the content exactly, as SAML Core §1.3.1 requires
for `xs:string` values. A padded `Issuer` returns `SamlError::IssuerMismatch`
from `ArtifactResolution::finish`, `receive_name_id_management`, and
`StartedNameIdManagement::finish`. `answer_artifact_resolve` withholds the
message with `ArtifactWithheld::DifferentPresenter` and leaves the artifact
outstanding. Rust call sites stay the same.

**Upgrade:** have the peer write its entity ID in `<saml:Issuer>` with no
whitespace around it. No option restores the trim.

## Send a SOAP `Artifact` without non-ASCII whitespace

**Affects:** identity providers whose peer writes non-ASCII whitespace, such
as U+00A0, around the `<samlp:Artifact>` of an `ArtifactResolve`.

**Before:** `answer_artifact_resolve` trimmed every Unicode whitespace
character around the artifact, so such a request still resolved.

**Now:** the artifact is decoded by the same base64 rules as a `SAMLart`.
Space, tab, line feed, form feed, and carriage return are still ignored.
Another character outside the base64 alphabet makes the artifact unreadable,
and `answer_artifact_resolve` withholds the message with
`ArtifactWithheld::NotOutstanding` and leaves the artifact outstanding. Rust
call sites stay the same.

**Upgrade:** have the peer write the base64 artifact alone in
`<samlp:Artifact>`. No option restores the trim.

## Send the SOAP headers from `headers()`

**Affects:** code that calls `soap_action()`, `cache_control()`, `pragma()`,
or `content_type()` on `SoapRequest`, `SoapResponse`, or `AnsweredArtifact`.

**Before:** each header had its own method, and each method returned the same
constant on every value.

**Now:** the methods are removed. `SoapRequest::headers()` returns
`Content-Type`, `SOAPAction`, `Cache-Control`, and `Pragma`.
`SoapResponse::headers()` returns `Content-Type`, `Cache-Control`, and
`Pragma`. Both return `&[HttpHeader]`.
The values are unchanged. For a SOAP logout message, `Outbound::headers()`
returns the same list.

**Upgrade:** copy every header the slice holds onto the HTTP message.

Before the upgrade:

```rust,ignore
let request = resolution.request();
let response = client
	.post(request.endpoint().as_str())
	.header("SOAPAction", request.soap_action())
	.header("Cache-Control", request.cache_control())
	.header("Pragma", request.pragma())
	.header("Content-Type", request.content_type())
	.body(request.envelope().to_string())
	.send()?;
```

After the upgrade:

```rust,ignore
let request = resolution.request();
let mut post = client.post(request.endpoint().as_str());
for header in request.headers() {
	post = post.header(header.name(), header.value());
}
let response = post.body(request.envelope().to_string()).send()?;
```

## Send the browser headers from `Outbound::headers`

**Affects:** identity providers that send `ArtifactDelivery::CACHE_CONTROL` or
`ArtifactDelivery::PRAGMA` with an artifact. Every caller that sends an
`Outbound` should read the upgrade.

**Before:** the two constants held the `Cache-Control` and `Pragma` values for
the HTTP response that carries an artifact. Nothing gave those values for a
plain redirect or POST form, although Bindings §3.4.5.1 and §3.5.5.1 recommend
them there as well.

**Now:** the two constants are removed. `Outbound::headers()` returns the
headers to send with any outbound message. A redirect or a POST form, including
one that carries an artifact, gets `Cache-Control: no-cache, no-store` and
`Pragma: no-cache`. A SOAP logout message gets the `SoapRequest::headers()` or
`SoapResponse::headers()` list. The slice does not hold `Location`, which is
`redirect_url()`, or the `Content-Type` of the page that renders the form.

**Upgrade:** copy every header the slice holds onto the HTTP response, for
every redirect and form you send, not only for an artifact.

Before:

```rust,ignore
let response = Response::builder()
	.status(StatusCode::SEE_OTHER)
	.header("Location", outbound.redirect_url()?)
	.header("Cache-Control", ArtifactDelivery::CACHE_CONTROL)
	.header("Pragma", ArtifactDelivery::PRAGMA)
	.body(Body::empty())?;
```

After:

```rust,ignore
let mut response = Response::builder()
	.status(StatusCode::SEE_OTHER)
	.header("Location", outbound.redirect_url()?);
for header in outbound.headers() {
	response = response.header(header.name(), header.value());
}
let response = response.body(Body::empty())?;
```

## Build SOAP envelopes with `SoapRequest::try_new` and `SoapResponse::try_new`

**Affects:** callers of `SoapProtocolMessage::request` or
`SoapProtocolMessage::response_envelope`.

**Before:** `SoapProtocolMessage::request(endpoint, xml)` returned a
`SoapRequest`, and `SoapProtocolMessage::response_envelope(xml)` returned the
envelope as a `String`.

**Now:** both are removed. `SoapRequest::try_new(endpoint, xml)` and
`SoapResponse::try_new(xml)` build the values, and `envelope()` returns the
envelope. Use `SoapBodyElement::from_envelope` to read the body element from a
received envelope.

| Before | After |
| --- | --- |
| `SoapProtocolMessage::request(endpoint, xml)?` | `SoapRequest::try_new(endpoint, xml)?` |
| `SoapProtocolMessage::response_envelope(xml)?` | `SoapResponse::try_new(xml)?.envelope().to_string()` |

## Read the artifact response from `AnsweredArtifact::response`

**Affects:** identity providers that call `answer_artifact_resolve`.

**Before:** `AnsweredArtifact::envelope()` returned the SOAP envelope, and
`AnsweredArtifact` had its own header methods.

**Now:** `AnsweredArtifact::response()` returns the `SoapResponse`, which is
the type every other SOAP answer uses. `envelope()` and the header methods are
removed from `AnsweredArtifact`. `release()` is unchanged.

**Upgrade:** replace `answer.envelope()` with `answer.response().envelope()`,
and send the headers from `answer.response().headers()`.

## Pass the protocol XML to `issue_artifact`

**Affects:** identity providers that call `Saml<Idp>::issue_artifact`.

**Before:** the message was an `IssuedMessage`. You built it with
`IssuedMessage::web_browser_sso_response(xml)` for a `<Response>` and with
`IssuedMessage::protocol(xml)` for any other element. Each constructor
rejected the other kind.

**Now:** `IssuedMessage` is removed. `issue_artifact` takes the XML as `&str`
and reads the element. It releases a `<Response>` only over an exchange that
is mutually authenticated, integrity protected, and confidential, and any
other protocol element over a mutually authenticated, integrity-protected
exchange. Those are the rules the two constructors selected. A channel that
attests mutual authentication and integrity, or a signature on each message,
provides the authentication and integrity. Malformed XML returns
`SamlError::Xml`, and an element outside the SAML protocol namespace returns
`SamlError::ProtocolProfile`, as before.

**Upgrade:**

Before:

```rust,ignore
let message = IssuedMessage::protocol(logout_request_xml)?;
let artifact = idp.issue_artifact(&sp, message, 0, &mut issued)?;
```

After:

```rust
# use saml_rs::{ArtifactStore, IdentityProvider, SpDescriptor};
# fn run(idp: IdentityProvider, sp: SpDescriptor, logout_request_xml: String, mut issued: impl ArtifactStore) -> Result<(), saml_rs::SamlError> {
let artifact = idp.issue_artifact(&sp, &logout_request_xml, 0, &mut issued)?;
# Ok(()) }
```

To answer an `AuthnRequest` with an artifact, keep using
`respond_sso_artifact`, which builds and stores the `<Response>`.

## Pass an `ArtifactStore` to artifact issuing and resolution

**Affects:** identity providers that wrap `IssuedArtifacts` in a custom
`DerefMut<Target = IssuedArtifacts>` type and relied on implicit deref
coercion when calling `issue_artifact`, `respond_sso_artifact`,
`initiate_sso_artifact`, or `answer_artifact_resolve`.

**Before:** those four methods accepted only `&mut IssuedArtifacts`.

**Now:** they accept `&mut (impl ArtifactStore + ?Sized)`. `IssuedArtifacts`,
`Box<T>`, `MutexGuard<'_, T>`, `RwLockWriteGuard<'_, T>`, `RefMut<'_, T>`,
`&Mutex<IssuedArtifacts>`, and `Arc<Mutex<IssuedArtifacts>>` all implement
`ArtifactStore`, so existing callers passing those types continue to work.
Clustered deployments can pass a shared `ArtifactStore` implementation instead.

**Upgrade:** if a helper is generic over `G: DerefMut<Target = IssuedArtifacts>`
or wraps `IssuedArtifacts` in a custom smart pointer, dereference explicitly
(`&mut *wrapper`) or implement `ArtifactStore` for the wrapper.

## Resolve an artifact with a channel and a validation context

**Affects:** service providers that call `Saml<Sp>::resolve_artifact`.

**Before:** `resolve_artifact` took an `ArtifactDereference` and an
`&mut ArtifactUses`:

- `ArtifactDereference::web_browser_sso(channel)` required a mutually
  authenticated, integrity-protected, and confidential channel, and accepted
  only a `<Response>`.
- `ArtifactDereference::protocol(channel)` did not require confidentiality,
  and rejected a `<Response>`.
- `ArtifactUses::enforce_single_use(period)` kept the artifacts this process
  resolved in memory. `ArtifactUses::allow_reuse()` kept none.

**Now:** `ArtifactDereference` and `ArtifactUses` are removed.
`resolve_artifact` takes the `SoapChannel` and a `SamlValidationContext`:

- Every dereference requires a confidential channel. An unsigned request
  also requires a mutually authenticated, integrity-protected channel. Over a
  channel without mutual authentication, call
  `resolve_artifact_with_signed_request`, and `ArtifactResolution::finish`
  then requires a signed `ArtifactResponse`. Otherwise the call returns
  `SamlError::SoapChannelProtection` before it builds the request.
  `ArtifactResolution::finish` returns a `<Response>` or any other protocol
  element.
- With `ReplayPolicy::RequireCache`, the call stores
  `ReplayKey::Artifact` in your `ReplayCache` until the context time plus
  `SamlValidationContext::with_replay_retention`. That is the cache
  `finish_sso` already uses, so a cache shared by several processes now also
  blocks an artifact resolved in another process. A repeated artifact returns
  `SamlError::ReplayDetected`, as before. A context with a cache and no
  retention returns `SamlError::TimeWindowInvalid` with
  `TimeWindowField::ReplayExpiration`, and stores nothing.
- The call stores the artifact before it sends `ArtifactResolve`, so a
  forged `SAMLart` value also takes a cache entry. A cache with an entry
  limit, such as `InMemoryReplayCache::with_max_entries`, needs room for one
  entry per artifact received during the retention. Otherwise pass a separate
  cache for `resolve_artifact`, so a flood of artifacts cannot fill the cache
  that `finish_sso` uses. A full cache returns
  `SamlError::ReplayCacheUnavailable`.
- `ReplayPolicy::NoCache` skips the check, as `allow_reuse()` did. The
  identity provider still returns the message only once.
- The context time is the instant at which the identity provider metadata
  must be valid. Before, that was the system clock.

**Upgrade:** pass the channel directly. Replace the single-use period with
the retention on a context that holds your replay cache:

```rust,ignore
// Before
let mut uses = ArtifactUses::enforce_single_use(Duration::from_secs(10 * 60));
let resolution = sp.resolve_artifact(
	&idp,
	delivered.artifact(),
	ArtifactDereference::web_browser_sso(channel)?,
	&mut uses,
)?;
```

```rust
# use std::time::{Duration, SystemTime};
# use saml_rs::{
# 	DeliveredArtifact, IdpDescriptor, InMemoryReplayCache, ReplayPolicy, SamlError,
# 	SamlValidationContext, ServiceProvider, SoapChannel,
# };
# fn resolve(
# 	sp: &ServiceProvider,
# 	idp: &IdpDescriptor,
# 	delivered: &DeliveredArtifact,
# 	replay_cache: &mut InMemoryReplayCache,
# ) -> Result<(), SamlError> {
let channel = SoapChannel::mutually_authenticated_confidential();
let resolution = sp.resolve_artifact(
	idp,
	delivered.artifact(),
	channel,
	SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(replay_cache))
		.with_replay_retention(Duration::from_secs(10 * 60)),
)?;
# let _ = resolution;
# Ok(())
# }
```

Choose a retention longer than the lifetime the identity provider gives its
artifacts, as you did for the period.

If you resolved a protocol element other than a `<Response>` over a channel
without confidentiality, protect that channel, for example with TLS. A
deployment that cannot do that has no supported way to resolve the artifact.

## Call `Artifact::try_new`

**Affects:** callers of `Artifact::try_from_encoded`.

**Now:** it is renamed `Artifact::try_new`, like the other validated string
types such as `EntityId::try_new` and `RelayState::try_new`. It accepts the
same values.

## Write the discovery cookie name and path from the constants

**Affects:** identity providers that call `name()`, `path()`, or `secure()` on
`CommonDomainCookie`.

**Before:** `name()` returned `"_saml_idp"`, `path()` returned `"/"`, and
`secure()` returned `true`, on every cookie.

**Now:** the three methods are removed. Use the constants
`CommonDomainCookie::NAME` and `CommonDomainCookie::PATH`, which hold the same
values, and always mark the cookie `Secure`. `set_cookie_header()` already
writes all three.

Before:

```rust,ignore
let cookie = Cookie::build((common_domain_cookie.name(), common_domain_cookie.value()))
	.path(common_domain_cookie.path())
	.domain(common_domain_cookie.domain())
	.secure(common_domain_cookie.secure());
```

After:

```rust,ignore
let cookie = Cookie::build((CommonDomainCookie::NAME, common_domain_cookie.value()))
	.path(CommonDomainCookie::PATH)
	.domain(common_domain_cookie.domain())
	.secure(true);
```

## Pass the existing discovery cookie

If you call `RememberIdentityProvider::with_existing_cookie` to keep earlier
entries in the discovery cookie, rename the call to
`RememberIdentityProvider::existing_cookie`. Pass the same `_saml_idp` value.

`IdentityProvider::common_domain_cookie` now skips an existing entry that is
empty, is not base64, or does not decode to a URI of at most 1024 characters.
It reads a `%` that does not begin a two-digit hexadecimal escape as itself.
Before, an empty entry, an entry that was not base64 of UTF-8 text, or a
broken escape returned `SamlError::Invalid`, and an entry that was not a URI
was kept. Keep passing the browser's cookie value. The next write removes the
skipped entries and keeps the valid entries in order. An existing value larger
than 8192 bytes still returns `SamlError::Invalid`.

If your own identity provider's identifier contains invalid URI syntax,
`common_domain_cookie` returns `SamlError::Invalid`. Use a valid URI as the
entity ID and update the metadata and peer configurations that refer to it.

## Pass a common domain that does not end in a number

**Affects:** identity providers that pass `IdentityProvider::common_domain_cookie`
a common domain whose last label is a number.

**Before:** the writer rejected only a dotted-decimal IPv4 address with four
parts, such as `1.2.3.4`. It accepted `example.123`, `1.2.3`, `2130706433`,
and `0x7f.1`.

**Now:** the writer returns `SamlError::Invalid` when the last label of the
common domain holds only digits, or holds `0x` or `0X` alone or followed only
by hexadecimal digits. Browsers read such a name as an IPv4 address or refuse it
as a host, so no browser host can share a cookie under it. Rust call sites
stay the same.

**Upgrade:** pass the DNS name that the identity provider and service
providers share, such as `example.org`. A label before the last one can be a
number, such as `123.example`.
