# Single Logout

<a id="single-logout-rules"></a>

The identity provider is the session authority. The service provider is a
session participant. Either role can start and finish logout with `start_slo`
and `finish_slo`. Both use `receive_slo` to read requests and `respond_slo`
or `respond_slo_refusal` to answer them.

Both roles support HTTP-Redirect, HTTP-POST, HTTP-POST-SimpleSign, and SOAP.
Asynchronous logout uses only the three browser bindings. The SP starts it
with `ServiceProvider::start_async_slo`. The IdP receives the request with
`IdentityProvider::receive_slo_with_async`.

Normative text is Core §3.7, Profiles §4.4, and Bindings §3.2, §3.4, and
§3.5, as corrected by Approved Errata 05, the HTTP-POST-SimpleSign
[Committee Specification 01](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.html)
(CS-01), and the
[Asynchronous Single Logout Profile Extension](https://docs.oasis-open.org/security/saml/Post2.0/saml-async-slo/v1.0/saml-async-slo-v1.0.html)
(Async SLO). [Identifiers](identifiers.md#name-identifier-formats) has the
rules for principal identifiers, and the shared
[SOAP envelope rules](artifact-resolution.md#soap-envelope-rules) cover header
order, `mustUnderstand`, and body contents.

<a id="builds-without-a-crypto-provider"></a>

The tables assume a crypto provider. Without one, the crate cannot sign,
verify, encrypt, or decrypt messages. No logout exchange can complete.
`start_slo`, `start_async_slo`, `respond_slo`, and `respond_slo_refusal` return
`SamlError::Unsupported`. Both `receive_slo` and `finish_slo` reject browser
messages.

## Support

A status covers the role's part in the feature: sending, receiving, or both.

### Messages and bindings

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| `LogoutRequest` over HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign, sent and received | Profiles §4.4.3.1, §4.4.3.3, Bindings §3.4, §3.5, CS-01 §2.4 | Supported | Supported |
| `LogoutResponse` over HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign, sent and received | Profiles §4.4.3.4, §4.4.3.5, Bindings §3.4, §3.5, CS-01 §2.4 | Supported | Supported |
| A `LogoutResponse` on another of those bindings than its request | Profiles §4.4.3.4, §4.4.3.5 | Supported | Supported |
| `LogoutRequest` over SOAP, sent and received | Profiles §4.4.3.1, §4.4.3.3, Bindings §3.2 | Supported | Supported |
| `LogoutResponse` over SOAP, sent and received | Profiles §4.4.3.4, §4.4.3.5, Bindings §3.2 | Supported | Supported |
| `LogoutRequest` and `LogoutResponse` over HTTP-Artifact | Profiles §4.4.3.1, §4.4.3.4, Bindings §3.6 | Not supported | Not supported |
| An XML signature on each message sent over HTTP-POST or SOAP, and its verification on a received one | Core §3.7.1, §3.7.2, Profiles §4.4.4.1, §4.4.4.2 | Supported | Supported |
| `SigAlg` and `Signature` on each message sent over HTTP-Redirect or HTTP-POST-SimpleSign, and their verification on a received one | Profiles §4.4.4.1, §4.4.4.2, Bindings §3.4.4.1, CS-01 §2.4 | [Partial](browser-bindings.md#detached-signatures) | [Partial](browser-bindings.md#detached-signatures) |
| An unsigned SOAP message that the channel authenticates, received | Profiles §4.4.3.1, §4.4.3.4, §4.4.4.1, §4.4.4.2 | Supported | Supported |
| An unsigned SOAP message that the channel authenticates, sent | Profiles §4.4.3.1, §4.4.3.4, §4.4.4.1, §4.4.4.2 | Not supported | Not supported |
| `SingleLogoutService` endpoints of the peer's metadata, `ResponseLocation` included | Profiles §4.4.3.1, §4.4.5, Metadata §2.2.2, §2.4.2, E41 | Supported | Supported |

<a id="browser-bindings"></a>

[Browser bindings](browser-bindings.md) has the encoding, base64, `RelayState`,
signature-input, and cache-header rules of HTTP-Redirect, HTTP-POST, and
HTTP-POST-SimpleSign, and the HTTP duties of the application.
`StartSlo::relay_state` sends a `RelayState` under the
[creator limit](browser-bindings.md#sending-a-relaystate), and `respond_slo`
returns a received one unchanged.

### Logout requests

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| `NameID` as the principal identifier | Core §3.7.1, Profiles §4.4.4.1 | Supported | Supported |
| `EncryptedID` as the principal identifier | Core §3.7.1, §6.1, Profiles §4.4.5, Conformance §3.4 | Supported | Supported |
| `BaseID` as the principal identifier | Core §2.2.1, §3.7.1 | [Partial](#baseid-principal-identifier) | [Partial](#baseid-principal-identifier) |
| `SessionIndex` | Core §3.7.1, Profiles §4.4.4.1, E38 | Supported | Supported |
| A request without `SessionIndex`, for all of the principal's sessions | Profiles §4.4.4.1, E38 | Supported | Supported |
| `NotOnOrAfter` on a sent request | Core §3.7.1, §3.7.3.2 | Supported | Not supported |
| `NotOnOrAfter` on a received request | Core §3.7.1 | Supported | Supported |
| `NotOnOrAfter` at or after that of the latest assertion of the targeted session | Core §3.7.3.2 | Not supported | — |
| `Reason`, sent and received | Core §3.7.1, §3.7.3, E10 | Supported | Supported |
| The asynchronous marker on HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign | Async SLO §2.1, §2.2 | Supported | Supported |
| The asynchronous marker on SOAP | [SOAP exchange](#not-supported) | Not supported | Not supported |
| `supportsAsynchronous` on a metadata endpoint | Async SLO §2.3 | Not supported | Supported |

The identity provider recognizes the asynchronous marker, and the service
provider sends it. `Consent`, caller extensions, and `StatusDetail` are in
[common message fields](common-message-fields.md).

### Logout responses

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Top-level `Success`, `Requester`, `Responder`, or `VersionMismatch`, with an optional subordinate code | Core §3.2.2.2, §3.7.2 | Supported | Supported |
| `PartialLogout` under the session authority's top-level status | Core §3.7.3.2 | Supported | Supported |
| `StatusMessage` | Core §3.2.2.1, §3.2.2.3 | Supported | Supported |
| `VersionMismatch` answer to a request of a newer version | Core §4.1.3.1, §4.1.3.2 | Supported | Supported |
| `Requester` with `RequestDenied` to an expired request and to a SOAP request whose signature does not verify | Core §3.2.1, §3.7.1, Profiles §4.4.3.4, §4.4.3.5 | Supported | Supported |
| The request's `RelayState`, returned in the response | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Supported | Supported |
| Adding a `RelayState` to a response when the request carried none | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Not supported | Not supported |

### Sessions and propagation

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Matching a received request with a stored service provider session | Core §3.7.3.1 | — | [Partial](#session-matching) |
| Applying a received request to an assertion that arrives later | Core §3.7.3.1 | — | [Partial](#session-matching) |
| Propagation to the other session participants, one `LogoutRequest` each | Core §3.7.3.2, Profiles §4.4.3.2, §4.4.3.3 | Supported | — |
| A `LogoutRequest` to an upstream session authority that the identity provider proxied | Core §3.7.3.2 | Not supported | — |

## Partial support

### `BaseID` principal identifier

- **Supported:** both roles accept an authenticated request whose principal
  is a `BaseID`, a decrypted one included, and answer it with `respond_slo`.
  Such a request names no session of either role: a `BaseID` strongly
  matches only an identical `BaseID` (Core §3.3.4, Profiles §4.4.4.1), and
  neither role issues or accepts an assertion whose `Subject` holds one.
  `matches_sp_session` matches no session, and `OutstandingLogout::try_new`,
  which takes a `NameId`, cannot record the request. No later assertion
  could match it.
- **Not supported:** neither role sends a `BaseID` or returns the identifier
  in one, as [identifiers](identifiers.md#not-supported) records, so
  `LogoutRequest::name_id` is `None`.

### Session matching

- **Supported:** `matches_sp_session` matches a stored session, and
  `OutstandingLogout::try_new` records the request for a later assertion, by
  the plaintext `NameID` or the one decrypted from the `EncryptedID`. A
  `BaseID` principal names no session, as the
  [`BaseID` entry](#baseid-principal-identifier) explains.
- **Not supported:** a request whose `EncryptedID` no configured key
  decrypts carries no `NameID`, so `matches_sp_session` matches no session
  and `OutstandingLogout::try_new` cannot record it, as the
  [session matching policy](#session-matching-policies) records.
  A request without `NotOnOrAfter` can still match a stored session.
  `OutstandingLogout::try_new` requires a deadline, so the documented flow
  records no such request and does not apply it to later assertions.

## Rules

<a id="logoutrequest-from-a-session-participant"></a>
<a id="logoutrequest-reason"></a>

### Identity provider and service provider: `start_slo`

Code: `src/api/slo.rs`, `src/logout/creation.rs`, `src/logout/rendering.rs`, `src/model/subject.rs`, `src/binding/signed_message.rs`, `src/xml/profile/outbound_logout_request.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write `Issuer` without `Format` or with the `entity` format | Mandatory | Profiles §4.4.4.1 | Always |
| Write the local entity identifier as `Issuer`, which typed configuration holds to the [entity identifier rule](identifiers.md#entity-identifiers) | Mandatory | Profiles §4.4.4.1, Core §8.3.6 | `SpConfigBuilder::build`, `IdpConfigBuilder::build` |
| Write `ID`, `Version` `2.0`, and a UTC `IssueInstant`, and never a time with a leap second | Mandatory | `RequestAbstractType`, Core §1.3.3 | Always |
| Identify the principal with `NameID`, or `EncryptedID` when selected | Mandatory | Profiles §4.4.4.1, `LogoutRequestType` | `StartSlo::identifier_encryption` |
| Copy `Format`, `NameQualifier`, `SPNameQualifier`, and `SPProvidedID` from the `LogoutSubject` `NameId` | Mandatory | Profiles §4.4.4.1, Core §3.7.1, §3.3.4 | Always |
| Reject a `Format` that is not an absolute URI reference, also when the `NameId` came from an accepted assertion | Mandatory | Core §1.3.2 | Always |
| Sign the request on HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign. CS-01 §2.4 makes the SimpleSign signature optional, but the profile requires the requester to authenticate by signing | Mandatory | Profiles §4.4.3.1, §4.4.4.1, CS-01 §2.4 | Always |
| Write a caller-supplied `Reason`, covered by the request signature, and omit it when unset | Optional | Core §3.7.1, §3.7.3 | `StartSlo::reason` |
| Require an absolute URI reference for a typed `Reason`, with the `anyURI` whitespace and syntax rules of [identifier formats](identifiers.md#name-identifier-formats) | Mandatory | Core §1.3.2, §3.7.1, E10 | `StartSlo::reason` |

### Service provider: `start_slo`

Code: `src/api/slo.rs`, `src/logout/creation.rs`, `src/model/subject.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Omit `Format` when the `NameId` has none | Optional | Core §2.2.2, E60 | Always |
| Reject a value or qualifier with only XML whitespace, under the [service provider request rule](identifiers.md#service-provider-name-id-strings) | Mandatory | Core §1.3.1, XML 1.0 §2.3 | Always |
| Require an unqualified `entity` identifier with an absolute URI reference of at most 1024 characters, including inside `EncryptedID` | Mandatory | Core §8.3.6, §1.3.2 | Always |
| Include at least one `SessionIndex` | Mandatory | Profiles §4.4.4.1, E38 | Always |
| Omit `NotOnOrAfter` | Optional | Core §3.7.1, §3.7.3.2 | Always |
| Refuse the `global-timeout` and `sp-timeout` reasons, which only the session authority sends, after whitespace collapse, on ordinary and asynchronous logout | Mandatory | Core §3.7.3.2, E0 | Always |

<a id="logout-subject"></a>

### Service provider: `SsoSession::logout_subject`

Code: `src/model/sso.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Give no logout subject for an accepted assertion without a `NameID`, because no identifier can strongly match it | Mandatory | Profiles §4.4.4.1, Core §3.3.4 | Always |
| Give no logout subject when the `NameID` value is empty or only XML whitespace, because the request copies the value and a SAML string needs another character. U+00A0 is not XML whitespace | Mandatory | Core §1.3.1, XML 1.0 §2.3 | Always |
| Keep each qualifier of the accepted `NameID` as received, one with only XML whitespace included, so that `matches_sp_session` matches the identity provider's request for the session. `start_slo` refuses to send such a qualifier | Mandatory | Core §3.7.3.1, §3.3.4 | Always |

<a id="asynchronous-single-logout"></a>

### Service provider: `start_async_slo`

Code: `src/api/slo.rs`, `src/api/slo/endpoint.rs`, `src/metadata/endpoints.rs`, `src/logout/rendering.rs`, `src/binding/signed_message.rs`

`start_async_slo` initiates Async SLO over HTTP-Redirect, HTTP-POST, or
HTTP-POST-SimpleSign. The `start_slo` rules above apply. Under Async SLO §2.2,
the identity provider gives the user the outcome and sends no
`LogoutResponse` to the initiator.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read `aslo:supportsAsynchronous` on the selected browser `SingleLogoutService` and distinguish absence from false | Optional | Async SLO §2.3 | `async_slo_support` |
| Include an empty `aslo:Asynchronous` in `samlp:Extensions` after the issuer and any embedded signature, before the principal identifier | Mandatory | Async SLO §2.1, `RequestAbstractType`, `LogoutRequestType` | `start_async_slo` |
| Cover the extension with the query signature on Redirect and the embedded signature on POST | Mandatory | Profiles §4.4.4.1, Bindings §3.4.4.1, §3.5.5.2 | Always |

<a id="logoutrequest-from-a-session-authority"></a>

### Identity provider: `start_slo`

Code: `src/api/slo.rs`, `src/entity.rs`, `src/logout/creation.rs`, `src/model/subject.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Set `NotOnOrAfter` from the [issuance lifetime](web-browser-sso-generation.md#idp-time-precision) and the same `IssueInstant` | Mandatory | Core §3.7.3.2 | Always |
| After choosing the `Format` and before encrypting and signing, reject a value or qualifier with only XML whitespace or a [forbidden XML character](identifiers.md#issued-name-identifiers), a persistent or transient value over 256 characters, an `entity` value that is not an absolute URI reference of at most 1024 characters, and an `entity` `NameID` with a qualifier | Mandatory | Core §1.3.1, §1.3.2, §8.3.6, §8.3.7, §8.3.8, XML 1.0 §2.2 | Always |
| Omit every `SessionIndex` to end all applicable sessions of the principal | Optional | Profiles §4.4.4.1, E38 | Always |

<a id="peer-endpoints"></a>

### Identity provider and service provider: peer endpoints

Code: `src/api/slo.rs`, `src/api/slo/endpoint.rs`, `src/metadata/role.rs`, `src/metadata/endpoints.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read the peer `SingleLogoutService` from the role descriptor of the peer role, never from the other role of an entity that plays both | Optional | Metadata §2.4.2, Profiles §4.4.3.1, §4.4.5 | Always |
| Send a request to the `Location` of the peer `SingleLogoutService`, and a response to its nonempty `ResponseLocation`, else its `Location` | Optional | Profiles §4.4.3.1, §4.4.3.4, §4.4.5, Metadata §2.2.2, E41 | Always |

<a id="logoutresponse"></a>

### Identity provider and service provider: `respond_slo`, `respond_slo_refusal`

Code: `src/api/slo.rs`, `src/logout/creation.rs`, `src/logout/rendering.rs`, `src/model/logout.rs`, `src/model/status.rs`, `src/xml/write.rs`, `src/browser/outbound.rs`, `src/xml/profile/outbound_logout.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Answer a `LogoutRequest` with a `LogoutResponse` | Mandatory | Core §3.7.2, Profiles §4.4.3.4, §4.4.3.5 | `respond_slo` |
| Answer an authenticated request with a newer major version with `VersionMismatch` and the second-level `RequestVersionTooHigh` | Mandatory | Core §4.1.3.1, §4.1.3.2, Profiles §4.4.3.4, §4.4.3.5 | `respond_slo_refusal` |
| Answer an authenticated request of a later 2.x version, such as 2.1, with `VersionMismatch` rather than process it | Optional | Core §4.1.3.1, §4.1.3.2 | `respond_slo_refusal` |
| Answer an authenticated request with `Requester` when it has no `major.minor` `Version` or, at `2.0`, lacks a UTC `IssueInstant`, has a non-UTC `NotOnOrAfter`, lacks exactly one direct principal identifier, has a `SessionIndex` that is empty or has only XML whitespace, or, over SOAP, lacks `ID` | Mandatory | `RequestAbstractType`, `LogoutRequestType`, Core §1.3.1, §1.3.3, §3.2.1, §3.7.1, §3.7.2, §4.1.3, Profiles §4.4.3.4, §4.4.3.5 | `LogoutRequestRefusalReason::MalformedRequest`, `respond_slo_refusal` |
| Answer an authenticated request at or after its skew-adjusted `NotOnOrAfter`, or its [earlier deadline with a replay cache](#logout-deadline-policies), with `Requester`, before replay storage | Mandatory | Core §3.7.1, Profiles §4.4.3.4, §4.4.3.5 | `LogoutRequestRefusalReason::Expired`, `respond_slo_refusal` |
| Add the second-level status `RequestDenied` to that answer over HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign | Recommended | Bindings §3.4.6, §3.5.6, CS-01 §2.8, Core §3.2.2.2 | Always |
| Add it over SOAP | Optional | Core §3.2.2.2 | Always |
| Answer a SOAP request from the peer, on its attested `SoapChannel` and at this provider's endpoint, of major version 2 or without a `major.minor` `Version`, whose present signature does not verify, with `Requester`, before replay storage | Mandatory | Core §3.2.1, Profiles §4.4.3.4, §4.4.3.5 | `LogoutRequestRefusalReason::RequestDenied`, `respond_slo_refusal` |
| Add the second-level status `RequestDenied` to that answer | Optional | Core §3.2.2.2 | Always |
| Write `Issuer` without `Format` or with the `entity` format. Typed configuration holds its value to the [entity identifier rule](identifiers.md#entity-identifiers) | Mandatory | Profiles §4.4.4.2, Core §8.3.6 | Always |
| Write `ID`, `Version` `2.0`, a UTC `IssueInstant` without a leap second, and `InResponseTo` equal to the request `ID`. Omit `InResponseTo` from the refusal of a SOAP request without an `xs:NCName` `ID` | Mandatory | `StatusResponseType`, `RequestAbstractType`, Core §3.2.2, §1.3.3, XML Schema Part 2 §3.3.8 | Always |
| Sign the response on HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign. CS-01 §2.4 makes the SimpleSign signature optional, but the profile requires the responder to authenticate by signing | Mandatory | Profiles §4.4.3.4, §4.4.4.2, CS-01 §2.4 | Always |
| Return the exact `RelayState` of the request, including a value over 80 bytes up to the receive limit, with no setter to replace or drop it | Mandatory | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Always |
| Return a SOAP reply on the request's exchange, without reading a peer `SingleLogoutService`. Return a reply to a browser request through the user agent | Mandatory | Profiles §4.4.3.4, §4.4.3.5 | `respond_slo`, `respond_slo_refusal` |
| Choose any supported browser response binding that the peer publishes | Optional | Profiles §4.4.3.4, §4.4.3.5 | `RespondSlo` |
| Write a top-level `StatusCode` of `Success`, `Requester`, `Responder`, or `VersionMismatch`, with an optional subordinate code | Mandatory | Core §3.2.2.2 | `status` argument |
| Write caller-supplied plain text as `StatusMessage` after `StatusCode` before signing. Omit the element by default | Optional | Core §3.2.2.1, §3.2.2.3, `StatusType` | `RespondSlo::status_message` |
| Write a `StatusMessage` only with a character other than XML whitespace. An empty string omits the element, and other text with only XML whitespace is refused | Mandatory | Core §1.3.1, §3.2.2.3 | Always |
| Write a subordinate `StatusCode` `Value` that is an absolute URI reference read as an `xs:anyURI`, as for [identifier formats](identifiers.md#name-identifier-formats), with its XML whitespace collapsed | Mandatory | Core §1.3.2, `StatusCodeType`, XML Schema Part 2 §3.2.17 | `SubordinateStatusCode::try_new` |

The application chooses the `status` argument, as
[application duties](#application-duties) describe.

[Shibboleth IdP 5.3.0](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/module/conf/errors.xml#L65-L96)
maps the events `MessageExpired` and `MessageAuthenticationError` to
[`Requester` with `RequestDenied`](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/conf/saml-utilities.xml#L46-L49)
when it answers with a SAML error.

<a id="logout-acceptance"></a>

### Identity provider and service provider: `receive_slo`, `finish_slo`

Code: `src/api/slo.rs`, `src/logout/parsing.rs`, `src/flow.rs`, `src/flow/detached.rs`, `src/model/validation.rs`, `src/validator.rs`, `src/model/logout.rs`, `src/xml/profile.rs`, `src/xml/status.rs`

Response recipients apply the shared
[status code rule](web-browser-sso-acceptance.md#status-codes).

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Require a verified signature on a `LogoutRequest` received over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign. CS-01 §2.4 makes the SimpleSign signature optional, but the profile requires authentication by signing | Mandatory | Core §3.7.3.1, §3.7.3.2, Profiles §4.4.3.1, §4.4.4.1, CS-01 §2.4 | `receive_slo` |
| Require a verified signature on a `LogoutResponse` received over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign. CS-01 §2.4 makes the SimpleSign signature optional, but the profile requires authentication by signing | Mandatory | Profiles §4.4.3.4, §4.4.4.2, CS-01 §2.4 | `finish_slo` |
| Process a SimpleSign `LogoutRequest` or `LogoutResponse` without `Signature` as HTTP-POST, so that a verified XML signature on it meets the signature requirement. Compare `Destination` with the SimpleSign `SingleLogoutService` | Optional | CS-01 §2.10 | Always |
| For browser messages and SOAP requests, compare a present `Destination` after collapsing XML whitespace. Use the supplied receiving URL or infer the unique published endpoint for the binding and direction | Mandatory | Core §3.2.1, §3.2.2, XML Schema Part 2 §4.3.6 | `SamlValidationContext::with_recipient_endpoint` |
| Require `Destination` on a signed message from a browser binding | Mandatory | Bindings §3.4.5.2, §3.5.5.2, CS-01 §2.4 | Always |
| Accept a response over any of HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign that the local metadata publishes, after a request sent over one of them. Compare `Destination` with the local `SingleLogoutService` of the arrival binding | Optional | Profiles §4.4.3.4, §4.4.3.5 | Always |
| Accept a `RelayState`, an empty one included, that the responder adds to a request that carried none | Optional | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Always |
| Return the optional subordinate status code on a successful response, including `PartialLogout` | Optional | Core §3.2.2.2, §3.7.3.2 | `LogoutCompleted::status`, `LogoutResponse::status` |
| Return one nonempty, text-only protocol `StatusMessage` directly under the authenticated and correlated response's `Status`. Omit diagnostics with attributes, child elements, or ambiguous cardinality | Optional | Core §3.2.2.1, §3.2.2.3, `StatusType`, Profiles §4.4.4.2 | `finish_slo` |
| Read an optional unqualified `Reason` from an authenticated request as an `xs:string`, preserving its XML-normalized value and absence without URI validation or `anyURI` whitespace collapse. Ignore a qualified attribute with the same local name | Optional | Core §3.7.1, §3.7.3, `LogoutRequestType`, E10 | `LogoutRequest::reason` |
| Return an error for an older request version that forbids a SAML 2.0 response | Mandatory | Core §4.1.3.2 | Always |
| Allow the validation-context clock skew on `LogoutRequest` `NotOnOrAfter`, five minutes by default | Recommended | Core §1.3.3, E92 | `SamlValidationContext::with_clock_skew` |
| Refuse to process a `LogoutRequest` at or after its skew-adjusted `NotOnOrAfter`. With a replay cache, the [earlier deadline](#logout-deadline-policies) takes its place | Optional | Core §3.7.1 | `ClockSkew`. `ReplayPolicy::NoCache` keeps `NotOnOrAfter` alone |

<a id="asynchronous-single-logout-at-the-session-authority"></a>

### Identity provider: `receive_slo_with_async`

Code: `src/api/slo.rs`, `src/logout/parsing.rs`

`receive_slo_with_async` recognizes the marker on HTTP-Redirect, HTTP-POST,
and HTTP-POST-SimpleSign. The `receive_slo` rules above apply.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Recognize an empty `aslo:Asynchronous` element only as a direct child of `samlp:LogoutRequest/samlp:Extensions` in the authenticated request | Mandatory | Async SLO §2.1, `AsynchronousType`, `RequestAbstractType` | `receive_slo_with_async` |
| Accept `xsi:schemaLocation` and `xsi:noNamespaceSchemaLocation` on the marker | Mandatory | Async SLO §2.1, `AsynchronousType`, XML Schema Part 1 §3.4.4 | `receive_slo_with_async` |
| Accept an `xsi:type` of `AsynchronousType` written with any prefix bound to the extension namespace, or unprefixed under it as the default namespace | Mandatory | Async SLO §2.1, §2.2, `AsynchronousType`, XML Schema Part 1 §3.3.4 | `receive_slo_with_async` |
| Return a request with the marker as `IdpLogoutAction::CompleteLocally`, which sends no `LogoutResponse` to the initiator | Mandatory | Async SLO §2.2, Core §3.7.3.2 | `IdpLogoutAction::CompleteLocally` |
| When it refuses a request with the marker, for its version, a missing or malformed `ID`, `Version`, or `IssueInstant`, a malformed or passed `NotOnOrAfter` or, with a replay cache, a passed [earlier deadline](#logout-deadline-policies), not exactly one principal identifier, a `SessionIndex` that is empty or has only XML whitespace, or a malformed `EncryptedID`, return an error and no refusal to send | Mandatory | Async SLO §2.2, Core §3.2.1, §4.1.3.1 | Always |

<a id="sp-session-selection"></a>

### Service provider: `matches_sp_session`, `OutstandingLogout::try_new`

Code: `src/model/logout.rs`, `src/model/subject.rs`, `src/model/outstanding_logout.rs`, `src/api/sp.rs`

`Received<LogoutRequest>::matches_sp_session` checks one stored session
against a request that `ServiceProvider::receive_slo` authenticated.
`Received<LogoutRequest>::outstanding_logout` derives a record for the
[later-assertion check](web-browser-sso-acceptance.md#service-provider-outstanding-logout)
when the request has a readable `NameID` and a deadline. A store can restore
the record with `OutstandingLogout::try_new`. With the same clock skew as
SSO validation, `OutstandingLogout::expires_at` gives the first instant
when the record no longer blocks a matching assertion.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Match only sessions established by an assertion from the request issuer | Mandatory | Core §3.7.3.1 | `matches_sp_session` |
| Compare the `NameID` value, effective `Format`, and all three qualifier attributes. An omitted `Format` means `unspecified` | Mandatory | Core §2.2.2, §3.3.4, §3.7.3.1, Profiles §4.4.4.1, E60, `NameIDType` | `matches_sp_session` |
| With one or more `SessionIndex` elements, require at least one match. With none, select every session from that authority with the matching `NameID` | Mandatory | Core §3.7.3.1, Profiles §4.4.4.1, E38, `LogoutRequestType` | `matches_sp_session` |
| Record the request `NameID` whatever its value, an empty or whitespace-only one included | Mandatory | Core §3.7.3.1 | `OutstandingLogout::try_new` |
| Match later assertions to the decrypted `NameID` through `OutstandingLogout` | Mandatory | Core §3.7.3.1 | `ServiceProvider::finish_sso_with_outstanding_logout` |

<a id="encrypted-principal-identifier"></a>

### Identity provider and service provider: encrypted principal identifier

Code: `src/logout/encrypted_id.rs`, `src/crypto/enc/encrypt.rs`, `src/crypto/enc/decrypt.rs`, `src/api/slo.rs`

`StartSlo::identifier_encryption` and `receive_slo` handle `EncryptedID` on
HTTP-Redirect, HTTP-POST, HTTP-POST-SimpleSign, and SOAP. Conformance §3.4
requires every relevant operational mode to process or generate
`EncryptedID` wherever it processes or generates `NameID`, and these rows do
not claim the IdP or SP operational mode.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Send `EncryptedID` in place of `NameID` | Optional | Core §3.7.1, §6.1 | `StartSlo::identifier_encryption` |
| Process a received `EncryptedID` with the local decryption key, whatever the `XmlEncryptionPolicy`, and accept a plaintext `NameID` | Mandatory | Conformance §3.4 | Always |

<a id="soap-binding"></a>

### Identity provider and service provider: `StartSlo::soap`, `RespondSlo::soap`, `Inbound::soap`

Code: `src/soap.rs`, `src/api/slo.rs`, `src/logout/creation.rs`, `src/logout/parsing.rs`, `src/browser/input.rs`, `src/crypto/verify.rs`, `src/http_header.rs`, `src/browser/endpoints.rs`, `src/metadata/generate.rs`

These operations carry one SOAP request and its response, which either role
can start. The `start_slo`, `respond_slo`, and `receive_slo` rules above also
apply.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Send the request on a synchronous binding | Optional | Profiles §4.4.3.1, §4.4.3.3 | `StartSlo::soap` |
| Put exactly one SAML request or response in the SOAP body, with no other element | Mandatory | Bindings §3.2.2.1, E19 | Always |
| Authenticate the requester and protect message integrity. Typed SOAP generation signs the `LogoutRequest` | Mandatory | Profiles §4.4.3.1, §4.4.4.1 | Always |
| Authenticate the responder and protect message integrity. Typed SOAP generation signs the `LogoutResponse` | Mandatory | Profiles §4.4.3.4, §4.4.4.2 | Always |
| Authenticate a received `LogoutRequest` or `LogoutResponse`. Require its XML signature unless the channel attests mutual authentication and integrity, and verify a present signature either way | Mandatory | Core §3.7.3.1, Profiles §4.4.4.1, §4.4.4.2 | `Inbound::soap`, `SoapChannel` |
| Verify a received signature where the message sits in the SOAP envelope, so that its reference keeps the namespaces and `xml` attributes the envelope puts in scope | Mandatory | XML Signature 1.1 §4.4.3.3 | Always |
| Set the request `Destination` to the peer SOAP `SingleLogoutService` `Location` | Optional | Core §3.2.1 | Always |
| Compare a present `LogoutRequest` `Destination` with the local SOAP `SingleLogoutService` after collapsing XML whitespace. Accept a signed SOAP request without it | Mandatory | Core §3.2.1, Bindings §3.4.5.2, §3.5.5.2, XML Schema Part 2 §4.3.6 | `SamlValidationContext::with_recipient_endpoint` |
| Omit `Destination` from the `LogoutResponse` | Optional | Core §3.2.2 | Always |
| Publish a SOAP `SingleLogoutService` as the endpoint that accepts SOAP logout requests. A SOAP reply reads no peer endpoint; see the [response rules](#logoutresponse) | Recommended | Bindings §3.2.3.4 | `SloEndpoint::soap` |
| Send a `SOAPAction` header with every SOAP HTTP request | Mandatory | SOAP 1.1 §6.1.1, Bindings §3.2.3 | Always |
| Use `http://www.oasis-open.org/committees/security` without quotes as the `SOAPAction` value | Optional | [Bindings §3.2.3](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf#page=11), §3.2.3.5, §3.6.8 | `SoapRequest::headers` |
| Use the `text/xml` media type for a SOAP entity body. The crate sends `charset=utf-8` | Mandatory | SOAP 1.1 §6 | `SoapRequest::headers`, `SoapResponse::headers` |
| Send `Cache-Control: no-cache, no-store` and `Pragma: no-cache` on the request | Recommended | Bindings §3.2.3.2 | `SoapRequest::headers` |
| Send `Cache-Control: no-cache, no-store, must-revalidate, private` and `Pragma: no-cache` on the response | Recommended | Bindings §3.2.3.2 | `SoapResponse::headers` |
| Report a SAML-domain error as a `LogoutResponse` status, not a SOAP fault | Recommended | Bindings §3.2.2.1, §3.2.3.3, E19 | `respond_slo` `status`, `respond_slo_refusal` |

The deployment owns the connection, TLS, and HTTP authentication of the SOAP
exchange, as [SOAP and URI security models](idp-sp-operational-modes.md#soap-and-uri-security-models)
describes. `require_https` has no effect on SOAP.

## Library policies

### Service provider: `start_slo`

Code: `src/api/slo.rs`, `src/logout/creation.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Preserve persistent and transient values over 256 characters | The request identifies the principal as the identity provider issued it, as the [service provider request policy](identifiers.md#service-provider-request-policy) records. | Profiles §4.4.4.1, Conformance §3.3 | Always |

### Service provider: `start_async_slo`

Code: `src/api/slo.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Use an explicit call for an IdP endpoint that the application knows supports asynchronous logout | Support can be configured out of band because publishing it in metadata is optional. | Async SLO §2.3 | `start_async_slo` |

### Identity provider: `start_slo`

Code: `src/api/slo.rs`, `src/entity.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Use the configured issuance lifetime, five minutes by default | This identity provider's assertions use the same lifetime, so while it is unchanged the deadline is no earlier than theirs, as in SimpleSAMLphp 2.5.4. | Core §3.7.3.2 | `IdpConfigBuilder::issuance_lifetime` |
| When the subject has no `Format`, use the first configured NameID format, or omit `Format` if none is configured | `respond_sso` uses the same format for that subject. | Core §2.2.2, E60 | Always |

### Identity provider and service provider: peer endpoints

Code: `src/api/slo/endpoint.rs`, `src/metadata/endpoints.rs`, `src/model/endpoint.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Send a SOAP request to the first peer `SingleLogoutService` for the binding | Metadata leaves the choice to the consumer. `start_slo` builds one request without the session's assertion consumer URL, so it uses metadata order, as PySAML2 7.5.5 does. | Metadata §2.2.2 | Always |
| On a browser binding, send a request to the first peer `SingleLogoutService` for the binding whose `Location` is `https`, and a response to the first whose response URL is `https` | An earlier `http` entry would otherwise hide an advertised `https` one. | Metadata §2.2.2, Profiles §4.4.3.1, §4.4.3.4 | Always |
| On a browser binding, when no peer `SingleLogoutService` for the binding has an `https` URL, send to the first one, even an `http` one | Logout keeps working with a peer that publishes only `http` endpoints, and a refusal would not move the exchange onto TLS, as for the [`AuthnRequest`](web-browser-sso-generation.md#library-policies). | Profiles §4.4.3.1, §4.4.3.4 | `StartSlo::require_https`, `RespondSlo::require_https` |

[Shibboleth IdP 5.3.0](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/flows/saml/logout/saml2-logoutprop-beans.xml#L46-L53)
passes the [assertion consumer URL from the session](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-saml-impl/src/main/java/net/shibboleth/idp/saml/session/impl/BestMatchLocationLookupStrategy.java#L64-L76)
to [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-api/src/main/java/org/opensaml/saml/common/binding/AbstractEndpointResolver.java#L162-L202)
when it propagates logout over SOAP. OpenSAML chooses the SOAP `SingleLogoutService`
whose `Location` shares the longest prefix with that URL. Without the URL,
OpenSAML takes the first SOAP endpoint.

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2LogoutInitiator.cpp#L361-L393)
tries SOAP endpoints in metadata order. If the exchange throws an exception,
it builds a new request for the next SOAP endpoint.

### Identity provider and service provider: `respond_slo`, `respond_slo_refusal`

Code: `src/api/slo.rs`, `src/api/peer.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject a `LogoutRequest` whose issuer is not the peer descriptor entity | A response must not go to another party's `SingleLogoutService`. | — | Always |

<a id="logout-deadline-policies"></a>

### Identity provider and service provider: `receive_slo`, `finish_slo`

Code: `src/api/slo.rs`, `src/api/peer.rs`, `src/logout/parsing.rs`, `src/flow.rs`, `src/flow/response_issuer.rs`, `src/model/validation.rs`, `src/model/identifiers.rs`, `src/model/logout.rs`, `src/validator.rs`, `src/xml/date_time.rs`, `src/xml/profile.rs`, `src/logout/soap_signature.rs`, `src/crypto/signature_profile.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject a `LogoutResponse` `IssueInstant` that is not a UTC `xs:dateTime` | [Baseline receipt](xml-schema-validation.md#baseline-receipt) gives the reason. | Core §1.3.3 | `finish_slo` |
| On browser bindings, return an error without a refusal if an authenticated `LogoutRequest` lacks a valid `xs:NCName` `ID` | Core §3.2.2 omits `InResponseTo` in this case. The requester cannot match the browser response to a pending request. Core §3.2.1 allows the responder to skip the reply. | Core §3.2.1, §3.2.2 | `receive_slo` |
| Over SOAP, if an authenticated `LogoutRequest` has an invalid `xs:NCName` `ID`, reply with `Requester` and omit `InResponseTo` | `StatusResponseType` requires an `xs:NCName` for `InResponseTo`. The requester learns of the error before any session ends. | Core §3.2.1, §3.2.2 | `LogoutRequestRefusalReason::MalformedRequest` |
| Require exactly one direct `BaseID`, `NameID`, or `EncryptedID` child in the SAML assertion namespace on every supported binding | Core §3.7.3.1 invalidates the sessions of the principal that this element names, so a request without one, with two, or with one in another namespace names no single principal. | `LogoutRequestType`, Core §3.2.1, §3.7.1, §3.7.3.1, Profiles §4.4.4.1 | Always |
| Return an error and no refusal for an authenticated `LogoutRequest` whose `Issuer` is missing, repeated, or different from the peer descriptor's entity ID | A missing or different `Issuer` does not identify the peer that the caller named. For a repeated `Issuer`, Shibboleth SP 3.6.1 and node-saml v5.2.0 also send no `LogoutResponse`. Core §3.2.1 allows a responder not to answer an invalid request. | Core §3.2.1, Profiles §4.4.3.4, §4.4.3.5, §4.4.4.1, `RequestAbstractType` | `receive_slo` |
| Return an error and no refusal, whatever its signature, for a `LogoutRequest` as received with a direct `Issuer`, `Signature`, `NameID`, or `SessionIndex` outside its namespace, or with a prefixed `ID`, `Version`, `IssueInstant`, `Destination`, `NotOnOrAfter`, or `NameID` `Format` | A child or attribute in another namespace is not the one of that name. OpenSAML Java 5.3.0 and C++ 3.3.2 fail to unmarshal such a request before they check its signature, and Shibboleth IdP 5.3.0 and SP 3.6.1 send no `LogoutResponse`. Core §3.2.1 allows a responder not to answer an invalid request. | Core §3.2.1, Profiles §4.4.3.4, §4.4.3.5 | `receive_slo` |
| Accept an `IssueInstant` with a leap second unless the fallback age check needs to compare it and cannot. The [24-hour limit](#logout-deadline-policies) does not apply to an `IssueInstant` that the runtime cannot compare | Core §1.3.3 forbids only writing one, and `xs:dateTime` admits second 60. | Core §1.3.3, XML Schema Part 2 §D.1 | Default |
| Without `NotOnOrAfter`, optionally require `IssueInstant` between now minus the maximum age and past tolerance and now plus future tolerance, inclusive | Core leaves expiry optional. A deployment can bound acceptance even after its cache drops the ID. | Core §3.7.1 | `SamlValidationContext::with_logout_request_fallback_max_age`, off by default |
| With a replay cache, treat a `LogoutRequest` with `NotOnOrAfter` as expired from 24 hours after its `IssueInstant`, plus skew. This departs from Core §3.7.3.1, which has a participant invalidate the sessions for as long as the request is valid, and for the identity provider from §3.7.3.2, which recommends that an authority end the session on a participant's request | The replay record lasts as long as the request, so the sender's `NotOnOrAfter` alone could keep it in the cache for years, and a full cache refuses later logins and logouts. pysaml2 7.5.5 applies the same day without an option. Shibboleth SP 3.6.1 allows 60 seconds plus skew by default, and crewjam/saml 0.6.3 allows 90 seconds. | Core §3.7.1, §3.7.3.1, §3.7.3.2 | `ReplayPolicy::NoCache` keeps the whole `NotOnOrAfter` window |
| With a replay cache, return an error and no refusal while that deadline is more than 48 hours ahead, before skew. Store nothing | An `IssueInstant` far in the future would otherwise choose a far record. A sender clock up to 24 hours fast still passes. | Core §3.2.1, §3.7.1 | `ReplayPolicy::NoCache` |
| Return an error and no refusal for an authenticated `LogoutRequest` whose `NotOnOrAfter` the runtime cannot compare with the clock: a year outside 0001 through 9999, `24:00:00`, a leap second outside the last minute of a UTC month, or a value that the clock-skew allowance moves past year 9999 | The expiration check and the replay deadline need an instant that the runtime can compare. The crate deems a request without one invalid, and Core §3.2.1 allows a responder not to answer an invalid request. python3-saml v1.16.0 and crewjam/saml v0.6.3 also send no `LogoutResponse` when they cannot parse the value. | Core §1.3.3, §3.2.1, §3.7.1, Profiles §4.4.3.4, §4.4.3.5 | Always |
| Reject a supplied receiving URL that the local role descriptor does not publish for the binding and direction. `finish_slo` ignores it for a SOAP response | The URL is caller input, and the restriction keeps a value derived from the request from naming an endpoint this party does not operate. | Core §3.2.1, §3.2.2 | `SamlValidationContext::with_recipient_endpoint` |
| When checking `Destination` against several published URLs for this binding and direction, require the receiving URL. A SOAP request without `Destination` needs no unique endpoint | The crate cannot determine which published URL received the message. | Core §3.2.1, §3.2.2 | `SamlValidationContext::with_recipient_endpoint` |
| Keep a SOAP response on the SOAP request's exchange, and reject crossing between SOAP and browser delivery | A SOAP response answers the synchronous exchange of its request. | Profiles §4.4.3.4, §4.4.3.5 | Always |
| Require the unqualified response `InResponseTo`, after XML whitespace collapse, to equal the pending request `ID` | A missing or different value cannot identify this response as the answer to the pending request. | Core §3.2.1, §3.2.2, `StatusResponseType`, XML Schema Part 2 §4.3.6 | Always |
| Require the returned `RelayState` to equal the one the request carried, and accept none in place of an empty one | Bindings §3.5.5.2 leaves the association with the form's `RelayState` unprotected under an HTTP-POST XML signature. An empty value carries no state, and OpenSAML 5.3.0, PySAML2 7.5.5, and Keycloak 26.8.2 on HTTP-POST return none for it. | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Always |
| Return a status other than `Success` as an error that carries the authenticated status and `StatusMessage` | Only a top-level `Success` reports that the responder ended its session, so only it completes the call, as in [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2Logout.cpp#L557-L579) [status handling](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/AbstractHandler.cpp#L466-L478), [crewjam/saml v0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/service_provider.go#L3508-L3510), and [ruby-saml 1.18.1](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/logoutresponse.rb#L140-L146). | Core §3.2.2.2, §3.7.3.2 | `finish_slo` |
| Apply the [signature algorithm profile](xml-security-algorithms.md#weak-algorithms-and-keys) to an embedded signature and a detached `SigAlg`, including the mandatory logout signatures | The linked rows state the reason for each profile. | XMLDSig 1.1 §6.2, §6.4.2, Conformance §4.1 | `XmlSignatureProfile`: `ExcludeWeakAlgorithms` by default, `StrictRsaSha2` or `AllowWeakAlgorithms` when selected |

The [schema validator policies](xml-schema-validation.md#schema-validator-policies)
cover a `LogoutRequest` that the `SchemaValidator` rejects.

### Identity provider: `receive_slo_with_async`

Code: `src/logout/parsing.rs`, `src/api/slo.rs`, `src/model/logout.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Recognize the marker by its element name, whatever attributes and content it carries, `xsi:type` and `xsi:nil` included | Shibboleth IdP 5.3.0 finds the marker by element name and sends no `LogoutResponse` for such a request: OpenSAML Java 5.3.0 reads the marker or, in its default strict mode, fails to decode the request. Refusing the request would be a rejection that no clause names. | Async SLO §2.1, §2.2, XML Schema Part 1 §3.3.4, §3.4.4 | Always |
| Return an error for an authenticated request with the marker without an `ID` that is an `xs:NCName`, although no `LogoutResponse` is written for it | `RequestAbstractType` makes such a request invalid, and Core §3.2.1 lets a responder refuse it. One `ID` rule for every `LogoutRequest` keeps the outcome independent of the marker. | Async SLO §2.2, Core §3.2.1, `RequestAbstractType` | Always |

<a id="session-matching-policies"></a>

### Service provider: `matches_sp_session`, `OutstandingLogout::try_new`

Code: `src/model/logout.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Return no built-in match for a `BaseID` or an `EncryptedID` that could not be decrypted to a `NameID` | The helper needs a `NameID` to compare. | Core §2.2.1, §3.3.4, §3.7.3.1 | `matches_sp_session` |

### Identity provider and service provider: encrypted principal identifier

Code: `src/logout/creation.rs`, `src/logout/encrypted_id.rs`, `src/crypto/enc/encrypt.rs`, `src/crypto/enc/decrypt.rs`, `src/api/slo.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| When encrypting the identifier, encrypt it before signing the containing message | The signature then covers the ciphertext, and E93 replaced the original Core §6.2 ordering rule. | Core §6.2, E93 | Always |
| Encrypt for a key of the peer role that publishes the receiving `SingleLogoutService`, or of the first such role when several do. Never use a key of another role | E62 declares a key for the entity acting in its own role, so another role's key may not reach the receiving endpoint. | Profiles §4.4.5, Metadata §2.4.1, E62, E68 | `StartSlo::identifier_encryption` |
| Within that role, read the keys as for [SSO responses](web-browser-sso-generation.md#encryption) and use the first one the configured algorithms can use. Skip a key that does not load or that the crypto provider refuses | E68 lets the encrypting party use any key of the role, and [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-xmlsec-impl/src/main/java/org/opensaml/xmlsec/impl/BasicEncryptionParametersResolver.java#L355-L375) also skips a credential without a usable key transport. | Metadata §2.4.1.1, E68 | `StartSlo::identifier_encryption` |
| Accept an authenticated request whose `EncryptedID` no configured key decrypts, including refusals for `CipherReference`, RSA-v1.5, or CBC, without a `NameID`. A key that fails to load is an error | Core §3.7.2 requires the recipient to answer, so an undecryptable identifier must not block the answer. | Core §3.7.2, §3.7.3.2 | Always |
| Read the plaintext only as one `NameID` or `BaseID` in the assertion namespace. For a `BaseID`, return the authenticated request without a `NameID` | Core §2.2.4 allows extension types, and the library cannot interpret extension element names. | Core §2.2.4 | Always |
| Accept an authenticated request without a `NameID` if no key decrypts `EncryptedID` or its plaintext is invalid. Valid plaintext is one `NameID` or `BaseID` without nested encryption. A `NameID` needs non-whitespace text. An [`Assertion` is unsupported](identifiers.md#not-supported). The decrypted request must pass protocol checks, XML limits, and `SchemaValidator` | The signer may have received the CBC ciphertext from someone else. Distinct replies would reveal whether the plaintext is well formed, creating the oracle described in E93. Shibboleth IdP with OpenSAML 5.3.0 (`DecryptNameIDs`, `Decrypter`) and Shibboleth SP 3.6.1 (`SAML2Logout.cpp`) also give the same reply. Requiring non-whitespace text makes the shortest readable `NameID` exceed one AES block. Only refusing CBC eliminates the remaining distinction between readable and unreadable identifiers. | Core §1.3.1, §2.2.4, §3.7.3.2, §6.2, E93, XML Encryption 1.1 §6.1.1 | Always |
| With a decryption key configured, check that `EncryptedID` contains one `EncryptedData` followed only by zero or more `EncryptedKey` elements. Reply with `Requester` for malformed structure. Return an error for XML or decryption work limits exceeded before decryption | The structure reveals no plaintext. Profiles §4.4.3.4 requires a reply for errors, and Core §3.2.1 assigns `Requester` to invalid requests. A limit alone does not prove invalidity. Core §3.2.1 permits silence for suspected denial of service. | Core §2.2.4, §3.2.1, Profiles §4.4.3.4, `EncryptedElementType` | `RefusedLogoutRequest` |
| Decrypt only an authenticated request, and after replay storage when a replay cache is supplied | Unauthenticated ciphertext never reaches the decryptor, and a replayed request is refused before any decryption work. | — | Always |

<a id="soap-binding-policies"></a>

### Identity provider and service provider: `StartSlo::soap`, `RespondSlo::soap`, `Inbound::soap`

Code: `src/logout/creation.rs`, `src/api/slo.rs`, `src/logout/parsing.rs`, `src/flow.rs`, `src/soap.rs`, `src/crypto/verify.rs`, `src/model/logout.rs`, `src/model/endpoint.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject `RelayState` on a SOAP message | The SOAP binding has no place to carry it, so a value is rejected rather than dropped. | Bindings §3.2 | `StartSlo::relay_state` |
| Require the verified signature to reference the message `ID`, with the enveloped-signature transform followed by at most one canonicalization transform. See [SOAP body signatures](xml-security-algorithms.md#soap-body-signatures) and [reference and coverage processing](xml-security-algorithms.md#reference-and-coverage-processing) | Core §5.4.2 binds the signer, and the receiver accepts only a signature over the whole message it reads. | Core §5.4.2, §5.4.4 | Always |
| Return an error, with no `LogoutResponse`, for a SOAP `LogoutRequest` that is not from the peer, or that the `SoapChannel` does not authenticate and whose signature is missing or does not verify | Only an authenticated request identifies the requester that Profiles §4.4.3.4 and §4.4.3.5 have the responder answer. | Profiles §4.4.3.4, §4.4.3.5, §4.4.4.1 | `Inbound::soap` |
| Return an error, with no `LogoutResponse`, for a SOAP `LogoutRequest` whose present signature this build cannot verify, because it has no crypto provider or the provider fails to start | `respond_slo_refusal` signs every SOAP `LogoutResponse`, and a build that cannot verify a signature cannot sign one either. | Core §3.2.1, Profiles §4.4.3.4, §4.4.3.5 | `Inbound::soap` |
| For a SOAP `LogoutRequest` of a later major version, return the signature error without a refusal if a present signature fails verification | Core §4.1.3.2 rules out `Requester` and `Responder` if the version is genuine. Core §3.2.1 forbids relying on the unverified `Version` to send `VersionMismatch`. | Core §3.2.1, §4.1.3.2, Profiles §4.4.3.4, §4.4.3.5 | Always |
| Return an error, with no `LogoutResponse`, for a misaddressed SOAP `LogoutRequest` | Core §3.2.1 discards a misaddressed request, [read as not acting on it](artifact-resolution.md#discarding-a-request), and no binding rule requires a reply to it. | Core §3.2.1 | `Inbound::soap` |
| Return an error, with no `LogoutResponse`, for a SOAP `LogoutRequest` whose `ID` is stored | The first copy of a repeated request was already answered. | Core §3.2.1 | `ReplayPolicy::RequireCache` |
| Accept a present `LogoutResponse` `Destination` without comparing it, whatever URI it holds | The reply arrives on the HTTP exchange that the requester opened, not at a location of its own, and `InResponseTo` with the signature or an attested `SoapChannel` ties it to the request. | Core §3.2.2, Bindings §3.2 | Always |
| Return a `LogoutResponse` `Destination` from `LogoutResponse::destination` only when it passes `EndpointUrl` validation, and `None` otherwise | The accessor requires an absolute HTTP(S) URL without control characters or surrounding whitespace. Only a SOAP value can be left out, because a browser `Destination` must equal the local endpoint and the library never compares a SOAP one. | Core §3.2.2 | Always |

[Artifact resolution](artifact-resolution.md#service-provider-acceptance)
gives the reading of Core §3.2.2 for a SOAP reply that this record shares.
[Keycloak 26.8.2](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/protocol/saml/SamlProtocol.java#L916-L941)
checks only the signature, `Issuer`, and `InResponseTo` of a SOAP
`LogoutResponse` it requested.
[crewjam/saml v0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/service_provider_soap_logout.go#L361-L377)
compares that `Destination`, and also accepts the requester's entity ID there.

## Application duties

<a id="session-authority-application-duties"></a>

### Identity provider

The identity provider application owns the session store, participant
tracking, propagation, and the aggregate outcome. The typed APIs build and
validate each exchange with one service provider.

| Duty | Level | Section |
| --- | --- | --- |
| Determine the sessions to terminate from the issuer, the identifier, and any `SessionIndex` values that `IdentityProvider::receive_slo` or `receive_slo_with_async` returns, or from its own records when it starts logout | Mandatory | Profiles §4.4.3.2 |
| Pass `IdentityProvider::start_slo` the `NameId` of the issued assertion, with the qualifiers that `respond_sso` wrote, so the request strongly matches it | Mandatory | Profiles §4.4.4.1, Core §3.3.4 |
| Initiate logout at the identity provider without a participant's request. If a timeout agreed with one participant expires, the identity provider may contact that participant alone | Optional | Core §3.7.3.2, Profiles §4.4.2 |
| For a request from a participant in the current session, contact the upstream authority when applicable, then the other participants, then end the local session. Skip the originator | Recommended | Core §3.7.3.2 |
| Whether the identity provider or a participant starts logout, try each applicable participant except the original requester, if any. Use `IdentityProvider::start_slo` for each exchange and continue after a failure | Recommended | Core §3.7.3.2, Profiles §4.4.3.2, §4.4.3.3 |
| After a request that arrived over SOAP, propagate with `StartSlo::soap`, because no user agent is present. After a browser request, propagate over SOAP or a browser binding that each participant supports | Recommended | Profiles §4.4.3.1, §4.4.3.3 |
| When replying to the original requester, pass `IdentityProvider::respond_slo` a top-level `Success` if the local logout succeeded or a top-level error if it failed. Add the second-level `PartialLogout` if an applicable participant could not be contacted or did not confirm its logout | Mandatory | Core §3.7.3.2, Profiles §4.4.3.5 |
| After `IdpLogoutAction::CompleteLocally`, present the logout outcome at the identity provider, on success and on failure | Mandatory | Async SLO §2.2 |

When the identity provider starts logout, the profile starts at step 2.
There is no original requester to answer in step 5 (Profiles §4.4.2).

<a id="session-participant-application-duties"></a>

### Service provider

| Duty | Level | Section |
| --- | --- | --- |
| Call `ServiceProvider::start_slo` or `start_async_slo` once for each identity provider that issued an assertion for the sessions being ended, with the `SsoSession::logout_subject` stored for that provider. No exchange depends on the result of another | Mandatory | Profiles §4.4.3.1, Core §3.7 |
| Start logout with `StartSlo::redirect` or `StartSlo::post` when the principal's user agent is present. A SOAP request bypasses the user agent, and the identity provider then propagates over SOAP | Recommended | Profiles §4.4.3.1 |
| Reveal as little as possible in `StartSlo::relay_state`, such as an opaque reference to local state, unless the deployment needs no privacy | Recommended | Profiles §4.4.3.1 |
| Store `SsoSession::issuer` and `SsoSession::logout_subject` when the sign-in is accepted. After `ServiceProvider::receive_slo`, invalidate each stored session for which `matches_sp_session` returns true | Mandatory | Core §3.7.3.1 |
| Pass `ServiceProvider::respond_slo` a status that reports the outcome after the request is processed, or the error | Mandatory | Profiles §4.4.3.4, Core §3.7.3.1 |

### Identity provider and service provider

| Duty | Level | Section |
| --- | --- | --- |
| Send `Outbound::soap_response` from `respond_slo` or `respond_slo_refusal` as the HTTP 200 body of the SOAP request, for an error status too | Recommended | Bindings §3.2.3.3, E19 |
| Make the HTTP exchanges that carry a browser logout request or response to the identity provider over TLS: the service provider serves its redirect or form over `https`, and the identity provider publishes `https` `SingleLogoutService` locations | Recommended | Profiles §4.4.3.1, §4.4.3.4 |

Profiles §4.4.3.3 and §4.4.3.5 do not repeat that recommendation for the
messages the identity provider sends. The `https` preference on those messages
is the [peer endpoint policy](#library-policies).

Core §3.7.1, as corrected by E38, says each `SessionIndex` in a
`LogoutRequest` must correspond to the `SessionIndex` attribute, if any,
on the `AuthnStatement` that established that session. E38 uses lowercase
"must" here (Conformance §1.2). `SsoSession::logout_subject` copies the
indexes from the accepted assertion. An application that builds its own
`LogoutSubject` supplies the indexes for that peer, which the identity
provider can record from `Outbound::session_index` when it issues the assertion.

<a id="outside-this-flow"></a>

## Not supported

[IdP and SP operational modes](idp-sp-operational-modes.md#exchanges-not-implemented)
lists the exchanges that saml-rs does not implement and the operational modes
it does not claim.

- A session authority `NotOnOrAfter` at or after the `NotOnOrAfter` of the
  latest assertion of the targeted session. Recommended, Core §3.7.3.2.
  `IdentityProvider::start_slo` receives no assertion and takes the deadline
  from `IdpConfigBuilder::issuance_lifetime`, and
  [ADR 0001](../guides/logout-expiration.md)
  records the choice.
- A `LogoutRequest` from the identity provider to an upstream session
  authority on whose behalf it proxied the authentication. Recommended,
  [Core §3.7.3.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf#page=62).
  The identity provider APIs exchange logout messages with service providers
  only, and [Profiles §4.4.3](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf#page=34)
  describes the deployment flow.
- The asynchronous marker on SOAP, at both roles. A SOAP requester waits for
  a `LogoutResponse` on the same exchange, but Async SLO §2.2 forbids that
  response. [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2LogoutInitiator.cpp#L570-L573)
  adds the marker only with a front-channel encoder.
- Publication of `aslo:supportsAsynchronous` in IdP metadata. Optional, Async SLO §2.3.
