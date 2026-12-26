# Artifact resolution over SOAP

For [request artifacts](web-browser-sso-artifact.md#request-artifacts), the SP
issues and answers. The IdP resolves and validates the request.

`IdentityProvider::issue_artifact` stores a SAML protocol message and returns
its artifact. The service provider prepares an `ArtifactResolve` request with
`ServiceProvider::resolve_artifact` or `resolve_artifact_with_signed_request`.
`IdentityProvider::answer_artifact_resolve` answers the request.
`ArtifactResolution::finish` reads the message from the SOAP `ArtifactResponse`.

Artifact resolution, [Single Logout](single-logout.md#soap-binding), and
[name identifier management](name-id-management.md) share the SOAP 1.1
envelope APIs. `SoapRequest`, `SoapResponse`, and `SoapFault` write envelopes.
`SoapBodyElement::from_envelope` reads them.

For HTTP 500 in any of these exchanges, call `SoapBodyElement::from_envelope`
and then `fault_code()`. A SOAP fault yields a standard code or an extension
with its namespace and local name. Another payload yields `None`. Malformed
fault fields return an error. For HTTP 200, pass the original envelope to
`ArtifactResolution::finish`, `StartedNameIdManagement::finish`, or `finish_slo`.

Normative text is Core §3.5, Bindings §3.2 and §3.6, Profiles §5 and
§4.1.4.4, and Metadata §2.4.2, as corrected by
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/),
with [SOAP 1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/) and
[WS-I Basic Profile 1.1](https://ws-i.org/Profiles/BasicProfile-1.1.html)
for the SOAP envelope. Browser delivery of a Web SSO artifact, and the
acceptance of the resolved `Response`, are in
[HTTP-Artifact response](web-browser-sso-artifact.md). Both roles read
`Issuer` as [entity identifiers](identifiers.md#entity-identifiers) describes,
and verify a present signature under their own `XmlSignatureProfile` and the
[SOAP body signature policy](xml-security-algorithms.md#soap-body-signatures).
`Consent`, `Extensions`, and `StatusDetail` are in
[common message fields](common-message-fields.md).

The tables assume a crypto provider. Without one, unsigned exchanges work
when `SoapChannel` attests mutual authentication, integrity, and confidentiality.
`resolve_artifact_with_signed_request` returns `SamlError::Unsupported`, as
does `ArtifactResolution::finish` for a signed response.
For a signed request, `answer_artifact_resolve` replies with `Responder` if
the channel attests mutual authentication and integrity. It returns an error
on other channels or if the request declares a later major version.

## Support

### Artifact exchange

For an `AuthnRequest`, the SP issues and answers and the IdP resolves.
For a `Response`, the IdP issues and answers and the SP resolves.
The signed SOAP exchange without mutual channel authentication applies only
to artifacts issued by the IdP.

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| `ArtifactResolve` from the service provider and `ArtifactResponse` from the identity provider, over SOAP | Profiles §5.3, Core §3.5.1, §3.5.2, Bindings §3.2 | Supported | Supported |
| `ArtifactResolve` from the identity provider for an artifact that the service provider issued | Profiles §5.3, Core §3.5 | Supported | Supported |
| Type `0x0004` artifact | Bindings §3.6.4.2, E4 | Supported | Supported |
| `EndpointIndex` that selects an indexed `ArtifactResolutionService` | Bindings §3.6.4.2, Profiles §5.5, E2 | Supported | Supported |
| A SAML protocol request or response as the resolved message | Core §3.5, §3.5.2 | Supported | Supported |
| Signed `ArtifactResolve` | Core §3.5.1, Profiles §5.3.1, §5.4.1 | Supported | Supported |
| Unsigned `ArtifactResolve` over a channel that authenticates the requester and protects integrity | Profiles §5.3.1, §5.4.1 | Supported | Supported |
| Signed `ArtifactResponse` | Core §3.5.2, Profiles §5.3.2, §5.4.2 | Supported | Supported |
| Unsigned `ArtifactResponse` over a channel that authenticates the responder and protects integrity | Profiles §5.3.2, §5.4.2 | Supported | Supported |
| A signature as the only authentication of a party, over a channel without mutual authentication | Profiles §5.3.1, §5.3.2, §4.1.4.4 | Supported | Supported |
| Confidential dereference of a Web Browser SSO `<Response>` | Profiles §4.1.4.4 | Supported | Supported |
| `Success` without the message, for an artifact that is not released | Core §3.5.3, Bindings §3.6.6 | Supported | Supported |
| `Requester` with `RequestDenied` for a request whose signature does not verify, and `VersionMismatch` for a newer request version | Bindings §3.6.6, Core §4.1.3 | Supported | Supported |
| `Requester` for a malformed request, and `Responder` for a request signature that the identity provider cannot verify | Core §3.2.1, §3.2.2.2, Profiles §5.3.2 | Supported | Supported |
| Release to any presenter, for a message that any party may consume | Core §3.5.3 | Not supported | Not supported |
| Single use enforced by the artifact issuer | Core §3.5.3, Bindings §3.6.5.2 | Supported | Supported |
| Single use enforced by the artifact receiver | Bindings §3.6.5.2 | Supported | Supported |
| Time limit on the use of an artifact | Core §3.5.3 | Supported | Supported |

Request artifacts require mutual authentication, integrity and confidentiality
on the channel. Both parties verify any present SOAP signature.

For IdP-issued artifacts, a `SoapChannel` that attests mutual authentication and integrity
authenticates both parties. On any other channel, a signature on each message
does. The service provider also requires a channel that attests
confidentiality for every artifact. The [library policies](#library-policies)
record both rules.

### SOAP binding

These statuses cover the SOAP layer of every supported SOAP exchange. The
requester sends a SAML request and reads the response, and the responder
reads the request and answers it.

| Feature | Section | Requester | Responder |
| --- | --- | --- | --- |
| SOAP 1.1 envelope with one SAML message as the only `Body` element | Bindings §3.2.2, §3.2.2.1, E19 | Supported | Supported |
| SOAP over HTTP, with the `text/xml` media type and the cache headers | Bindings §3.2.3, §3.2.3.2, SOAP 1.1 §6 | Supported | Supported |
| `SOAPAction` with the OASIS URI | Bindings §3.2.3 | Supported | Supported |
| A SAML status for a SAML-domain error, a SOAP fault for a SOAP processing failure, and HTTP 403 for a refused exchange | Bindings §3.2.2.1, §3.2.3.3, E19 | — | Supported |
| The fault code of a received SOAP fault | SOAP 1.1 §4.4 | Supported | — |
| Header entries in a sent message | Bindings §3.2.2.2, SOAP 1.1 §4.2 | Not supported | Not supported |
| Header entries in a received message, by `actor` and `mustUnderstand` | Bindings §3.2.2.2, SOAP 1.1 §4.2 | Supported | Supported |

## Rules

<a id="issuing-an-artifact"></a>

### Identity provider: `issue_artifact`, `IdpConfigBuilder::artifact_resolution_service`

Code: `src/artifact.rs`, `src/entity.rs`, `src/config/builders.rs`, `src/metadata/generate.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Publish an indexed `ArtifactResolutionService` in this identity provider's metadata | Recommended | Bindings §3.6.7, E2, Metadata §2.4.2, Profiles §5.5 | `IdpConfigBuilder::artifact_resolution_service` |
| Build the artifact as the padded base64 of the type code `0x0004`, a two-byte `EndpointIndex`, a 20-byte `SourceID`, and a 20-byte `MessageHandle` | Mandatory | Bindings §3.6.4, §3.6.4.2, E4 | Always |
| Set `SourceID` to the SHA-1 of the issuer's entity ID, not encoded in hexadecimal | Recommended | Bindings §3.6.4 | Always |
| Make a valid outstanding `MessageHandle` infeasible to construct or guess | Mandatory | Bindings §3.6.4.2 | Always |
| Take the `MessageHandle` from a cryptographically strong random sequence | Recommended | Bindings §3.6.4 | Always |
| Associate a message intended for a specific service provider with that service provider | Mandatory | Core §3.5.3, Profiles §4.1.4.4 | Always |

<a id="artifactresolve"></a>

### Service provider: `resolve_artifact`, `resolve_artifact_with_signed_request`

Code: `src/artifact.rs`, `src/metadata/idp.rs`, `src/entity.rs`, `src/binding/signed_message.rs`, `src/model/validation.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Prepare `ArtifactResolve` for SOAP, a synchronous binding, addressed directly to the artifact issuer | Mandatory | Profiles §5.3.1, Bindings §3.6.5, E31 | Always |
| Write `Issuer` with the service provider's entity ID, without `Format` or with the `entity` format. The crate omits `Format` | Mandatory | Profiles §5.4.1 | Always |
| Write `ID`, `Version` `2.0`, and a UTC `IssueInstant`, and never a time with a leap second | Mandatory | `RequestAbstractType`, Core §3.2.1, §1.3.3 | Always |
| Set `Destination` to the endpoint location | Optional | Core §3.2.1 | Always |
| Send exactly one `samlp:Artifact` that holds the received artifact | Mandatory | Core §1.1, §3.5.1, `ArtifactResolveType`, Profiles §5.3.1 | Always |
| Authenticate to the responder and protect integrity | Recommended | Profiles §5.3.1, §5.4.1 | Always |
| Dereference a Web Browser SSO `<Response>` only over an exchange that is mutually authenticated, integrity-protected, and confidential | Mandatory | Profiles §4.1.4.4 | `SoapChannel`, `resolve_artifact_with_signed_request` |
| Sign the `ArtifactResolve` with the service provider's signing credential | Optional | Core §3.5.1, Profiles §5.3.1, §5.4.1 | `resolve_artifact_with_signed_request` |
| When signing, place the enveloped signature after `Issuer` and reference the `ArtifactResolve` `ID` | Mandatory | `RequestAbstractType`, `ArtifactResolveType`, Core §5.4.1, §5.4.2 | `resolve_artifact_with_signed_request` |
| Record the artifact in the replay cache when the request is prepared, and refuse it again during the retention, also after a resolution that failed | Recommended | Bindings §3.6.5.2 | `ReplayPolicy::RequireCache`, `ReplayPolicy::NoCache`, `SamlValidationContext::with_replay_retention` |

<a id="artifactresponse"></a>
<a id="web-browser-sso-response-artifact"></a>

### Identity provider: `answer_artifact_resolve`

Code: `src/artifact.rs`, `src/artifact/store.rs`, `src/soap.rs`, `src/crypto/verify.rs`, `src/crypto/verify/processing.rs`, `src/model/identifiers.rs`, `src/model/status.rs`, `src/xml/name.rs`, `src/xml/protocol_element.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| For an authenticated `ArtifactResolve` the identity provider deems malformed, return an `ArtifactResponse` with status `Requester` and no message | Mandatory | Core §3.2.1, Profiles §5.3.2 | Always |
| Verify a present `ArtifactResolve` signature over the SOAP body message with the expected service provider's signing keys before acting on the request | Mandatory | Core §3.2.1, §5.4.1–§5.4.2 | Always |
| Reject a request signature whose reference has a transform other than the enveloped-signature transform or a canonicalization algorithm | Optional | Core §5.4.4 | Always |
| On a `SoapChannel` that attests mutual authentication, when a present signature does not verify, answer a request of major version 2, or without a `major.minor` `Version`, with status `Requester`, without the message, and keep the artifact outstanding | Mandatory | Core §3.2.1, Profiles §5.3.2 | Always |
| Add the second-level status `RequestDenied` to that answer | Recommended | Bindings §3.6.6, Core §3.2.2.2 | Always |
| On a `SoapChannel` that attests mutual authentication, when this build cannot verify a present signature, because it has no crypto provider or the provider fails to start, answer a request of major version 2, or without a `major.minor` `Version`, with status `Responder`, without the message, and keep the artifact outstanding | Mandatory | Core §3.2.2.2, Profiles §5.3.2 | Always |
| Answer a request that declares a later major version with neither `Requester` nor `Responder`, also when its signature does not verify or cannot be verified | Mandatory | Core §4.1.3.2 | Always |
| Reject an unsupported major request version | Mandatory | Core §4.1.3.1 | Always |
| Reject a higher minor request version | Optional | Core §4.1.3.1 | Always |
| Answer a newer request version with `VersionMismatch` once its signature, when present, verifies. Add `RequestVersionTooHigh` for a newer major version and keep the artifact outstanding | Mandatory | Core §4.1.3.2 | Always |
| Return an error for an older request version that forbids a SAML 2.0 response, also when its signature does not verify or the request is malformed | Mandatory | Core §4.1.3.2 | Always |
| Answer an understood `ArtifactResolve` with status `Success`, and omit the message for an unauthorized presenter or an artifact that is not outstanding | Mandatory | Bindings §3.6.6, Core §3.5.3, Profiles §5.3.2 | Always |
| Answer an empty `Artifact` as an artifact that is not outstanding | Mandatory | `ArtifactResolveType`, Core §3.5.3, Bindings §3.6.6 | Always |
| Answer status `Success` without the message when the artifact store cannot look up, time, or consume the entry | Mandatory | Bindings §3.6.6, §3.6.5.2, Core §3.5.3, Profiles §5.3.2 | Always |
| Return the message only to the service provider it was issued to, authenticated by `SoapChannel` or by the request signature | Mandatory | Core §3.5.3, Bindings §3.6.5.2, Profiles §4.1.4.4 | Always |
| Release a Web Browser SSO `<Response>` only over an exchange that is mutually authenticated, integrity-protected, and confidential | Mandatory | Profiles §4.1.4.4 | `SoapChannel` |
| Return the stored message at most once | Mandatory | Core §3.5.3, Bindings §3.6.5.2 | Always |
| Withhold the message when a present `Destination`, after XML whitespace collapse, differs from the URL that received the request | Mandatory | Core §3.2.1, `RequestAbstractType`, XML Schema Part 2 §4.3.6 | `answer_artifact_resolve` `received_at` |
| Treat an artifact as not outstanding from the end of the `ArtifactStore::lifetime` that applied when it was issued | Recommended | Core §3.5.3 | `ArtifactStore::lifetime`, `IssuedArtifacts::expire_after` |
| Write `Issuer` with the identity provider's entity ID, without `Format` or with the `entity` format. The crate omits `Format` | Mandatory | Profiles §5.4.2 | Always |
| Set `InResponseTo` to the request `ID`, and write it only as an `xs:NCName` | Mandatory | Core §3.2.2, §3.5.3, `StatusResponseType` | Always |
| Omit `InResponseTo` from the answer to a request whose `ID` is missing or not an `xs:NCName` | Mandatory | Core §3.2.2 | Always |
| Authenticate the responder and protect integrity on every `ArtifactResponse`, including one that withholds the message or reports `VersionMismatch`. The crate returns the response unsigned when `SoapChannel` attests mutual authentication and integrity, and signs it on any other channel | Mandatory | Profiles §5.3.2, §5.4.2 | `SoapChannel` |

### Service provider: `ArtifactResolution::finish`

Code: `src/artifact.rs`, `src/soap.rs`, `src/crypto/verify.rs`, `src/crypto/verify/processing.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Verify a present `ArtifactResponse` signature over the SOAP body message with the expected identity provider's signing keys before reporting its status or returning its message | Mandatory | Core §3.2.2, §5.4.1–§5.4.2 | Always |
| Reject a response signature whose reference has a transform other than the enveloped-signature transform or a canonicalization algorithm | Optional | Core §5.4.4 | Always |

`finish` applies the shared
[`Status` policies](web-browser-sso-acceptance.md#status-shape)
for whitespace and message structure.
[HTTP-Artifact response](web-browser-sso-artifact.md#service-provider-receipt)
keeps the checks that Web SSO applies to the resolved `Response`.

<a id="soap-envelope-rules"></a>
<a id="soap-envelope-helpers"></a>

### SOAP sender: `SoapRequest`, `SoapResponse`, `SoapFault`

Code: `src/soap.rs`, `src/http_header.rs`

These rows and the [SOAP envelope policies](#soap-envelope-policies) apply to
every supported SOAP exchange. `SoapRequest::try_new` and
`SoapResponse::try_new` wrap one XML element of any name. Typed SOAP
operations put their SAML message in the body.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Put exactly one SAML request or response in the SOAP `Body`, with no other element | Mandatory | Bindings §3.2.2.1, E19 | Always |
| When a typed SOAP request references XML Schema, use only the final namespace (`http://www.w3.org/2001/XMLSchema`) | Recommended | Bindings §3.2.2.1 | Always |
| Answer with a SOAP message whose `Body` holds a SAML response or a SOAP fault | Recommended | Bindings §3.2.2.1, E19 | `SoapResponse::try_new`, `SoapFault::new` |
| Write no `DOCTYPE` and no processing instructions | Mandatory | [SOAP 1.1 §3](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/#_Toc478383492) | Always |
| Write a SOAP fault for a SOAP processing failure | Mandatory | Bindings §3.2.3.3, SOAP 1.1 §6.2 | `SoapFault::new` |
| Write `detail` in a fault that reports a `Body` whose contents could not be processed. `SoapFault::new` writes it in every `Client` and `Server` fault | Mandatory | SOAP 1.1 §4.4 | `SoapFault::new` |
| Send a `SOAPAction` header with every SOAP HTTP request | Mandatory | SOAP 1.1 §6.1.1, Bindings §3.2.3 | Always |
| Use `http://www.oasis-open.org/committees/security` without quotes as the `SOAPAction` value | Optional | [Bindings §3.2.3](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf#page=11), §3.2.3.5, §3.6.8 | `SoapRequest::headers` |
| Send SOAP entity bodies with the `text/xml` media type | Mandatory | SOAP 1.1 §6 | `SoapRequest::headers`, `SoapResponse::headers`, `SoapFault::headers` |
| Send `Cache-Control: no-cache, no-store` and `Pragma: no-cache` with a request | Recommended | Bindings §3.2.3.2 | `SoapRequest::headers` |
| Send `Cache-Control: no-cache, no-store, must-revalidate, private` and `Pragma: no-cache` with a response | Recommended | Bindings §3.2.3.2 | `SoapResponse::headers`, `SoapFault::headers` |
| Return no validator, such as `Last-Modified` or `ETag`, in the response headers | Recommended | Bindings §3.2.3.2 | `SoapResponse::headers`, `SoapFault::headers` |

[SOAP 1.1 §6.1.1](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/#_Toc478383528)
quotes a URI `SOAPAction` value in its grammar, while Bindings §3.2.3
and its examples write the OASIS URI without quotes.
[OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/binding/encoding/impl/HttpClientRequestSOAP11Encoder.java#L44-L47)
returns the bare URI to its
[SOAP encoder](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-soap-impl/src/main/java/org/opensaml/soap/client/soap11/encoder/http/impl/HttpClientRequestSOAP11Encoder.java#L202-L209),
which sets the header.
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/binding/impl/SOAPClient.cpp#L86-L90)
and [Keycloak 26.8.2](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/protocol/saml/SamlProtocol.java#L839)
also send the bare URI.

### SOAP receiver: SOAP receive operations

Code: `src/soap.rs`, `src/xml/dom.rs`, `src/xml/dom/element.rs`, `src/xml/dom/reader.rs`, `src/xml/fragment.rs`

These rows cover `SoapBodyElement::from_envelope` and every typed operation
that reads a SOAP request or response.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Accept only the SOAP 1.1 envelope namespace | Mandatory | Bindings §3.2.2, SOAP 1.1 §4.1.2 | Always |
| Compare namespace names in a received envelope after normalizing the declaration value. Accept an explicit declaration of the `xml` prefix whose normalized value is the XML namespace | Mandatory | Namespaces in XML 1.0 §2.3, §3 | Always |
| Resolve names in received `ArtifactResponse`, `ManageNameIDResponse`, and SOAP `LogoutResponse` bodies against normalized namespace declarations, including declarations inherited from the envelope | Mandatory | [Namespaces in XML 1.0 §2.3](https://www.w3.org/TR/REC-xml-names/#NSNameComparison), §3, §6.1 | Always |
| Treat only attributes in the SOAP 1.1 envelope namespace as `actor` and `mustUnderstand` | Mandatory | SOAP 1.1 §4.2.2, §4.2.3 | Always |
| Process only header entries addressed to this endpoint: no `actor`, or `http://schemas.xmlsoap.org/soap/actor/next`. Ignore entries for other actors | Mandatory | SOAP 1.1 §2, §4.2.2 | Always |
| Refuse a local header entry with `mustUnderstand="1"` that the endpoint does not process | Mandatory | SOAP 1.1 §2, §4.2.3 | Always |
| Report a received `Envelope` outside the SOAP 1.1 namespace with the `VersionMismatch` fault code | Mandatory | SOAP 1.1 §4.1.2, §4.4.1 | Always |
| Report a refused local header entry with the `MustUnderstand` fault code | Mandatory | SOAP 1.1 §4.2.3, §4.4.1 | Always |

### SOAP responder: SOAP request receive operations

Code: `src/soap.rs`, `src/artifact.rs`, `src/browser/input.rs`, `src/name_id_management.rs`

These rows cover `answer_artifact_resolve`, `receive_slo` with
`Inbound::soap`, and `receive_name_id_management`.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Process SOAP requests that reference either the XML Schema namespace used in SOAP 1.1 (`http://www.w3.org/1999/XMLSchema`) or the final namespace (`http://www.w3.org/2001/XMLSchema`) | Mandatory | Bindings §3.2.2.1 | Always |
| Require no header entry to process the SAML message | Mandatory | Bindings §3.2.2.2 | Always |
| Process the request independently of the `SOAPAction` value | Mandatory | Bindings §3.2.3 | Always |
| Process the SAML message without any HTTP request header. The receive operations take none | Mandatory | Bindings §3.2.3.1 | Always |
| Report a SAML-domain error in a request that the operation answers as a status in a SAML response, not as a SOAP fault | Recommended | Bindings §3.2.2.1, §3.2.3.3, E19 | `AnsweredArtifact::response`, `NameIdManagementReceipt::Refused`, `respond_name_id_management`, `respond_slo`, `respond_slo_refusal` |

The [logout](single-logout.md#soap-binding-policies) and
[name identifier management](name-id-management.md#received-request-policies)
policies record the requests that get an error and no SAML response.

### SOAP requester: `ArtifactResolution::finish`, `StartedNameIdManagement::finish`, `finish_slo`

Code: `src/artifact.rs`, `src/name_id_management.rs`, `src/api/slo.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Send the responder nothing after reading its SAML response: `finish` returns its result to the caller | Mandatory | Bindings §3.2.2.1 | Always |

## Library policies

<a id="soap-response-size-budget"></a>

### Identity provider: `issue_artifact`

Code: `src/artifact.rs`, `src/soap.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Issue only for a SOAP `ArtifactResolutionService` at the given `EndpointIndex` | SOAP is the only synchronous binding the crate implements, so an artifact for another endpoint could not be resolved. | Bindings §3.2, Profiles §5.3.1 | Always |
| Associate every stored message with the service provider passed to `issue_artifact`, including one that any party may consume | The issuer cannot tell from the element whether any party may consume it, and one presenter per artifact never releases a recipient-specific message to another. | Core §3.5.3 | Always |
| Store only one element in the SAML protocol namespace | `ArtifactResolution::finish` rejects any other payload, so another element could never be resolved. | Core §3.5.2, `ArtifactResponseType` | Always |
| Refuse an element with processing instructions before issuing an artifact | The SOAP response that releases the element [must carry no processing instructions](#soap-envelope-rules), and refusing at issuance keeps the artifact from becoming unresolvable. | SOAP 1.1 §3 | Always |
| Before storing the message, check that the unsigned SOAP `ArtifactResponse` that releases it, with room for the longest request `ID` it can echo, fits the default `XmlLimits`, 1 MiB for the envelope. `XmlPolicy::limits` sets only inbound parsing | The check bounds XML processing and keeps the identity provider from issuing an artifact that it could not release. | Core §3.5.3, Bindings §3.2.2.1, E19 | Always |

The fixed budget refuses a large schema-valid message that a peer with a
higher receive limit would accept. The check does not count the signature
that a channel without mutual authentication adds at release, so a message
within a few kilobytes of the budget can still fail there.
[OpenSAML 5.2.3](https://build.shibboleth.net/maven/releases/org/opensaml/opensaml-saml-impl/5.2.3/)
stores the outgoing message in `HTTPArtifactEncoder` and attaches it to the
SOAP response in `ResolveArtifact`.

### Service provider: `resolve_artifact`, `resolve_artifact_with_signed_request`

Code: `src/artifact.rs`, `src/soap.rs`, `src/soap/authentication.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Resolve only an artifact whose `SourceID` is the SHA-1 of the selected identity provider's entity ID | SAML V2.0 metadata publishes no other `SourceID`, so another value names an issuer that the selected descriptor cannot be shown to be. | Bindings §3.6.4, §3.6.4.2 | Always |
| If `SoapChannel` does not attest mutual authentication and integrity, require a signed request. `resolve_artifact` rejects such channels | Only a signature can then authenticate the requester. The artifact could refer to a Web SSO `<Response>`, which requires mutual authentication. | Bindings §3.6.4.2, Profiles §5.5 | Always |
| Require `SoapChannel` to attest confidentiality for every artifact, not only for a `<Response>` | The artifact does not say which message it refers to, so the requester learns that only after the message has crossed the channel, and a Web SSO `<Response>` requires confidentiality. | Profiles §4.1.4.4 | Always |
| Require a signed request when `SoapChannel` does not attest mutual authentication and integrity, so `resolve_artifact` refuses such a channel | `SoapChannel` attests the service provider's authentication only as mutual authentication, so without it only the signature authenticates the request. The artifact does not say which message it refers to, and a Web SSO `<Response>` requires mutual authentication. | Profiles §5.3.1, §5.4.1, §4.1.4.4 | `resolve_artifact_with_signed_request` |

The service provider and the identity provider [record a received artifact](#artifactresolve)
before the issuer confirms it, so a forged value also takes an entry in the
replay cache. The framework adapters therefore keep received artifacts in a
cache of their own, with 65,536 entries by default. When that cache is full,
they refuse further artifacts and continue to accept other logins.
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/saml2/binding/impl/SAML2ArtifactDecoder.cpp#L109-L116)
also records the artifact before resolution, whatever the outcome, in a
replay cache context of its own.
[OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/binding/decoding/impl/HTTPArtifactDecoder.java),
[Keycloak 26.8.2](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/broker/saml/SAMLIdentityProvider.java#L554)
and [simplesamlphp/saml2 6.3.5](https://github.com/simplesamlphp/saml2/blob/v6.3.5/src/Binding/HTTPArtifact.php#L131)
keep no such record and rely on single use at the issuer.

The [metadata endpoint policies](metadata-and-replay.md#metadata-endpoint-policies)
record how the service provider looks up the `EndpointIndex`.
When the index is unpublished,
[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/binding/impl/ArtifactResolver.cpp#L154-L184)
tries each SOAP service in the role until one answers.
`ArtifactResolution` prepares one request for the caller's HTTP client.

<a id="discarding-a-request"></a>

### Identity provider: `answer_artifact_resolve`

Code: `src/artifact.rs`, `src/artifact/store.rs`, `src/soap.rs`, `src/soap/authentication.rs`, `src/model/identifiers.rs`, `src/model/status.rs`

| If `SoapChannel` does not attest mutual authentication and integrity, require a signed request. Return an error without a response for unsigned requests | Only a signature can then authenticate the presenter. The issuer avoids signing replies to unauthenticated callers. Bindings §3.2.3.3 specifies HTTP 403 for a refused exchange. | Section | Option |
| On that channel, return the signature error without a response if verification fails or is unavailable | Without a verified signature, the presenter remains unauthenticated. | --- | --- |
| Sign the `ArtifactResponse` before consuming the artifact unless `SoapChannel` attests mutual authentication and integrity | That channel already authenticates the issuer, so it needs no signing key or crypto provider. A signing failure leaves the artifact outstanding. | Profiles §5.3.1, §5.4.1, Bindings §3.2.3.3 | Always |
| On such a channel, return the signature error, and no answer, for a request whose signature does not verify or cannot be verified | Only the signature authenticates the presenter on that channel, so a request whose signature fails comes from a caller the identity provider has not authenticated, as an unsigned one does. | Profiles §5.3.1, Core §3.2.1 | Always |
| Sign the `ArtifactResponse` only when `SoapChannel` does not attest mutual authentication and integrity, and sign it before consuming the artifact | That channel already authenticates the identity provider, and an unsigned response also works on a build without a crypto provider or an identity provider without a signing key. A response that cannot be signed returns an error and keeps the artifact outstanding. | Profiles §5.3.2, §5.4.2 | `SoapChannel` |
| Reject a SOAP body that holds anything but one `ArtifactResolve` | A `Body` without one `ArtifactResolve` does not identify the request to answer. | Bindings §3.2.2.1 | Always |
| Reject a receiving URL that this identity provider does not publish as a SOAP `ArtifactResolutionService` | The URL is caller input, and the restriction keeps the handler from naming an endpoint this identity provider does not operate. | Core §3.2.1 | Always |
| Treat a missing or different `Issuer`, or one with a `Format` other than omitted or `entity`, as an unauthorized presenter | The presenter check ties the request to the service provider the artifact was issued to. | Profiles §5.4.1, Bindings §3.6.6 | Always |
| If `Destination` differs from the receiving URL and the signature verifies or is absent, return `Success` without the message | Core §3.2.1 requires discarding the request. Withholding the message leaves the request without effect and satisfies Bindings §3.6.6, which requires `Success` for every understood `ArtifactResolve`. Logout and name identifier management have no such rule. They return an error without a reply, as Core §3.2.1 permits. | Profiles §4.1.4.4 | Always |
| Keep an outstanding artifact after withholding its message | The wrong presenter gets nothing either way. Keeping the artifact lets the intended recipient still resolve it within its lifetime, which reads the Core §3.5.3 one-time use as one resolution. OpenSAML Java 5.3.0 removes it first, which ends that recipient's sign-in. | Core §3.5.3 | Always |
| Answer a request whose present `Destination` differs from the URL that received it, and whose signature verifies or is absent, with status `Success` and without the message | Core §3.2.1 has the recipient discard such a request, which the library reads as not acting on it. Bindings §3.6.6 requires `Success` for every `ArtifactResolve` the issuer understands, also when the message is not returned, so that answer acts on nothing. Logout and name identifier management have no such rule, and Core §3.2.1 allows a responder not to answer, so those operations return an error and send nothing. | Core §3.2.1, §3.5.3, Bindings §3.6.6 | `answer_artifact_resolve` `received_at` |
| Release an outstanding artifact whose `EndpointIndex` this identity provider no longer publishes | The index tells the receiver where to send the request, and the presenter, the receiving URL, and the stored entry are checked without it. | Bindings §3.6.4.2, Core §3.5.3 | Always |
| Check the actual SOAP envelope, signed when the channel requires it, against the default `XmlLimits` before consuming the artifact | The entry stays outstanding for a retry when the response exceeds the [SOAP response size budget](#soap-response-size-budget). | Core §3.5.3, Bindings §3.2.2.1, E19 | Always |
| Treat a missing `Version` or one outside the `major.minor` form as malformed | The identity provider needs both numbers to select a response version and status. | Core §3.2.1, §4.1.3 | Always |
| Treat a `2.0` request without a UTC `IssueInstant` as malformed | [Baseline receipt](xml-schema-validation.md#baseline-receipt) gives the reason. | `RequestAbstractType`, Core §1.3.3, §3.2.1 | Always |
| Treat a `2.0` request with a missing `ID` or one that is not an `xs:NCName` as malformed and keep the artifact outstanding | A reply that releases the message must name the request in `InResponseTo`, an `xs:NCName`. | Core §3.2.1, §3.2.2, §3.5.3 | Always |
| For a later major version, if signature verification fails or is unavailable, return the error without a reply. Keep the artifact outstanding | Core §4.1.3.2 rules out `Requester` and `Responder` if the version is genuine. Core §3.2.1 forbids relying on the unverified `Version` to send `VersionMismatch`. | `ArtifactResolveType`, Core §3.5.1 | Always |
| Treat a `2.0` request with a second direct `saml:Issuer` as malformed | The presenter check needs one unambiguous identity. | `RequestAbstractType`, Profiles §5.4.1 | Always |
| Return the signature error, and no answer, for a request of a later major version whose present signature does not verify or cannot be verified, and keep the artifact outstanding | A `Requester` or `Responder` answer would break Core §4.1.3.2 if that version is genuine, and a `VersionMismatch` answer would rely on the `Version` of a request whose signature failed, which Core §3.2.1 forbids. | Core §3.2.1, §4.1.3.2, Profiles §5.3.2 | Always |
| Keep issued artifacts in the caller's `ArtifactStore`, whose `consume` succeeds for at most one concurrent caller. Nodes share one store, or each node publishes its own `ArtifactResolutionService` index | Any node behind one endpoint can then answer for an artifact that another node issued, and the message is still released once. | Core §3.5.3, Bindings §3.6.4.2, §3.6.5.2, Profiles §5.5 | `ArtifactStore`, `IdpConfigBuilder::artifact_resolution_service` |

[Shibboleth IdP 5.2.3](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.2.3/idp-conf-impl/src/main/resources/net/shibboleth/idp/flows/saml/saml-abstract-flow.xml#L17-L53)
checks the major version before the subflow that verifies the signature, and
answers every early failure with a
[`Success` `ArtifactResponse`](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.2.3/idp-conf-impl/src/main/resources/net/shibboleth/idp/flows/saml/saml2/artifact-resolution-flow.xml#L49-L65).
[SimpleSAMLphp 2.5.5](https://github.com/simplesamlphp/saml2-legacy/blob/v4.20.10/src/SAML2/Message.php#L159-L162)
throws on any `Version` other than `2.0` while it reads the request, before
it reads a signature, and sends no `ArtifactResponse`. The
[schema validator policies](xml-schema-validation.md#schema-validator-policies)
cover an `ArtifactResolve` that the `SchemaValidator` rejects.

<a id="service-provider-acceptance"></a>

### Service provider: `ArtifactResolution::finish`

Code: `src/artifact.rs`, `src/soap.rs`, `src/soap/authentication.rs`, `src/model/status.rs`, `src/xml/protocol_element.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject a SOAP body that is not an `ArtifactResponse`, a SOAP fault included | `finish` reads the protocol message from an `ArtifactResponse`, and no other body answers the pending `ArtifactResolve`. | Core §3.5.2 | Always |
| Accept only response version `2.0` | The reader implements only SAML 2.0, and Core §4.1.3.2 bars a higher response version for a 2.0 request. | Core §4.1.3.2 | Always |
| Require `ID` and a UTC `IssueInstant` | [Baseline receipt](xml-schema-validation.md#baseline-receipt) gives the reason. | `StatusResponseType`, Core §1.3.3 | Always |
| Require the unqualified response `InResponseTo`, after XML whitespace collapse, to equal the pending request `ID` | A missing or different value cannot identify this response as the answer to the pending request. | Core §3.2.1, §3.2.2, `StatusResponseType`, XML Schema Part 2 §4.3.6 | Always |
| Require one `Issuer`, equal to the identity provider | The requester attributes the responder by this `Issuer` and by the `SoapChannel` or the signature, so without it `finish` would return a message not attributed to the artifact issuer, and a second one could name another entity. | `StatusResponseType`, Profiles §5.4.2 | Always |
| Compare only the `Issuer` value, and accept any `Format` | The `SoapChannel` attested at start, or the signature verified with the identity provider's keys, attributes the response, so a peer that writes another `Format` still completes the exchange. | Profiles §5.4.2 | Always |
| Require a signed response when the `SoapChannel` attested at start does not attest mutual authentication and integrity | `SoapChannel` attests the identity provider's authentication only as mutual authentication, so without it only the signature authenticates the response. | Profiles §5.3.2, §5.4.2 | `SoapChannel` |
| Return a message only from a `Success` status that carries one | Core §3.5.3 pairs a returned message with `Success`, so a message under another status has no defined meaning. | Profiles §5.3.2, Core §3.5.3 | Always |
| Reject a response with more than one message element, and require the message in the SAML protocol namespace | `finish` returns the dereferenced protocol message, and another element, or either of two, would be presented as that message. | `ArtifactResponseType`, Core §3.5.2, Profiles §5.3.2 | Always |
| Accept a present `Destination` without comparing it | The reply arrives on the HTTP exchange that the requester opened, not at a location of its own, and `InResponseTo` with the signature or an attested `SoapChannel` ties it to the request. | Core §3.2.2, Bindings §3.2 | Always |

Core §3.2.2 has the actual recipient check that a present `Destination`
identifies the location at which the message was received. A SOAP reply is the
HTTP response to the requester's own POST, and Bindings names that location
only for HTTP-Redirect (§3.4.5.2) and HTTP-POST (§3.5.5.2), so this record,
[name identifier management](name-id-management.md#soap-managenameidresponse-from-the-service-provider),
and [Single Logout](single-logout.md#soap-binding-policies) read a SOAP reply
as received at no location.
[OpenSAML C++ 3.3.1](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.1/saml/saml2/binding/impl/SAML2SOAPClient.cpp#L70-L118)
and [PySAML2 v7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/response.py#L414-L419),
which [skips that check for SOAP](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L1412-L1416),
do not compare it on an `ArtifactResponse`, a `ManageNameIDResponse`, or a
`LogoutResponse`, and
[simplesamlphp/saml2 v6.0.0](https://github.com/simplesamlphp/saml2/blob/v6.0.0/src/Binding/HTTPArtifact.php#L130-L209)
and [crewjam/saml v0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/service_provider.go#L1487-L1519)
do not on an `ArtifactResponse`.

<a id="soap-envelope-policies"></a>

### SOAP sender: `SoapFault::new`

Code: `src/soap.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Write an empty `detail` in a `Client` or `Server` fault, and none in a `VersionMismatch` or `MustUnderstand` fault | SOAP 1.1 requires `detail` when the `Body` was not processed, and an empty one carries no header information when the failure was elsewhere in the envelope. | SOAP 1.1 §4.4 | `SoapFault::new` |

<a id="soap-receiver-policies"></a>

### SOAP receiver: SOAP receive operations

Code: `src/soap.rs`, `src/xml/dom.rs`, `src/xml/dom/reader.rs`, `src/xml/schema_value.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject a received `Body` with no element or with several elements | SOAP 1.1 §4.3 sets no count and WS-I R9981 allows at most one, and a `Body` without one element does not identify the message to process. | Bindings §3.2.2.1, SOAP 1.1 §4.3, WS-I BP 1.1 R9981 | Always |
| Refuse a received envelope with a `DOCTYPE` | A DTD can declare entities that expand the input, and SOAP 1.1 §3 already forbids one in every SOAP message. | SOAP 1.1 §3, WS-I BP 1.1 R1008 | Always |
| Accept and ignore processing instructions in a received envelope except for [`xml-stylesheet`](xml-input.md#stylesheet-processing-instructions) | SOAP 1.1 §3 forbids them in a message but gives the receiver no rule, and ignoring them changes no SAML processing. | SOAP 1.1 §3 | Always |
| Reject an envelope without a `Body`, with a second `Header`, or with another element before the `Body` | SOAP 1.1 §4 requires the `Body`, first in the `Envelope` or directly after its one `Header`, so another layout is not a SOAP envelope, and the receiver cannot tell which header entries it must process. | SOAP 1.1 §4, §4.3, WS-I BP 1.1 R9980 | Always |
| Accept an element in a namespace other than SOAP 1.1 after the `Body`, and read no SAML content from it | SOAP 1.1 §4 permits these trailers, and WS-I R1011 forbids them only in the envelope a sender writes, where this crate adds none. The SAML message comes from the `Body` alone, so ignoring them changes no SAML processing. | SOAP 1.1 §4, WS-I BP 1.1 R1011 | Always |
| Reject a second `Body`, and an element after the `Body` that is unqualified or in the SOAP 1.1 namespace | SOAP 1.1 §4 has one `Body` and requires an element after it to be namespace-qualified, and its schema admits only another namespace there, so another layout is not a SOAP envelope. | SOAP 1.1 §4, SOAP 1.1 envelope schema `Envelope` | Always |
| Read `actor` after trimming space, tab, carriage return, and line feed, and treat an empty one as local | The SOAP 1.1 envelope schema types `actor` as `xs:anyURI`, whose value XML Schema collapses, and an empty value identifies no other actor, so the receiver keeps responsibility for mandatory headers. | SOAP 1.1 §4.2.2, XML Schema Part 2 §4.3.6 | Always |
| Treat a local `mustUnderstand="true"` as mandatory | SOAP 1.1 specifies `0` and `1`, and skipping `true` would silently ignore processing the sender asked for. | SOAP 1.1 §4.2.3 | Always |
| Read a local `mustUnderstand` after trimming space, tab, carriage return, and line feed, and treat a value that is not an `xs:boolean`, such as `yes` or `&#xA0;1`, as optional | SOAP 1.1 gives the receiver no rule for such a value, and Bindings §3.2.2.2 lets SOAP software add headers the SAML sender does not control, so the message is still processed. | SOAP 1.1 §4.2.3, Bindings §3.2.2.2 | Always |
| Report every other envelope failure, including an XML limit, with the `Client` fault code | SOAP 1.1 §4.4.1 gives `Client` to a message that must change before a resend, and no code fits a limit better. | SOAP 1.1 §4.4.1 | Always |
| Recognize only a SOAP 1.1 `Fault` body entry. Require unqualified `faultcode` and `faultstring`, then optional `faultactor` and `detail` in schema order. Accept `xml:lang` on `faultstring` | The envelope schema and WS-I give the reader one unambiguous field layout. SOAP §4.4 alone permits additional qualified children. | SOAP 1.1 §4.4, envelope schema `Fault`, WS-I BP 1.1 R1107, R1000, R1001, R1016 | `SoapBodyElement::fault_code` in `src/soap/fault.rs` |
| Resolve the `faultcode` QName in its own scope. Keep every name other than the four SOAP codes as an extension | A peer can define codes in another namespace or add a dotted suffix. Matching the local name alone could misidentify the fault. | SOAP 1.1 §4.4, §4.4.1, XML Schema Part 2 §3.2.18 | `SoapBodyElement::fault_code` |

### Identity provider and service provider: `Artifact`

Code: `src/artifact.rs`, `src/binding/encoding.rs`, `src/artifact/store.rs`, `src/model/validation.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Decode a received `SAMLart` or SOAP `Artifact` by the shared [base64 rules](browser-bindings.md#base64). Look up, record, and consume the artifact by its padded base64 without whitespace, which `Artifact::as_str` returns | Every spelling of one artifact names the same 44 bytes, so the spelling must not decide which artifact resolves or whether it resolves again. | Bindings §3.6.4, RFC 2045 §6.8 | Always |

## Application duties

The deployment owns the connection, its TLS, and its HTTP authentication, as
[SOAP and URI security models](idp-sp-operational-modes.md#soap-and-uri-security-models)
describes.

| Duty | Level | Section |
| --- | --- | --- |
| Ensure that the `SourceID` this identity provider generates from its entity ID differs from the `SourceID` of every other issuer that shares a receiver with it | Mandatory | Bindings §3.6.4.2 |
| POST `SoapRequest::envelope` with `SoapRequest::headers` to `SoapRequest::endpoint`, and pass the body of the HTTP response to `ArtifactResolution::finish` | Mandatory | Profiles §5.3.1, Bindings §3.2.3 |
| Pass `SoapChannel` only the protection that the TLS and HTTP authentication of the exchange established | Mandatory | Profiles §4.1.4.4, §5.3.2, §5.4.2 |
| Send `AnsweredArtifact::response` as the HTTP 200 body with `SoapResponse::headers`, also when it withholds the message, reports an error status, or follows a store failure | Recommended | Bindings §3.2.3.3, E19 |
| Answer `SamlError::SoapEnvelope` for a received SOAP request with a `SoapFault::new` envelope of its `fault` code, `SoapFault::headers`, and HTTP 500 | Mandatory | Bindings §3.2.3.3, SOAP 1.1 §6.2 |
| Answer another error for a received SOAP request, other than `SamlError::SoapChannelProtection` and `SamlError::LogoutRequestRefused`, with a `Client` or `Server` `SoapFault::new` envelope as the `SoapFault` rustdoc describes, `SoapFault::headers`, and HTTP 500. Such an error leaves no SAML response to send, for a reason the library policies record | Recommended | Bindings §3.2.3.3, SOAP 1.1 §6.2 |
| Answer HTTP 403 Forbidden when a receive operation refuses the channel with `SamlError::SoapChannelProtection` | Recommended | Bindings §3.2.3.3 |
| Add no validator, such as `Last-Modified` or `ETag`, to a SOAP response | Recommended | Bindings §3.2.3.2 |
| Send the responder no SOAP fault or other error message after `ArtifactResolution::finish`, `StartedNameIdManagement::finish`, or `finish_slo` reads its SAML response | Mandatory | Bindings §3.2.2.1 |
| Add HTTP headers to a request beyond `SoapRequest::headers` when the deployment needs them | Optional | Bindings §3.2.3.1 |
| Choose for `ArtifactStore::lifetime` the shortest period in which the service provider can receive the artifact and resolve it | Recommended | Core §3.5.3 |
| Pass `SamlValidationContext::with_replay_retention` a retention longer than the period in which the identity provider would resolve the artifact | Recommended | Bindings §3.6.5.2 |

<a id="outside-this-flow"></a>

## Not supported

[IdP and SP operational modes](idp-sp-operational-modes.md#exchanges-not-implemented)
lists the exchanges that saml-rs does not implement and the operational modes
it does not claim.

- Release of an artifact to any presenter, for a message that any party may
  consume. Optional, Core §3.5.3. `issue_artifact` ties every message to the
  service provider it is given.
- An unsigned `ArtifactResponse` that only the TLS server certificate
  authenticates, at the service provider. Optional, Profiles §5.3.2.
  `SoapChannel` cannot attest server authentication alone, so the service
  provider requires a signed response when the channel does not attest mutual
  authentication.
- Header entries, such as WS-Security, in a sent SOAP message, at both roles.
  Optional, Bindings §3.2.2.2, SOAP 1.1 §4.2. Received header entries follow the
  [SOAP envelope rules](#soap-envelope-rules).
