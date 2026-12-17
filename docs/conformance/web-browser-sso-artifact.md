# Web Browser SSO over HTTP-Artifact

`IdentityProvider::respond_sso_artifact`, `respond_sso_refusal_artifact`, and
`initiate_sso_artifact` store a `Response` and return a browser action that
carries its artifact. The service provider reads it with `DeliveredArtifact`.
After resolution, `finish_sso`, `accept_unsolicited_sso`, and their
outstanding-logout variants accept the `Response` through `Inbound::artifact`.

For "Web SSO, `<Response>`, HTTP artifact" in Conformance Table 2, the service
provider requires an XML signature on the response or on each assertion
to establish a session.

Normative text is [Bindings §3.6](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)
and [Profiles §4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf),
as corrected by [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).
Where this record states no difference, the `Response` follows
[SSO generation](web-browser-sso-generation.md) and [identifiers](identifiers.md),
and its acceptance follows the HTTP-POST rows of
[SSO acceptance](web-browser-sso-acceptance.md).

<a id="partial-support"></a>
<a id="builds-without-a-crypto-provider"></a>

The statuses hold on builds with a crypto provider. A build without one
writes no Web SSO `Response` at the identity provider, so it delivers no
response artifact. Unsigned requests work over a protected SOAP channel.
Its service provider verifies no XML signature, so it establishes
no session, reports the status of an unsigned error `Response`, and refuses
a signed one.

## Support

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| `Response` by artifact, in a `SAMLart` query parameter or form control | Bindings §3.6.3, Profiles §4.1.3.5 | Supported | Supported |
| Error `Response` by artifact | Profiles §4.1.3.5, §4.1.4.2, E85 | Supported | Supported |
| Unsolicited `Response` by artifact | Profiles §4.1.5 | Supported | Supported |
| `RelayState` with a `Response` artifact | Bindings §3.6.3.1, Profiles §4.1.5 | Supported | Supported |
| XML signature on the `Response` or on each assertion | Profiles §4.1.3.5, E93 | Supported | Supported |
| Namespace names in the resolved `Response` compared after normalizing the declaration value | Namespaces in XML 1.0 §2.3 | — | Supported |
| Successful `Response` without an XML signature, protected by the artifact resolution channel | Profiles §4.1.3.5, §4.1.4.4, E93 | Not supported | Not supported |
| `AuthnRequest` by artifact, with its `RelayState` | Profiles §4.1.3.3, Bindings §3.6.3.1 | Supported | Supported |
| HTTP-Artifact `AssertionConsumerService` in service provider metadata | Bindings §3.6.7, E2 | Supported | Supported |
| `ArtifactResolutionService` in identity provider metadata | Profiles §4.1.6, Bindings §3.6.7, E2 | Supported | Supported |

[Artifact resolution](artifact-resolution.md) covers the artifact format,
single use, and release only to the intended service provider. Profiles
§4.1.4.4 requires mutual authentication, integrity, and confidentiality
during resolution.

## Rules

<a id="identity-provider-delivery"></a>

### Identity provider: `respond_sso_artifact`, `respond_sso_refusal_artifact`, `initiate_sso_artifact`

Code: `src/api/artifact.rs`, `src/api/idp.rs`, `src/api/response_acs.rs`, `src/artifact.rs`, `src/browser/outbound.rs`, `src/binding/redirect.rs`, `src/idp.rs`, `src/api/options.rs`, `src/metadata/generate.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Store the `Response` while its artifact is outstanding | Mandatory | Bindings §3.6.2, Core §3.5.3 | `ArtifactStore`, `IssuedArtifacts::expire_after` |
| Publish at least one `ArtifactResolutionService` in this identity provider's metadata to deliver a response by artifact | Mandatory | Profiles §4.1.6 | `IdpConfigBuilder::artifact_resolution_service` |
| Put the URL-encoded artifact in a `SAMLart` query parameter, and a present `RelayState`, URL-encoded, in a `RelayState` query parameter | Mandatory | Bindings §3.6.3.2 | `ArtifactDelivery::redirect` |
| Put the artifact in a `SAMLart` field, and a present `RelayState` in a `RelayState` field, of one form whose action is the assertion consumer | Mandatory | Bindings §3.6.3.3 | `ArtifactDelivery::post_form` |
| Send a `RelayState` the identity provider chooses when the request carried none, a refused request included, or with an unsolicited response | Optional | Bindings §3.4.3, §3.5.3, §3.6.3.1, CS-01 §2.3 | `RespondSso::relay_state` |
| Honor a requested binding and assertion consumer when possible, and verify that the consumer belongs to the service provider | Mandatory | Profiles §4.1.3.5, §4.1.4.1 | Always |
| Deliver an unsolicited artifact to the default HTTP-Artifact assertion consumer | Recommended | Profiles §4.1.5 | Always |
| Sign the assertions or the `Response` | Optional | Profiles §4.1.3.5, E93 | Always |
| Sign the `Response` when an `EncryptedAssertion` uses a CBC algorithm | Recommended | Profiles §4.1.3.5, E93 | Always |
| Support error delivery by artifact when the user agent remains available and an acceptable response location exists | Recommended | Profiles §4.1.3.5, E85 | `SsoOutcome::Failure`, `respond_sso_refusal_artifact` |

[Browser bindings](browser-bindings.md#sending-a-relaystate) covers
`Outbound::headers` and `RelayState`. The identity provider echoes a received
value, limits a new value to 80 bytes, and rejects values a form cannot
preserve. [SSO generation](web-browser-sso-generation.md#identity-provider-response)
explains why error responses omit assertions and why `SsoOutcome::Failure`
cannot have a top-level `Success` status.

<a id="service-provider-receipt"></a>

### Service provider: `DeliveredArtifact`, `finish_sso`, `accept_unsolicited_sso`

Code: `src/browser/artifact.rs`, `src/api/sp.rs`, `src/api/peer.rs`, `src/flow.rs`, `src/assertion_acceptance.rs`, `src/browser/endpoints.rs`, `src/metadata/generate.rs`

These rows cover `finish_sso`, `finish_sso_with_outstanding_logout`,
`accept_unsolicited_sso`, and `accept_unsolicited_sso_with_outstanding_logout`
with `Inbound::artifact`.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Accept the artifact from an HTTP GET query and from an HTTP POST form | Mandatory | Bindings §3.6.3 | `DeliveredArtifact::from_query`, `DeliveredArtifact::from_form` |
| Publish an assertion consumer with the HTTP-Artifact binding | Recommended | Bindings §3.6.7, E2 | `AcsEndpoint::artifact` |
| Accept only a dereferenced `samlp:Response` as the Web SSO message | Mandatory | Profiles §4.1.3.5, Core §3.5.3 | Always |
| Compare a present `Destination` and the bearer `Recipient`, after XML whitespace collapse, with the assertion consumer the artifact was delivered to | Mandatory | Core §3.2.2, Profiles §4.1.4.3, E26, XML Schema Part 2 §4.3.6 | `SamlValidationContext::with_recipient_endpoint` |
| Allow `Destination` to be omitted from a signed `Response` | Optional | Core §3.2.2, Bindings §3.6.5.2, E59 | Always |
| Accept an IdP-supplied `RelayState` on an unsolicited artifact response or when the request carried none | Optional | Bindings §3.6.3.1, Profiles §4.1.5 | Always |
| Allow the service provider to refuse unsolicited responses | Recommended | Profiles §4.1.5, E90 | Do not call `accept_unsolicited_sso` |

E59 leaves the resolved message's `Destination` unspecified. For the Core
§3.2.2 check, the service provider compares any `Destination` with the
assertion consumer URL that received the artifact.

`DeliveredArtifact` decodes `SAMLart` by the shared
[base64 rules](browser-bindings.md#base64), and
[browser bindings](browser-bindings.md) keeps the receiver rules that read
only the `SAMLart` and `RelayState` fields. Signature verification, the bearer
`NotOnOrAfter`, `InResponseTo`, audience, conditions, and clock skew follow
the HTTP-POST rows of [SSO acceptance](web-browser-sso-acceptance.md). A
status other than `Success` establishes no session, under the shared
[status code rules](web-browser-sso-acceptance.md#status-codes).

## Library policies

### Identity provider: `respond_sso_artifact`, `respond_sso_refusal_artifact`, `initiate_sso_artifact`

Code: `src/artifact.rs`, `src/api/artifact.rs`, `src/api/idp.rs`, `src/api/response_acs.rs`, `src/idp.rs`, `src/idp/login_response.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject a delivery whose index does not name a SOAP `ArtifactResolutionService` in the local metadata, and store nothing | SOAP is the only synchronous resolution binding the crate implements, so an artifact for another endpoint could not be resolved. | Bindings §3.6.4 | Always |
| Reject an explicit `RespondSso::relay_state` whenever the request supplied a `RelayState` | The response must carry the received value exactly, so the crate copies it, and refusing every explicit value reports the misuse even when a test request carries the same value. | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Always |
| Require the selected consumer to appear in the service provider metadata | The identity provider uses the service provider metadata to establish endpoint ownership. | Profiles §4.1.3.5, §4.1.4.1 | Always |
| Sign the `Response`. For `Success`, also sign each assertion when the SP metadata sets `WantAssertionsSigned` | The response signature authenticates the status, `InResponseTo`, and `Destination`. The SP gets the assertion signatures it requests. | Profiles §4.1.3.5, §4.1.6, E93 | Always |
| Write the assertion consumer URL in `Destination` | E59 leaves the value unspecified for the dereferenced message, and the URL the artifact was delivered to is the one a receiver that compares a present `Destination` can match. | Core §3.2.2, Bindings §3.6.5.2, E59 | Always |

[Browser bindings](browser-bindings.md) keeps the policies that
[refuse a form `RelayState`](browser-bindings.md#sending-relaystate-policies)
with a CR or LF outside a CRLF pair,
[return a received `RelayState`](browser-bindings.md#returning-relaystate-policies)
over 80 bytes unchanged, and keep the
[endpoint's own query parameters](browser-bindings.md#redirect-endpoint-query-policies)
before `SAMLart`.

### Service provider: `DeliveredArtifact`, `finish_sso`, `accept_unsolicited_sso`

Code: `src/browser/artifact.rs`, `src/binding/parameters.rs`, `src/artifact.rs`, `src/api/sp.rs`, `src/api/peer.rs`, `src/sp.rs`, `src/flow/error_response.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require exactly one `SAMLart` | With two `SAMLart` values, saml-rs and the caller's framework could read different artifacts. | Bindings §3.6.3 | Always |
| Accept only an artifact of the SAML V2.0 type `0x0004` | The resolver checks the selected identity provider against the `SourceID` of that type, and E4 already excludes the formats of earlier SAML versions. | Bindings §3.6.4, §3.6.4.2, E4 | Always |
| In `finish_sso`, compare the `RelayState` with the pending login when the SP sent one | Nothing protects the pairing of an artifact and its `RelayState`. | Bindings §3.6.5.2 | Always |
| Accept only the message that the accepted IdP returned for the delivered artifact | `Inbound::artifact` pairs two caller values, and a mismatched pair would accept a message for another artifact or identity provider. | Profiles §4.1.3.5 | Always |
| Require an XML signature on the `Response` or on each assertion of a `Success` response | `SsoSession` takes the subject, conditions, and attributes only from XML verified against the IdP signing key. | Profiles §4.1.3.5, §4.1.4.4, E93, `StatusResponseType`, `AssertionType` | Always |
| Without a recipient endpoint, expect the assertion consumer of the pending request in `finish_sso`, and the default HTTP-Artifact assertion consumer in `accept_unsolicited_sso` | Without a supplied URL, the library is not told which URL received the artifact. | Profiles §4.1.4.3 | `SamlValidationContext::with_recipient_endpoint` |
| Expose a login error diagnostic only if an XML signature covers the inner `Response` and its issuer, recipient, and correlation checks pass | Evidence for the resolution exchange alone cannot authorize disclosure of login diagnostics. | Core §3.2.2.3, Bindings §3.6.4, Profiles §4.1.4.4 | Always |

[Browser bindings](browser-bindings.md) keeps the policies that
[reject a second `RelayState` and a received `RelayState` over 4096 bytes](browser-bindings.md#received-value-policies),
and [a query `SAMLart` or `RelayState` that is not UTF-8](browser-bindings.md#received-query-policies).
[Metadata and replay](metadata-and-replay.md#sso-replay-deadlines) keeps the
policy that stores the bearer assertion `ID` of an artifact response only when
the caller passes a replay cache.

<a id="outside-this-flow"></a>

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| Service provider: designate a default location for the browser after `accept_unsolicited_sso` or `accept_unsolicited_sso_with_outstanding_logout` succeeds with `Inbound::artifact` | Recommended | Profiles §4.1.5 |
| Protect the transmission of the artifact to and from the user agent with TLS | Recommended | Bindings §3.6.5.2, Profiles §4.1.3.5 |

[SSO acceptance](web-browser-sso-acceptance.md#application-duties) covers
session duties after sign-in. For delivery, [browser bindings](browser-bindings.md#application-duties)
covers HTTP 302 or 303 redirects to `Outbound::redirect_url`, the use of
`PostForm::to_html_document` or an equivalent XHTML form, and why SAML
failures use no HTTP error status. It also covers safe URL schemes for
`RelayState`, integrity checks on values the application sets, and the
extra check before associating sensitive state with a value.

## Request artifacts

Code: `src/api/request_artifact.rs`, `src/api/request_artifact/store.rs`, `src/artifact.rs`, `src/artifact/resolution.rs`, `src/api/idp.rs`

Use this optional binding when the browser should carry a handle instead
of the request XML. The SP must accept a SOAP callback from the IdP.
[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2SessionInitiator.cpp#L214-L225)
puts Artifact last unless `outgoingBindings` overrides the order.
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/saml2/binding/impl/SAML2ArtifactEncoder.cpp#L164-L215)
stores the message for the recipient.
[Shibboleth IdP 5.3.0](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/flows/saml/saml2/sso-artifact-beans.xml#L24-L39)
uses OpenSAML's SOAP decoder with the SP role.
The [live Shibboleth check](https://github.com/salasebas/saml-rs/blob/main/examples/axum-sp/shibboleth/README.md#request-artifacts)
covers both browser deliveries and the non-default SOAP endpoint.

1. Publish `SsoEndpoint::artifact` at the IdP and an indexed SOAP service
   with `SpConfigBuilder::artifact_resolution_service` (Profiles §4.1.6, E2).
2. Call `start_sso_artifact` with `StartSso::artifact` and the SP's index.
   Save the pending request. Send the redirect or form with its cache headers.
   With `IssuedRequestArtifacts::expire_after`, route each index
   to its issuing process and serialize access to its store.
   For replicas behind one URL, use `IssuedRequestArtifacts::with_store`
   on each replica. Key requests by the issuing SP and the full artifact,
   separately from responses. Keep the lifetime short in both cases.
3. Read `DeliveredArtifact` at the IdP. Match its source against exactly one
   trusted `SpDescriptor::artifact_source_id`. Call `resolve_request_artifact`.
   POST its request to the selected endpoint. Authenticate the selected SP
   and the intended IdP, protect integrity and confidentiality, and attest
   only what the connection provides.
4. At the SP, call `answer_artifact_resolve` with the authenticated IdP and
   actual URL. Send the [SOAP reply](artifact-resolution.md#application-duties).
   Only the intended IdP can obtain the XML, once (Core §3.5.3).
5. Pass that reply to `RequestArtifactResolution::finish`. The IdP checks
   correlation, issuer, payload type and the usual SSO request rules.
   Pass the result to `respond_sso`. The response binding is independent.
   Protect `RelayState` separately because it travels through the browser.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Check that a present `Destination` identifies the receiving SSO endpoint and reject a mismatch | Mandatory | Core §3.2.1 | `RequestArtifactResolution::finish` |
| Accept an `AuthnRequest` without `Destination` | Optional | Core §3.2.1, Bindings §3.6.5.2, E59 | `RequestArtifactResolution::finish` |

[OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/binding/decoding/impl/HTTPArtifactDecoder.java#L645-L650)
also permits omission.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Use the receiving URL supplied by the caller if published for HTTP-Artifact. Without a URL, require a single published endpoint for that binding | The SOAP callback goes to the SP. It cannot identify which IdP endpoint received the browser request. | Profiles §4.1.3.3, E59 | `SamlValidationContext::with_recipient_endpoint` |
| Require mutual authentication, integrity and confidentiality for request resolution | The SP releases to one IdP and the request can identify a user. The channel authenticates the sender even for unsigned XML. Required XML signatures still apply. | Profiles §4.1.3.3, §5.3, Core §3.5.3 | Always |
| Keep the request available after a wrong presenter and release it only after atomic removal of the unchanged, unexpired entry | The intended IdP can retry on any replica. Concurrent callbacks can receive the XML at most once. | Core §3.5.3, Bindings §3.6.4.2, §3.6.5.2 | `RequestArtifactStore` |
| Require one SOAP endpoint at the supplied index across selected SP roles | Each process may have a separate store. Another endpoint may not hold the request. Check indexes at resolution so unused services do not change metadata import. | Bindings §3.6.4.2, Metadata §2.2.3 | `resolve_request_artifact` |

### Check single use across SP processes

On Unix, run the test from the repository root with `sqlite3` on `PATH`.
The test uses the SQLite shell only for this check.

```sh
cargo test --test artifact_resolution request_artifacts_across_processes -- --ignored
```

The issuing process exits before another SP resolves the first artifact.
Both use the same entity ID and SOAP URL. The IdP checks the original
request ID. To finish login after a restart, save the pending request
snapshot separately, bound to the browser session. Preserve its integrity,
the RelayState association, and replay records across replicas and restarts.

For a fresh artifact, both callbacks reach `consume` before either can
delete the row. Each operation opens a separate connection. SQLite 3.51.0
ran with [serializable isolation](https://sqlite.org/isolation.html),
`read_uncommitted=0`, and a five-second busy timeout. One conditional
`DELETE` compares the issuer, full artifact, IdP, XML, and deadline.
Only the process that confirms one deletion releases the XML (Core §3.5.3).
A stale reader leaves a replacement intact.

If the table is unavailable, the SP returns `Success` without a message.
A later callback can still resolve a live row. The test also simulates
losing the acknowledgement after SQLite commits the deletion. The SP
withholds the request and a retry finds nothing. Never recreate an entry
after an uncertain commit. Start a new login if resolution fails.

SQLite reads the host clock in whole Unix seconds. The test uses a 60-second
lifetime and rejects entries at or after expiry, even during deletion.
Use one authoritative clock and purge expired rows periodically.
The test removes its private directory on exit. Base64 leaves the data
readable. Restrict access to the SP, protect XML and handles against
disclosure and tampering in storage and transit, and omit them from logs.

This check assumes a protected SOAP channel and a local filesystem.
It cannot establish TLS authentication, crash durability, replication
or failover guarantees, or clock agreement between hosts.

## Not supported

- A successful `Response` without an XML signature, protected only by the
  artifact resolution channel. Optional, Profiles §4.1.3.5, §4.1.4.4, E93.
  The identity provider always signs the `Response`. The service provider
  requires a signature on the response or on each assertion to establish a session.
