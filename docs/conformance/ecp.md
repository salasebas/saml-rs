# Enhanced Client/Proxy SSO

The service provider (SP) calls `IdentityProviderPeer::start_paos_login` and
`finish_paos_login` over PAOS. The identity provider (IdP) calls
`ServiceProviderPeer::receive_paos_login` and `respond_paos_login` over SOAP.
A separate enhanced client or proxy (ECP) carries the messages.

[Conformance Table 2](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf)
requires this exchange for both providers and lists the client separately.
The normative sources are
[Profiles §4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf),
[Bindings §§3.2 and 3.3](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf),
[Core §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf),
the [ECP schema](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-ecp-2.0.xsd),
and [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).

The statuses hold on builds with a crypto provider. Without one, the IdP
cannot sign a response and the SP cannot establish a session.

## Support

| Feature | Section | Service provider | Identity provider |
| --- | --- | --- | --- |
| SP-initiated login with an `AuthnRequest` and a `Response` | Profiles §4.2.3 | Supported | Supported |
| Error `Response` for a refused request | Profiles §4.2.3.4, §4.1.4.1 | — | [Partial](#request-refusals) |
| PAOS request and response headers | Profiles §4.2.4.1, §4.2.4.5 | Supported | — |
| PAOS `messageID` correlation | Profiles §4.2.4.1, §4.2.4.5 | Not supported | — |
| ECP request with an issuer, `ProviderName`, `IsPassive`, and `IDPList` | Profiles §4.2.4.2 | Supported | — |
| SP-supplied `RelayState` | Profiles §4.2.4.3, E27 | Supported | — |
| ECP response with an assertion consumer service (ACS) URL | Profiles §4.2.4.4 | — | Supported |
| IdP-supplied `RelayState` on a solicited response | Profiles §4.2.3.6, §4.2.3.7 | Supported | Not supported |
| Unsolicited response | Profiles §4.2.3.7 | Not supported | Not supported |
| Indexed PAOS ACS and SOAP single sign-on service in metadata | Profiles §4.2.6, E20 | Supported | Supported |

## Partial support

### Request refusals

- **Supported:** The IdP can answer a refusal for an expired request, an
  unsupported response binding, or a missing required signature when the
  requested consumer resolves to a trusted PAOS endpoint for the selected SP.
- **Not supported:** As in [browser SSO](web-browser-sso-acceptance.md#error-response-to-a-refused-request),
  a failed signature check leaves no trusted request to answer. The IdP
  also cannot send a SAML response to an unverified consumer.

## Rules

The [SOAP envelope rules](artifact-resolution.md#soap-envelope-rules) apply
to both providers. Profiles §4.2.3 imports the message rules for
[SSO generation](web-browser-sso-generation.md) and
[SSO acceptance](web-browser-sso-acceptance.md).

### Service provider: `start_paos_login`

Code: `src/api/paos/mod.rs`, `src/api/paos/protocol.rs`, `src/sp.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Return HTTP 200 with one SOAP 1.1 envelope and only the `AuthnRequest` in its body | Mandatory | Bindings §3.3.3.1, Profiles §4.2.3.2 | Always |
| Write the ECP service URI and the request's ACS URL as `paos:Request/@service` and `@responseConsumerURL` | Mandatory | Profiles §4.2.4.1, E22, E35 | Always |
| Use an absolute response consumer URL | Recommended | Profiles §4.2.4.1, E35 | Always |
| Identify the SP in `ecp:Request` with a SAML entity issuer | Mandatory | Profiles §4.2.4.2, ECP schema `RequestType` | Always |
| Write the passive flag and identify the selected IdP in the optional list after the issuer | Optional | Profiles §4.2.4.2, Core §3.4.1.3 | Always |
| Include a display name in the ECP request | Optional | Profiles §4.2.4.2 | `provider_name` |
| Include state in an `ecp:RelayState` header | Optional | Profiles §4.2.4.3 | `relay_state` |
| Limit the state the SP sends to 80 bytes | Mandatory | Profiles §4.2.4.3 | Always |
| Address each PAOS and ECP header to `http://schemas.xmlsoap.org/soap/actor/next` with `mustUnderstand="1"` | Mandatory | Profiles §4.2.4.1 to §4.2.4.3 | Always |
| Sign the `AuthnRequest` by default. The opt-out applies only when neither provider's metadata requires signing. | Recommended | Profiles §4.2.5, E93 | `allow_unsigned_authn_request` |
| Send cache controls and no HTTP validator | Recommended | Bindings §3.3.4 | Always |

An absent `IsPassive` means true in the ECP header and false in the protocol
request.
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/saml2/binding/impl/SAML2ECPEncoder.cpp#L182-L187)
writes the false value explicitly.
[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2SessionInitiator.cpp#L268-L280)
selects a PAOS consumer by URL.

### Identity provider: `receive_paos_login`, `respond_paos_login`

Code: `src/api/paos/idp.rs`, `src/api/idp/request.rs`, `src/model/authn.rs`, `src/api/paos/acs.rs`, `src/api/paos/protocol.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Process one SOAP body request under the browser SSO request rules, including signature verification and the ACS check | Mandatory | Profiles §4.2.3.4, §4.1.4.1, Core §3.4.1 | Always |
| Compare a present `Destination` with the local SOAP endpoint | Mandatory | Core §3.2.1 | Always |
| Check the requested ACS by URL or index against the selected SP's PAOS endpoints. An index excludes both a URL and `ProtocolBinding`. | Mandatory | Core §3.4.1, Profiles §4.1.4.1, §4.2.3.4 | Always |
| Answer a refused request with an error status and no assertions | Mandatory | Profiles §4.1.4.1, §4.1.4.2, §4.2.3.4, Bindings §3.2.3.3 | `respond_paos_login_refusal` |
| Return one SAML `Response` in the SOAP body for the SP, with a SAML error status when authentication fails | Mandatory | Profiles §4.2.3.4 to §4.2.3.6, §4.1.4.2, Bindings §3.2.3.3 | Always |
| Set `AssertionConsumerServiceURL` on the empty `ecp:Response` header for the next actor with `mustUnderstand="1"` | Mandatory | Profiles §4.2.4.4, ECP schema `ResponseType` | Always |
| Sign the response or all enclosed assertions | Mandatory | Profiles §4.2.5, E93 | Always |
| Sign the response when an assertion uses CBC encryption | Recommended | Profiles §4.2.5, E93 | Always |

[Shibboleth IdP 5.3.0](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/flows/saml/saml2/sso-ecp-beans.xml#L41)
registers the ECP response handler from
[OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/binding/impl/AddECPResponseHeaderHandler.java#L57-L70).
The handler uses the outbound endpoint URL.
[Keycloak 26.8.2](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/protocol/saml/profile/ecp/SamlEcpProfileService.java#L165-L170)
uses the selected redirect URI.

### Service provider: `finish_paos_login`

Code: `src/api/paos/mod.rs`, `src/api/paos/protocol.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Accept a single SAML `Response` in the SOAP body and process the PAOS response and ECP relay headers | Mandatory | Bindings §3.3.3.2, Profiles §4.2.3.7, §4.2.4.5 | Always |
| Check signatures, assertion validity, bearer recipient, expiry, and request correlation as for HTTP-POST | Mandatory | Profiles §4.2.3.8, §4.1.4.3, §4.1.4.5, E93 | Always |
| Record the bearer assertion ID against replay through its validity window | Mandatory | Profiles §4.2.3.8, §4.1.4.5 | Always |

[Metadata and replay](metadata-and-replay.md) covers peer trust and replay
storage.
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/saml2/binding/impl/SAML2ECPDecoder.cpp#L124-L142)
and [PySAML2 7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/ecp.py#L131-L144)
read the relay header separately from the SAML response.

### Provider metadata

Code: `src/metadata/generate.rs`, `src/config/provider.rs`, `src/config/paos.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| List an indexed `AssertionConsumerService` with the PAOS binding | Optional | Profiles §4.2.6, E20 | `SpConfigBuilder::paos_acs` |
| List a `SingleSignOnService` with the SOAP binding | Optional | Profiles §4.2.6, E20 | `IdpConfigBuilder::soap_sso` |

## Library policies

Code: `src/api/paos/mod.rs`, `src/api/paos/acs.rs`, `src/api/paos/protocol.rs`, `src/api/paos/idp.rs`, `src/soap.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Check the client's `Accept` and `PAOS` fields. A PAOS media range with zero weight does not count. | A browser might not understand a PAOS envelope. | Bindings §3.3.3, Profiles §4.2.3.1, E21, E54, [RFC 9110 §12.4.2](https://www.rfc-editor.org/rfc/rfc9110#section-12.4.2) | `check_paos_client_headers` |
| Also recognize the version and service in matching single quotes | Clients may use the original example from before E54. | Profiles §4.2.3.1, E54 | `check_paos_client_headers` |
| Refuse `xml:*` attributes on the SOAP envelope or body | Extracting the SAML element would lose inherited XML context. | XML 1.0 §2.10, §2.12 | Always |
| Require an explicit PAOS ACS in the SP's metadata | A browser endpoint must not become a PAOS consumer by default. | Profiles §4.2.6, E20 | Always |
| Bind each exchange to a selected peer | A message cannot select its own trust keys. | Profiles §4.2.3.3, §4.2.3.4 | Always |
| Require a signed response to carry `Destination` matching the pending PAOS ACS | The SP applies the POST endpoint check to prevent delivery at another consumer. | Profiles §4.2.3.8, §4.2.5, Bindings §3.5.5.2, E93 | Always |
| Record accepted, signed requests in the configured replay cache | An unsigned request ID cannot establish that the SP sent the request. | Core §3.2.1 | `SamlValidationContext` |
| Reject relay state at the IdP | Only the SP and the client participate in the return of SP state. | Profiles §4.2.3.4 | Always |
| Require an exact echo when the SP sent a relay value | The signature on the SAML body does not cover the SOAP headers. | Profiles §4.2.3.7, §4.2.4.3 | Always |
| When the SP sent no state, accept a relay value up to 4,096 bytes (`MAX_RECEIVED_RELAY_STATE_BYTES`) | The receive limit bounds storage while allowing peers that exceed the sender's 80-byte limit. | Profiles §4.2.4.3 | Always |
| Reject duplicate relay or PAOS response headers and any `refToMessageID` | Duplicate headers make correlation ambiguous, and the SP sends no PAOS message ID. | Profiles §4.2.4.3, §4.2.4.5 | Always |

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| Select trusted peers and supply the actual local SOAP URL to `receive_paos_login`. At a shared ACS, supply the receiving URL with `SamlValidationContext::with_recipient_endpoint`. | Mandatory | Core §3.2.1, §3.2.2, Profiles §4.1.4.3 |
| Bind the pending request to the client session. Give `finish_paos_login` a replay cache shared by all SP replicas through the bearer validity window. | Mandatory | Profiles §4.2.3.8, §4.1.4.3, §4.1.4.5 |
| Send the status, headers, and envelope from `PaosHttpResponse`. Return HTTP 500 with `SoapFault::new` for SOAP processing failures and HTTP 200 with a SAML error status for SAML failures. | Mandatory | Bindings §3.2.3.3, §3.3.5.1 |
| Return HTTP 403 if the IdP refuses the exchange itself. | Recommended | Bindings §3.2.3.3 |
| Establish the principal's identity or return an error. Authenticate afresh for `ForceAuthn`, respect `IsPassive`, and meet the requested authentication context. | Mandatory | Profiles §4.2.3.5, §4.2.4.2, Core §3.4.1 |
| Check `PaosRequest::authentication` and treat unauthenticated request content as advisory. | Mandatory | Profiles §4.2.3.4, §4.1.4.1 |
| Bind any intermediate HTTP exchanges securely to the original request. | Mandatory | Profiles §4.2.5 |
| Authenticate the SP to the client and the client to the IdP. Protect the headers on every hop and use SOAP message security where transport protection falls short. | Recommended | Profiles §4.2.5, Bindings §3.3.5, E31 |
| Protect the relay value independently of transport. Sanitize derived URLs, restrict schemes to HTTP or HTTPS, and encode output. | Recommended | Profiles §4.2.4.3, §4.2.5, E90 |
| Publish the PAOS ACS and SOAP single sign-on service in metadata. | Recommended | Bindings §3.3.5.2, §3.2.3.4, Profiles §4.2.6, E20 |

## Local transport test

Run `uv run interop/paos.py --tls` with OpenSSL 3 or later.
One loopback host runs both providers. The requests-ecp 0.3.2 client
checks the server certificate on all three TLS 1.3 requests.
The host authenticates its one user at the IdP SOAP endpoint with
preemptive HTTP Basic in one login and a client certificate in another.
The test checks rejection of an untrusted server, a wrong password,
and a missing client certificate.

The host owns TLS, credential verification, and account selection.
A [separate provider test](../../interop/README.md#provider-soap-and-uri)
covers other SOAP exchanges and the URI binding. TLS 1.3 does not establish support for the
transport versions or minimum suites in Conformance §§3.5 and 5, E50.

## Not supported

- The client role is separate under Conformance Table 2. The client must accept
  `application/vnd.paos+xml` and send the double-quoted version and service in
  `PAOS: ver="urn:liberty:paos:2003-08"; "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"`
  (Bindings §3.3.3, Profiles §4.2.3.1, E21, E54). The client selects
  the IdP and removes the SP's PAOS and ECP headers before forwarding the
  request over SOAP (Profiles §4.2.3.3 and §4.2.3.4, E18).
  It must compare the two consumer URLs. On mismatch, it must send the SP a
  SOAP fault and withhold the SAML response (Profiles §4.2.4.4).
- The SP omits the optional PAOS `messageID` and uses SAML `InResponseTo`.
  A client that receives a `messageID` must return it as `refToMessageID`
  (Profiles §4.2.4.5).
- The IdP emits no relay state. Neither provider initiates or accepts
  unsolicited PAOS login. The client
  removes the IdP's ECP response header and must echo any relay header to
  the SP in step 7. The SP's value takes precedence over the IdP's
  (Profiles §4.2.3.7, §4.2.4.3, E27).
