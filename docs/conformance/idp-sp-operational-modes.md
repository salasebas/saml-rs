# IdP and SP operational modes

The crate claims no SAML operational mode on any build or under any
runtime policy. This is an implementation assessment. It makes no claim
of third-party certification. The matrix compares
`IdentityProvider` and `ServiceProvider` with the requirements for IdP,
IdP Lite, SP, and SP Lite. [What blocks each mode](#what-blocks-each-mode)
lists the gaps.

Normative text is
[Conformance Requirements](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf)
§§2 to 5, as corrected by
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/).
E11 relabels the four name identifier management rows of Table 2. E25 adds
the Metadata Structures and Metadata Interoperation rows to Tables 2 and 4,
with §3.6 and §3.7, and E29 adds the Request for Assertion by Identifier and
SAML URI Binding rows to Table 2. E42 sets to N/A the cells of an authority
for another authority's query, and E50 makes the §4 and §5 algorithms a
minimal set.

Conformance §2 catalogs possible implementations. Section 3.1 defines
each mode as a role a software component can play. Section 3.2 gives
the requirements for that role. The specification gives no exemption
for a build flag or runtime policy. This assessment therefore counts
only capabilities available together in one configuration.

To claim a mode, an implementation must support every feature marked
`MUST` and omit every feature marked `MUST NOT` in that column
(Conformance §1, §3.2). Sections 3.3 to 5 add requirements for the relevant
modes. The Record column links to the rules behind each status.
[Standards conformance](https://github.com/salasebas/saml-rs/blob/main/docs/standards-conformance.md#operational-mode-cells)
explains how to combine those rules.

The statuses hold on builds with a crypto provider. A build without one
signs, verifies, encrypts, and decrypts nothing, so its identity provider
issues no SSO `Response` and neither role completes a logout. The build
paragraph of each flow record says which of its exchanges still run.

## Modes

Conformance §3.1 lists the modes. Table 2 gives the features of IdP, IdP
Lite, SP, SP Lite, and ECP, Table 3 adds two features to IdP and SP, and
Table 4 gives those of the SAML authorities and the requester.

| Mode | Table | Role in saml-rs | Required features not fully supported |
| --- | --- | --- | --- |
| IdP | 2 | `IdentityProvider` | [0 of 14](#idp) required cells. [Algorithm and policy limits](#all-four-modes) apply |
| IdP Lite | 2 | `IdentityProvider` | [0 of 8](#idp-lite) required cells. IdP limits and 4 `MUST NOT` features apply |
| SP | 2 | `ServiceProvider` | [0 of 11](#sp) required cells. [Algorithm and policy limits](#all-four-modes) apply |
| SP Lite | 2 | `ServiceProvider` | [0 of 7](#sp-lite) required cells. SP limits and 4 `MUST NOT` features apply |
| IdP Extended | 3 | [Name identifier mapping](name-id-mapping.md) | [2 of 2](#extended-idp-and-sp) in Table 3, with each gap of IdP |
| SP Extended | 3 | [Name identifier mapping](name-id-mapping.md) | [2 of 2](#extended-idp-and-sp) in Table 3, with each gap of SP |
| ECP | 2 | Not implemented | [1 of 1](#exchanges-not-implemented): Enhanced Client/Proxy SSO |
| SAML Authentication Authority | 4 | Not implemented | [3 of 3](#saml-authorities-and-requester) |
| SAML Attribute Authority | 4 | Not implemented | 3 of 3 |
| SAML Authorization Decision Authority | 4 | Not implemented | 3 of 3 |
| SAML Requester | 4 | [AttributeQuery for one or more explicit URI names](attribute-query.md) and [assertion retrieval by URI](assertion-uri.md) | No cell is `MUST`. Two of five requests have partial support |

<a id="metadata"></a>

## Feature matrix

The four level columns follow Table 2 with corrections E11, E25, and E29.
The omitted ECP column requires only Enhanced Client/Proxy SSO.

| Feature | IdP | IdP Lite | SP | SP Lite | Identity provider | Service provider | Record |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Web SSO, `<AuthnRequest>`, HTTP redirect | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [SSO generation](web-browser-sso-generation.md#authnrequest), [SSO acceptance](web-browser-sso-acceptance.md#identity-provider-authnrequest) |
| Web SSO, `<Response>`, HTTP POST | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [SSO generation](web-browser-sso-generation.md#response), [SSO acceptance](web-browser-sso-acceptance.md#service-provider-delivery-and-signatures) |
| Web SSO, `<Response>`, HTTP artifact | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [HTTP-Artifact response](web-browser-sso-artifact.md#support), [SSO acceptance](web-browser-sso-acceptance.md#service-provider-delivery-and-signatures) |
| Artifact Resolution, SOAP | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [Artifact resolution](artifact-resolution.md#artifact-exchange) |
| Enhanced Client/Proxy SSO, PAOS | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [Enhanced Client/Proxy SSO](ecp.md) |
| Name Identifier Management (IdP-Initiated), HTTP Redirect | `MUST` | `MUST NOT` | `MUST` | `MUST NOT` | Supported | Supported | [Name identifier management](name-id-management.md#messages-and-bindings) |
| Name Identifier Management (IdP-Initiated), SOAP | `MUST` | `MUST NOT` | `OPTIONAL` | `MUST NOT` | Supported | Not supported | [Name identifier management](name-id-management.md#messages-and-bindings) |
| Name Identifier Management (SP-Initiated), HTTP Redirect | `MUST` | `MUST NOT` | `MUST` | `MUST NOT` | Supported | Supported | [Name identifier management](name-id-management.md#requests) |
| Name Identifier Management (SP-Initiated), SOAP | `MUST` | `MUST NOT` | `OPTIONAL` | `MUST NOT` | Supported | Not supported | [Name identifier management](name-id-management.md#messages-and-bindings) |
| Single Logout (IdP-initiated), HTTP redirect | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [Single Logout](single-logout.md#messages-and-bindings) |
| Single Logout (IdP-initiated), SOAP | `MUST` | `OPTIONAL` | `MUST` | `OPTIONAL` | Supported | Supported | [Single Logout](single-logout.md#messages-and-bindings) |
| Single Logout (SP-initiated), HTTP redirect | `MUST` | `MUST` | `MUST` | `MUST` | Supported | Supported | [Single Logout](single-logout.md#logout-requests) |
| Single Logout (SP-initiated), SOAP | `MUST` | `OPTIONAL` | `MUST` | `OPTIONAL` | Supported | Supported | [Single Logout](single-logout.md#logout-requests) |
| Identity Provider Discovery (cookie) | `MUST` | `MUST` | `OPTIONAL` | `OPTIONAL` | Supported | Supported | [Identity Provider Discovery](identity-provider-discovery.md#common-domain-cookie) |
| Metadata Structures | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | Partial | Partial | [Metadata documents](metadata-and-replay.md#metadata-documents), [not supported](metadata-and-replay.md#not-supported) |
| Metadata Interoperation | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | Not supported | Not supported | [Metadata documents](metadata-and-replay.md#metadata-documents) |
| Request for Assertion by Identifier | `OPTIONAL` | N/A | N/A | N/A | Partial | — | [Assertion retrieval by URI](assertion-uri.md#issued-assertions) |
| SAML URI Binding | `OPTIONAL` | N/A | N/A | N/A | Partial | — | [Assertion retrieval by URI](assertion-uri.md#issued-assertions) |

Table 2 lists the Web SSO `AuthnRequest` on HTTP redirect and the `Response`
on HTTP POST and HTTP artifact. Profiles §4.1.2 forbids
HTTP-Redirect for the `Response`, and `SsoResponseBinding` has no such
variant. The flow records also cover the `AuthnRequest` over HTTP-POST and
HTTP-POST-SimpleSign, the `Response` over HTTP-POST-SimpleSign, and Single
Logout over HTTP-POST and HTTP-POST-SimpleSign.

This assessment covers the mandatory exchanges only. It excludes optional
SOAP logout in Lite, SP cookie discovery, SP SOAP management, and IdP
assertion retrieval by identifier. The [URI responder](assertion-uri.md)
implements only part of that last option.

This assessment elects neither Metadata Structures nor Metadata
Interoperation for any mode. Modes that elect Metadata Structures
(§3.6) must make their metadata available to peers that may depend on it.
When cached metadata expires or becomes invalid, they must use fresh
peer metadata if available and if
policy, the operation, and the exchange permit it. Both roles have
`Partial` support. The crate generates and imports metadata. The application
serves its own document and fetches updates from peers.

## What blocks each mode

Both providers implement the required Table 2 exchanges. The shared
[key lookup limit](#requirements-outside-the-matrix) prevents a claim
even on a build with the full algorithm set. No configuration has
evidence for all the [host duties](#application-duties).

In [Enhanced Client/Proxy SSO](ecp.md) the SP exchanges PAOS messages
with the client. The client forwards the request over the modified SOAP
binding and receives the IdP's SOAP response. The separate ECP column
applies to the client. The [loopback HTTP check](../../interop/paos.py) with
`requests-ecp` 0.3.2 covers PAOS negotiation, content types and a successful
login with both saml-rs providers. The HTTP host simulates login.
The [TLS run](ecp.md#local-transport-test) authenticates the user.
HTTP fault handling remains outside this check.
The [IdP refusal limits](ecp.md#request-refusals)
also apply.

### IdP

- The IdP must accept the client's SOAP request and return the response
  over SOAP. The host authenticates the user and operates the endpoint.
- Under §3.4 the IdP must handle encrypted identifiers where it must
  handle plaintext identifiers. The [integrity policy](web-browser-sso-acceptance.md#identity-provider-requested-subject-1)
  leaves a CBC-encrypted identifier unread in an unauthenticated
  `AuthnRequest`. No runtime setting removes this restriction.

### IdP Lite

- The [IdP](#idp) limits on ECP and encrypted identifiers also apply.
- The four name identifier management features are `MUST NOT`, and the
  identity provider supports all four. Configure no `ManageNameIDService`
  with `IdpConfigBuilder::manage_name_id_service`. Without one, the identity
  provider neither sends nor accepts the protocol, as the
  [library policies](name-id-management.md#library-policies) of name
  identifier management record.
- The [Redirect tests](../../src/tests/name_id_management_redirect/no_service.rs)
  check that the same IdP omits the service from metadata and refuses
  both initiation and receipt. The [SOAP tests](../../tests/name_id_management.rs)
  check both directions and metadata omission separately.

### SP

The SP must offer PAOS and accept the response at its configured
PAOS assertion consumer service. The browser endpoint alone does
not enable this exchange.

### SP Lite

- The [SP](#sp) requirement for PAOS also applies.
- All four name identifier management features are `MUST NOT`. The SP
  supports both HTTP-Redirect exchanges and neither SOAP exchange.
  Leave `ManageNameIDService` unset, including the variant with a
  separate response location.
- The [Redirect tests](../../src/tests/name_id_management_redirect/no_service.rs)
  check that the same SP omits the service from metadata and refuses
  both initiation and receipt. These tests establish the exclusions
  for each provider. They do not exercise all required Lite exchanges
  in either configuration.

### All four modes

The [algorithm requirements](#requirements-outside-the-matrix) apply to
each role. A provider build can lack required algorithms even when the
message and binding have full support.

- SHA-1 digest, HMAC-SHA1, and RSAwithSHA1, §4.1: `crypto-fips` lacks all
  three, and `crypto-aws-lc` verifies RSAwithSHA1 but does not sign with it.
- RSAwithSHA1 and DSAwithSHA1 as the `SigAlg`, Bindings §3.4.4.1, for each
  HTTP redirect feature of Table 2: only RustCrypto with
  `crypto-legacy-algorithms` signs and verifies both.
- Triple DES, RSA-v1.5, and RSA-OAEP, §4.2: RustCrypto without
  `crypto-legacy-algorithms` lacks Triple DES and RSA-v1.5, `crypto-aws-lc`
  lacks Triple DES and needs `crypto-legacy-algorithms` for RSA-v1.5, and
  `crypto-fips` lacks Triple DES, RSA-v1.5, and RSA-OAEP-MGF1P with SHA-1.

Only `crypto-rustcrypto` with `crypto-legacy-algorithms` implements the
full algorithm set. The default `crypto-bergshamra` build enables both,
`crypto-post-quantum`, and `crypto-pkcs11`. The assessed lockfile selects
`bergshamra` 0.12.3, `kryptering` 0.8.3, and `uppsala` 0.12.3. The
[algorithm tests](../../tests/conformance_algorithms.rs) exercise
signature verification and encryption separately from transport.

| Runtime policy on that build | Effect on the minimum set |
| --- | --- |
| Default policies | `Rsa15KeyTransportPolicy::Reject` prevents RSA-v1.5 decryption. |
| `XmlSignatureProfile::StrictRsaSha2` | Rejects both mandatory SHA-1 Redirect methods and SHA-1 XML signatures. |
| `CbcDecryptionPolicy::Reject` | Rejects mandatory Triple DES and AES CBC decryption. |
| `XmlSignatureProfile::ExcludeWeakAlgorithms` or `AllowWeakAlgorithms`, with `Rsa15KeyTransportPolicy::AllowDecryption` and `CbcDecryptionPolicy::AllowDecryption` | Permits the required methods. The IdP integrity restriction still applies. |

The [encryption policies](xml-security-algorithms.md#library-policies)
explain the risks of legacy decryption. No test establishes every required
exchange and [transport obligation](#application-duties) together under
the configuration in the last row.

<a id="saml-defined-identifiers"></a>
<a id="encrypted-elements"></a>
<a id="xml-signature-and-xml-encryption-algorithms"></a>

## Requirements outside the matrix

Conformance §§3.3, 3.4, and 4 apply to each relevant mode, and Bindings
§3.4.4.1 to each HTTP redirect feature. E50 lets an implementation use
algorithms beyond the §4 set.

| Requirement | Level | Section | Identity provider | Service provider | Record |
| --- | --- | --- | --- | --- | --- |
| Create and process every attribute name format of Core §8.2 | `MUST` | Conformance §3.3 | Supported | Supported | [Attributes](identifiers.md#attributes) |
| Create and process every name identifier format of Core §8.3 | `MUST` | Conformance §3.3 | Supported | Supported | [Name identifiers](identifiers.md#name-identifiers) |
| The processing rules of persistent and transient identifiers, Core §8.3.7 and §8.3.8 | `MUST` | Conformance §3.3 | Supported | Supported | [Name identifier formats](identifiers.md#name-identifier-formats), [duties](identifiers.md#application-duties) |
| `EncryptedAssertion` in a `Response`, and `EncryptedID` and `EncryptedAttribute` in its assertions | `MUST` | Conformance §3.4 | Supported | Supported | [SSO generation](web-browser-sso-generation.md#response), [SSO acceptance](web-browser-sso-acceptance.md#service-provider-assertions-and-statements) |
| `EncryptedID` in the requested `Subject` of an `AuthnRequest` | `MUST` | Conformance §3.4 | Supported | — | [SSO acceptance](web-browser-sso-acceptance.md#identity-provider-authnrequest), [CBC integrity restriction for unauthenticated requests](web-browser-sso-acceptance.md#identity-provider-requested-subject-1) |
| `EncryptedID` in a `LogoutRequest` | `MUST` | Conformance §3.4 | Supported | Supported | [Logout requests](single-logout.md#logout-requests) |
| `EncryptedID` in a `ManageNameIDRequest` for full IdP and SP | `MUST` | Conformance §3.4 | Supported | Supported | [Requests](name-id-management.md#requests) |
| `NewEncryptedID` in a `ManageNameIDRequest` | `OPTIONAL` | Core §3.6.3, E12, E55 | Supported | Supported | [Requests](name-id-management.md#requests) |
| Resolve a same-document `ds:RetrievalMethod` for an `EncryptedKey` | `MUST` | XML Encryption 1.0 §3.5, E43 | Partial | Partial | [Key lookup limit](xml-security-algorithms.md#not-implemented-in-the-decrypter) |
| SHA-1 digest, HMAC-SHA1, and RSAwithSHA1 | `MUST` | Conformance §4.1 | Partial | Partial | [Signature algorithms by build](xml-security-algorithms.md#signature-algorithms-by-build) |
| Canonical XML 1.0 without comments, and the enveloped-signature transform | `MUST` | Conformance §4.1 | Supported | Supported | [XML Signature](xml-security-algorithms.md#xml-signature) |
| DSAwithSHA1 | `RECOMMENDED` | Conformance §4.1 | Partial | Partial | [Signature algorithms by build](xml-security-algorithms.md#signature-algorithms-by-build) |
| RSAwithSHA1 and DSAwithSHA1 as the HTTP-Redirect `SigAlg` | `MUST` | Bindings §3.4.4.1 | Partial | Partial | [Signature algorithms by build](xml-security-algorithms.md#signature-algorithms-by-build) |
| AES-128 and AES-256 | `MUST` | Conformance §4.2 | Supported | Supported | [XML Encryption](xml-security-algorithms.md#xml-encryption) |
| Triple DES, RSA-v1.5, and RSA-OAEP | `MUST` | Conformance §4.2 | Partial | Partial | [Encryption algorithms by provider](xml-security-algorithms.md#encryption-algorithms-by-provider) |

Both roles can resolve a key inside the encrypted element. During login,
the SP can also [share a key within one authenticated assertion](xml-security-algorithms.md#keys-shared-within-an-assertion)
for an `EncryptedID` or `EncryptedAttribute`. The SP cannot
follow a reference outside that assertion, even when the response is
signed. Other decryption paths still require the key inside the encrypted
element. These limits apply on every build with a crypto provider.

- The SP decrypts `EncryptedAssertion`, `EncryptedID`, and
  `EncryptedAttribute` in login responses.
- The IdP decrypts `EncryptedID` in the requested subject.
- Both decrypt `EncryptedID` in logout requests and, outside Lite,
  in management requests. The same limit applies to the optional
  `NewEncryptedID`.

The crate handles every Core §8.2 and §8.3 identifier natively, and
`AttributeNameFormat::Custom` and `NameIdFormat::Custom` carry any other URI.
The [host](identifiers.md#application-duties) must prevent reassignment
of persistent identifiers and protect them in logs and disclosures.
The IdP must generate transient identifiers under Core §1.3.4.

Conformance §3.4 requires the encrypted form only where a mode must process
or generate the plaintext form. The SP can request a
[plaintext `NameID`](web-browser-sso-generation.md#name-identifier-policy)
with `StartSso::require_subject`. The requested `Subject` is optional
(Core §3.4.1), so the SP need not generate an `EncryptedID` there.

The crate neither reads nor writes the identifier in a `SubjectConfirmation`
(Core §2.4.1.1) or an assertion in `Advice` or `Evidence`. Section 3.4 adds
no requirements for those elements or for unimplemented exchanges such as
authentication and authorization decision queries and SOAP requests for
assertions by identifier. The optional [URI responder](assertion-uri.md)
returns only a plaintext assertion.

<a id="soap-and-uri-security-models"></a>
<a id="tls"></a>

## Application duties

The crate builds and reads messages and opens no connection. The host
implements HTTP authentication, certificate validation, and cipher
negotiation. A `SoapChannel` records protection the host attests.
It cannot establish which authentication method or cipher the host used.

- [Artifact resolution](artifact-resolution.md#application-duties)
  requires confidentiality for Web SSO. Without mutual authentication
  and integrity on the channel, the parties must sign their messages.
- [SOAP logout](single-logout.md) and [IdP SOAP management](name-id-management.md)
  also require signatures unless the channel supplies mutual authentication
  and integrity.
- [ECP](ecp.md#application-duties) leaves transport and client authentication
  to the host. Its SOAP operations take no `SoapChannel`.
- The [attribute requester](attribute-query.md) accepts only
  `SoapChannel::mutually_authenticated_confidential()`. This restriction
  applies to the optional requester exchange outside the provider modes.

The [local provider test](../../interop/README.md#provider-soap-and-uri)
exercises request and response artifacts, both SOAP logout directions,
both IdP SOAP management directions with a test SP, and assertion retrieval
by URI. It checks server identity and authenticates the requesting provider
with HTTP Basic or a client certificate over TLS 1.3. These checks do not
establish support for the historical protocols and suites below or any
operational mode.

The tests `web_sso_without_confidentiality_withholds_the_message` and
`distinguishes_received_faults_from_invalid_replies` check refusals
when the host attests insufficient protection. They do not demonstrate
the historical §3.5 and §5 models below. Keep obsolete protocols and
cipher suites disabled.

| Duty | Level | Section |
| --- | --- | --- |
| Implement four authentication methods for each SOAP exchange and the SAML URI binding: none, HTTP basic authentication with and without SSL 3.0 or TLS 1.0, server authentication over SSL 3.0 or TLS 1.0, and mutual authentication over SSL 3.0 or TLS 1.0. With HTTP basic authentication, the requester sends the `Authorization` header with its first request | Mandatory | Conformance §3.5 |
| Use a server certificate when a SAML authority runs SSL 3.0 or TLS 1.0 | Mandatory | Conformance §3.5 |
| Authenticate each SSL 3.0 or TLS 1.0 server with an X.509 v3 certificate, and establish the server's identity from that certificate at the client | Mandatory | Conformance §5 |
| Implement `TLS_RSA_WITH_3DES_EDE_CBC_SHA` when TLS-capable and `SSL_RSA_WITH_3DES_EDE_CBC_SHA` when SSL-capable. For SOAP and URI, a FIPS deployment implements their FIPS counterparts | Mandatory | Conformance §5.1, §5.2 |
| Use `TLS_RSA_AES_128_CBC_SHA` or its FIPS counterpart for SOAP and URI, or another SSL 3.0 or TLS 1.0 algorithm | Optional | Conformance §5.1, E50 |

## Exchanges not implemented

Each item is an exchange that the crate implements at neither role, unless
the item names one role.

- The enhanced client role in [Enhanced Client/Proxy SSO](ecp.md).
  The ECP column requires the client to mediate the PAOS and SOAP exchange.
- Single Logout over HTTP-Artifact. Optional, Profiles §4.4.3.1, §4.4.3.4,
  and no mode of Table 2 requires it.
- Name identifier management over HTTP-POST and HTTP-Artifact. Optional,
  Profiles §4.5.3.1, and no mode of Table 2 requires them.
- Name identifier management over SOAP at the service provider. `OPTIONAL`
  for SP, `MUST NOT` for SP Lite.
- Metadata publication and resolution at the well-known location, the
  Metadata Interoperation option of §3.7. `OPTIONAL` for every mode but
  ECP, which has N/A.
- Request for Assertion by Identifier over SOAP. `OPTIONAL`
  for IdP (E29) and `MUST` for every SAML authority.
- The features of the IdP Extended, SP Extended, authority, and requester
  modes except the attribute query requester, both URI binding roles, and both
  name identifier mapping roles. The attribute profiles other than Basic are
  also unsupported.

<a id="extended-authority-and-requester-modes"></a>

### Extended IdP and SP

Table 3. A mode of the feature matrix with these two features is IdP
Extended or SP Extended.

| Feature | IdP Extended | SP Extended | Identity provider | Service provider | Record |
| --- | --- | --- | --- | --- | --- |
| Identity Provider proxy (Core §3.4.1.5) | `MUST` | `MUST` | Not supported | Not supported | [SSO generation](web-browser-sso-generation.md#authnrequest), [SSO acceptance](web-browser-sso-acceptance.md#identity-provider-authnrequest) |
| Name identifier mapping, SOAP (Core §3.8, Profiles §7) | `MUST` | `MUST` | Partial | Partial | [Name identifier mapping](name-id-mapping.md) |

### SAML authorities and requester

Table 4 as corrected by E25 and E42. The queries and the assertion request
use the Assertion Query/Request profile (Profiles §6) over SOAP.

| Feature | Authentication Authority | Attribute Authority | Authorization Decision Authority | Requester | Identity provider | Service provider |
| --- | --- | --- | --- | --- | --- | --- |
| Authentication Query, SOAP (Core §3.3.2.2) | `MUST` | N/A | N/A | `OPTIONAL` | Not supported | Not supported |
| Attribute Query, SOAP (Core §3.3.2.3) | N/A | `MUST` | N/A | `OPTIONAL` | Not supported | [Partial](attribute-query.md) |
| Authorization Decision Query, SOAP (Core §3.3.2.4) | N/A | N/A | `MUST` | `OPTIONAL` | Not supported | Not supported |
| Request for Assertion by Identifier, SOAP (Core §3.3.1) | `MUST` | `MUST` | `MUST` | `OPTIONAL` | Not supported | Not supported |
| SAML URI Binding (Bindings §3.7) | `MUST` | `MUST` | `MUST` | `OPTIONAL` | Partial | Partial |
| Metadata Structures | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | Partial | Partial |
| Metadata Interoperation | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | `OPTIONAL` | Not supported | Not supported |

### Attribute profiles

Table 1 lists four attribute profiles, and no cell of Tables 2 to 4 names
them. Profiles §8.1 defines a fifth, Basic, which Table 1 does not list, and
the [identifiers record](identifiers.md#attributes) owns its status. A message
carries no indicator of the profile in use (Core §2.7.3.1, E49).

[Approved Errata 05](approved-errata.md) E53 deprecates Profiles §8.2.
The [replacement profile](identifiers.md#ldap-directory-values) puts
`x500:Encoding` on the attribute. The XACML example in E39 uses the old
placement on the value. The crate implements neither that example nor
the DCE extensions.

UUID support remains out of scope. The UUID library can format a URN,
but Profiles §8.3.5 requires `xs:anyURI` for UUID values. Section 8.3.3.1
and E70 also require RFC 4122 comparison of UUID names. The current lookup
groups names by exact spelling, so adding a constructor alone would leave
equivalent UUIDs with different hexadecimal case in separate groups.

| Profile | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| Basic | Profiles §8.1, E51 | Supported | Supported |
| Deprecated X.500/LDAP | Profiles §8.2, E53 | Not supported | Not supported |
| X.500/LDAP | [X.500/LDAP Attribute Profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-x500-cs-01.pdf) §2 | [Partial](identifiers.md#ldap-directory-values) | [Partial](identifiers.md#ldap-directory-values) |
| UUID | Profiles §8.3 | Not supported | Not supported |
| DCE PAC | Profiles §8.4 | Not supported | Not supported |
| XACML | Profiles §8.5 | Not supported | Not supported |
