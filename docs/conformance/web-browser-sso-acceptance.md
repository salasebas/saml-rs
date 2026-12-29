# Web Browser SSO acceptance

<a id="web-browser-sso-acceptance-rules"></a>

`IdentityProvider::receive_sso` and `receive_sso_with_resolver` accept an
`AuthnRequest` over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign.
[`RequestArtifactResolution::finish`](web-browser-sso-artifact.md#request-artifacts)
accepts a request over HTTP-Artifact.
`ServiceProvider::finish_sso` and `accept_unsolicited_sso` accept a `Response`
over HTTP-POST or HTTP-POST-SimpleSign. The same bindings apply to
`finish_sso_with_outstanding_logout` and
`accept_unsolicited_sso_with_outstanding_logout`.

`accept_unsolicited_sso_with_resolver` accepts only HTTP-POST. The service
provider rules apply to each operation on the bindings it accepts.
See [validation defaults](../guides/validation-presets.md)
for the settings in `SpValidationPolicy` and `IdpValidationPolicy`.

Normative text is Core 2.0, Profiles 2.0 §4.1, and Bindings 2.0 as corrected
by [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/),
and the HTTP-POST-SimpleSign
[Committee Specification 01](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.html)
(CS-01). The scoped attribute rows cite the
[Subject Identifier Attributes Profile](https://docs.oasis-open.org/security/saml-subject-id-attr/v1.0/saml-subject-id-attr-v1.0.html)
and the [saml2int deployment profile](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html).
[Browser bindings](browser-bindings.md) has the decoding,
[base64](browser-bindings.md#base64), `RelayState`, and signature-input rules
that every browser flow shares. A `Response` delivered by HTTP-Artifact
follows the HTTP-POST rows here where
[HTTP-Artifact response](web-browser-sso-artifact.md) states no difference.
[Single Logout](single-logout.md) and
[metadata trust and replay](metadata-and-replay.md) have their own records.

<a id="builds-without-a-crypto-provider"></a>

The statuses hold on builds with a crypto provider. A build without one
verifies no signature and decrypts nothing, so its service provider
establishes no session, reports the status of an unsigned error `Response`,
and refuses a signed one. Its identity provider refuses a signed
`AuthnRequest`, and reads an unsigned one without decrypting a requested
`EncryptedID`.

## Support

### Service provider: delivery and signatures

| Feature | Section | Service provider |
| --- | --- | --- |
| `Response` by HTTP-POST | Profiles §4.1.3.5, Bindings §3.5 | Supported |
| `Response` by HTTP-POST-SimpleSign | CS-01 §2.4 | Supported |
| `Response` by HTTP-Artifact, with an XML signature on the `Response` or on each assertion of a successful one | Profiles §4.1.3.5, Bindings §3.6, E93 | Supported |
| Successful `Response` by HTTP-Artifact without an XML signature | Profiles §4.1.3.5, §4.1.4.4, E93 | Not supported |
| Unsolicited `Response` | Profiles §4.1.5 | Supported |
| Selection of the identity provider by the `Issuer` of an unsolicited `Response` | Profiles §4.1.5, E17 | [Partial](#identity-provider-lookup-for-an-unsolicited-response) |
| Error `Response` | Profiles §4.1.4.2, Core §3.2.2.2 | Supported |
| `StatusMessage` in an error `Response` | Core §3.2.2.1, §3.2.2.3 | Supported |
| `RelayState` with the `Response` | Bindings §3.5.3, CS-01 §2.3, Profiles §4.1.5 | Supported |
| `InResponseTo` and `Destination` of the `Response` | Core §3.2.2 | Supported |
| XML signature on the `Response` or on each assertion | Profiles §4.1.4.5, E26 | Supported |
| SimpleSign `SigAlg` and `Signature` on the `Response` | CS-01 §2.4 to §2.6 | [Partial](browser-bindings.md#detached-signatures) |
| Unsigned error `Response` | Core §3.2.2, Profiles §4.1.4.5, E26 | Supported |
| `WantAssertionsSigned` in the service provider's metadata | Metadata §2.4.4, Profiles §4.1.6 | Supported |
| Namespace names compared after normalizing the declaration value | Namespaces in XML 1.0 §2.3 | Supported |

[XML Signature and XML Encryption algorithms](xml-security-algorithms.md) has
the algorithms that each build verifies and decrypts, and
[HTTP-Artifact response](web-browser-sso-artifact.md) the artifact delivery.

### Service provider: assertions and statements

| Feature | Section | Service provider |
| --- | --- | --- |
| Several assertions in one `Response`, with or without a bearer `SubjectConfirmation` | Profiles §4.1.4.2, E26 | Supported |
| `EncryptedAssertion`, alone or beside plaintext assertions | Core §2.3.4, §3.3.3, Conformance §3.4 | Supported |
| `EncryptedID` that carries a `NameID`, in an assertion `Subject` | Core §2.2.4, §2.4.1 | Supported |
| `EncryptedAttribute` | Core §2.7.3.2 | Supported |
| `EncryptedID` that carries a `BaseID` or an `Assertion` | Core §2.2.4 | Not supported |
| `NameID` in the assertion `Subject` | Core §2.2.3, §2.4.1 | Supported |
| An assertion `Subject` without an identifier | Core §2.4.1 | Supported |
| `BaseID` in the assertion `Subject` | Core §2.2.1, §2.4.1 | Not supported |
| Several `AuthnStatement` elements | Profiles §4.1.4.2, E26 | Supported |
| `AuthnInstant`, `SessionIndex`, and `SubjectLocality` | Core §2.7.2, §2.7.2.1 | Supported |
| `AuthnContextClassRef`, `AuthnContextDeclRef`, and `AuthenticatingAuthority` | Core §2.7.2.2 | Supported |
| `AuthnContextDecl` by value | Core §2.7.2.2 | [Partial](#authncontextdecl-by-value) |
| `SessionNotOnOrAfter` | Core §2.7.2, Profiles §4.1.4.3, E26 | Supported |
| `AttributeStatement` | Core §2.7.3, Profiles §4.1.4.2 | Supported |
| Statements other than the `AuthnStatement` and the `AttributeStatement` | Core §2.7.1, §2.7.4, Profiles §4.1.4.2, E26 | [Partial](#other-statements) |
| `Advice` | Core §2.6.1 | Not supported |
| Check of scoped attribute values after acceptance | Subject Identifier §4.2, saml2int SDP-SP17 | Supported |

[Identifiers](identifiers.md) has the rules for the `NameID` and the
attributes that the session reports.

### Service provider: confirmation and conditions

| Feature | Section | Service provider |
| --- | --- | --- |
| Bearer `SubjectConfirmation` with `Recipient`, `NotOnOrAfter`, and `InResponseTo` | Profiles §4.1.4.3, E26 | Supported |
| Check of the bearer `Address` against the client address | Profiles §4.1.4.3 | Not supported |
| Confirmation by holder-of-key, sender-vouches, or another method | Profiles §3.1, §3.2, E26 | Not supported |
| `Conditions` `NotBefore` and `NotOnOrAfter` | Core §2.5.1.2 | Supported |
| `AudienceRestriction` | Core §2.5.1.4, E46 | Supported |
| `ProxyRestriction` | Core §2.5.1.6 | Supported |
| A `Condition` of an extension type | Core §2.5.1.1, §2.5.1.3 | Not supported |

[Metadata and replay](metadata-and-replay.md#replay-detection) has the status
of replay detection and of `OneTimeUse`, and
[Single Logout](single-logout.md#sessions-and-propagation) the status of
applying a logout to an assertion that arrives later.

### Identity provider: `AuthnRequest`

| Feature | Section | Identity provider |
| --- | --- | --- |
| `AuthnRequest` by HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign | Profiles §4.1.3.3, Bindings §3.4, §3.5, CS-01 §2.4 | Supported |
| Selection of a configured SP by the direct `Issuer` of an `AuthnRequest` | Profiles §4.1.4.1, Core §8.3.6 | Supported |
| `AuthnRequest` by HTTP-Artifact | Profiles §4.1.3.3, Bindings §3.6 | Supported |
| `RelayState` with the request | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Supported |
| Unsigned `AuthnRequest` | Profiles §4.1.4.1 | Supported |
| XML signature on the request | Profiles §4.1.4.1, Core §3.2.1 | Supported |
| HTTP-Redirect or SimpleSign `SigAlg` and `Signature` on the request | Bindings §3.4.4.1, CS-01 §2.4 to §2.6 | [Partial](browser-bindings.md#detached-signatures) |
| `WantAuthnRequestsSigned` in the identity provider's metadata | Metadata §2.4.3, E7 | Supported |
| `AuthnRequestsSigned` in the service provider's metadata | Metadata §2.4.4, E7 | Supported |
| Error `Response` to a request that the identity provider refuses | Profiles §4.1.4.1, Core §3.2.1 | [Partial](#error-response-to-a-refused-request) |
| `Destination` | Core §3.2.1 | Supported |
| Namespace names compared after normalizing the declaration value | Namespaces in XML 1.0 §2.3 | Supported |
| `ForceAuthn`, `IsPassive`, and `ProviderName` | Core §3.4.1 | Supported |
| `RequestedAuthnContext` | Core §3.3.2.2.1, §3.4.1 | Supported |
| `NameIDPolicy` | Core §3.4.1, §3.4.1.1 | Supported |
| Requested `Subject` with a `NameID` | Core §3.4.1 | Supported |
| Requested `Subject` with an `EncryptedID` that carries a `NameID` | Core §2.2.4, §3.4.1, Conformance §3.4 | Supported |
| Requested `Subject` with an `EncryptedID` that carries a `BaseID` or an `Assertion` | Core §2.2.4, §3.4.1 | Not supported |
| Requested `Subject` with a `BaseID` | Core §2.2.1, §3.4.1 | [Partial](#requested-baseid) |
| `SubjectConfirmation` in the requested `Subject` | Core §3.4.1, Profiles §4.1.4.1, E75 | Supported |
| `AssertionConsumerServiceURL`, `AssertionConsumerServiceIndex`, and `ProtocolBinding` | Core §3.4.1, Profiles §4.1.4.1 | Supported |
| `AttributeConsumingServiceIndex` | Core §3.4.1, Metadata §2.4.4.1 | Supported |
| `Conditions` in the request | Core §3.4.1 | Not supported |
| `Scoping` | Core §3.4.1.2, §3.4.1.3 | Supported |
| Proxying the request to another identity provider | Core §3.4.1.5 | Not supported |

[Common message fields](common-message-fields.md) covers `Consent` and caller
extensions. [SSO generation](web-browser-sso-generation.md#identity-provider-response)
explains how `respond_sso` answers the request.

## Partial support

<a id="detached-signatures"></a>

[Browser bindings](browser-bindings.md#detached-signatures) explains the
`Partial` detached signatures of both roles.

### Identity provider lookup for an unsolicited `Response`

- **Supported:** `accept_unsolicited_sso_with_resolver` selects a configured
  identity provider by the `Issuer` of an unsolicited HTTP-POST `Response`.
- **Not supported:** it refuses HTTP-POST-SimpleSign and HTTP-Artifact. For
  those bindings, the caller selects the `IdpDescriptor` and calls
  `accept_unsolicited_sso`.

### Error `Response` to a refused request

- **Supported:** After checking the signature, `Issuer`, and `Destination`,
  `receive_sso` can return `SamlError::AuthnRequestRefused`. Reasons include
  a missing required signature, a `Version` later than `2.0`, an unsupported
  response `ProtocolBinding`, unreadable content, a repeated `NameIDPolicy`,
  or the request's age. Pass the refusal to `respond_sso_refusal` or
  `respond_sso_refusal_artifact` to build the error `Response` and get the
  browser action to send.
- **Not supported:** The identity provider shows a local error page when
  `receive_sso` cannot return refusal data. These cases include the following.

  - The request fails the `XmlPolicy` schema check or the protocol profile
    before signature verification. The profile checks qualified attributes
    and elements in a foreign namespace.
  - The `Version` lacks the `major.minor` form or the major version is below 2.
  - An unsigned request declares a later major version and requires a signature.
  - The `ID` is not an `xs:NCName`, so no `Response` can use it in `InResponseTo`.
  - Signature verification fails. Core §3.2.1 recommends an error but forbids
    relying on the request to identify the requester or the `ID` to answer.

### Requested `BaseID`

- **Supported:** `receive_sso` reports a requested `Subject` with a `BaseID`
  as `RequestedSubjectIdentifier::BaseId`. The identity provider returns an
  error `Response`.
- **Not supported:** A successful response requires the same `BaseID` in the
  assertion's `Subject` under Core §3.3.4 and §3.4.1.4. The crate cannot read
  the [identifier inside the `BaseID`](identifiers.md#not-supported).

### `AuthnContextDecl` by value

- **Supported:** the service provider accepts an `AuthnContext` that holds
  an `AuthnContextDecl`, under the content rule below, and
  `AuthnContext::has_declaration` reports it.
- **Not supported:** no accessor returns the content of the declaration.

### Other statements

- **Supported:** the service provider accepts a bearer assertion that holds
  an `AuthzDecisionStatement`, or a `Statement` of an extension type, beside
  its `AuthnStatement`.
- **Not supported:** no accessor returns such a statement or reports that
  the assertion holds one. A generic `Statement` whose `xsi:type` names
  `AuthnStatementType` or `AttributeStatementType` is such a statement too.
  The service provider does not count it as an `AuthnStatement`, and the
  session reads no value from it.

## Rules

<a id="service-provider"></a>

### Service provider: signatures

Code: `src/sp.rs`, `src/flow.rs`, `src/flow/embedded.rs`, `src/flow/detached.rs`, `src/flow/error_response.rs`, `src/browser/input.rs`, `src/crypto/verify.rs`, `src/model/sso.rs`, `src/metadata/generate.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| For HTTP-POST, require an XML signature on the successful `Response` or on each assertion, a decrypted one included | Mandatory | Profiles §4.1.4.5, E26, E93 | Always |
| Verify every signature on the `Response` and on its assertions, including decrypted ones, and rely on no `Response` or assertion whose signature fails | Mandatory | Profiles §4.1.4.3, E26, Core §2.3.3, §3.2.2 | Always |
| Require a signature on the `Response` when an `EncryptedAssertion` uses AES-CBC or Triple DES | Recommended | Core §6.2, Profiles §4.1.4.3, E93 | `ResponseSignaturePolicy::AllowUnsignedEncryptedCbc` relaxes it |
| Require `SigAlg` with a SimpleSign `Signature` | Mandatory | CS-01 §2.6 | Always |
| Permit an unsigned error `Response` | Optional | Core §3.2.2, Profiles §4.1.4.5, E26 | Always |
| Process a SimpleSign `Response` without `Signature` as HTTP-POST, success or error, so that the HTTP-POST signature rows, signature policies, and [replay cache requirement](metadata-and-replay.md#replay) apply to it. Compare `Destination` with the SimpleSign `AssertionConsumerService` | Optional | CS-01 §2.10 | Always |
| Report each verified embedded signature that covers the `Response` or directly covers the selected assertion, including after SimpleSign verification or assertion decryption | Optional | Core §5.4, CS-01 §2.4 to §2.6 | `SsoSession::verified_xml_signatures` |
| Write `WantAssertionsSigned="true"` in the generated service provider metadata | Optional | Metadata §2.4.4 | `AssertionSignaturePolicy::RequireSigned` |

Here, "each assertion" in E26 means each assertion the service provider
decrypts or uses. Without a decryption key, the service provider skips
`EncryptedAssertion` under the encrypted-element policy below.

[XML Signature and XML Encryption algorithms](xml-security-algorithms.md#inbound-xml-signature-verification)
describes verification for both roles. `XmlSignatureProfile::AllowWeakAlgorithms`
permits [weak algorithms and keys](xml-security-algorithms.md#weak-algorithms-and-keys).
`XmlSignatureProfile::StrictRsaSha2` is opt-in.

### Service provider: encrypted elements

Code: `src/flow.rs`, `src/flow/embedded.rs`, `src/encrypted_elements.rs`, `src/crypto/enc.rs`, `src/crypto/enc/decrypt.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| With a decryption key, decrypt each `EncryptedAssertion`, each `EncryptedID` in an assertion `Subject`, and each `EncryptedAttribute`, whatever `XmlEncryptionPolicy` selects. Evaluate each decrypted assertion as a plaintext one, in the place of its `EncryptedAssertion` | Mandatory | Conformance §3.4, Core §2.3.4, §2.2.4, §2.7.3.2, §6.1 | Always |
| Verify a signature that covers a CBC-encrypted `EncryptedID` or `EncryptedAttribute` before decrypting it | Recommended | Core §6.2, E93 | Always |

The [key resolution rules](xml-security-algorithms.md#key-resolution) and
their [limits](xml-security-algorithms.md#not-implemented-in-the-decrypter)
apply to each encrypted element the service provider receives.

### Service provider: assertion selection and content

Code: `src/assertion_acceptance.rs`, `src/model/sso.rs`, `src/model/extract.rs`, `src/model/authn_details.rs`, `src/model/authn_statement.rs`, `src/xml/profile.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Evaluate the selected bearer assertion on its own: bearer confirmation, audience, `Conditions` children and window, and `SessionNotOnOrAfter` | Mandatory | Profiles §4.1.4.3, E26 | Always |
| Discard an unselected assertion that is invalid or cannot be confirmed: the session reads no value from it, and its bearer confirmation, audience, `Conditions`, and `SessionNotOnOrAfter` do not reject the response. With a replay cache, its bearer deadline still rejects the response when it is [more than 48 hours ahead](metadata-and-replay.md#sso-replay-deadlines) | Recommended | Profiles §4.1.4.3, E26 | Always |
| Reject the selected assertion when it has a second `Issuer` or a second `Subject`, even when only one `Subject` holds a `NameID` | Recommended | `AssertionType`, Profiles §4.1.4.3, E26 | Always |
| Read the `Subject` identifier of the selected assertion as optional. Without one, report no `NameID` unless `StartSso::require_subject` requires a match | Mandatory | Core §2.4.1, `SubjectType` | Always |
| Without a direct `NameID`, reject a `Subject` child other than `SubjectConfirmation`, `BaseID`, or `EncryptedID` | Recommended | `SubjectType`, Profiles §4.1.4.3, E26 | Always |
| In the selected bearer assertion, require `AuthnInstant`, exactly one direct SAML `AuthnContext`, and at most one direct SAML `SubjectLocality` in each `AuthnStatement` | Recommended | Core §2.7.2, `AuthnStatementType`, Profiles §4.1.4.3, E26 | Always |
| Require each such `AuthnContext` to hold a class reference, a declaration or declaration reference, or a class reference and one of those, with no second class reference or declaration | Recommended | Core §2.7.2.2, `AuthnContextType`, Profiles §4.1.4.3, E26 | Always |
| Reject the selected assertion when its `Issuer`, its `Subject` `NameID`, or an `AuthnContextClassRef`, `AuthnContextDeclRef`, or `AuthenticatingAuthority` of such an `AuthnContext` holds a child element, instead of reading the text around it | Recommended | `AssertionType`, `NameIDType`, `AuthnContextType`, Profiles §4.1.4.3, E26 | Always |
| Require each such `AuthnInstant` to be a UTC `xs:dateTime`. A leap second is accepted, as for `IssueInstant` | Recommended | Core §1.3.3, §2.7.2, Profiles §4.1.4.3, E26 | Always |
| Reject an `Assertion` `IssueInstant` that is not UTC. A leap second is accepted | Recommended | Core §1.3.3, Profiles §4.1.4.3, E26 | Always |
| Expose the context and locality of each accepted statement. Keep references and authorities in document order and collapse URI whitespace | Optional | Core §2.7.2, §2.7.2.1, §2.7.2.2 | `AuthnStatement::authn_context`, `AuthnStatement::subject_locality` |
| Permit schema-allowed foreign attributes on `SubjectConfirmationData` and `Attribute`. Read bearer checks and SAML attribute names, formats, and labels from unqualified attributes | Mandatory | Core §2.4.1.2, §2.7.3.1, `SubjectConfirmationDataType`, `AttributeType`, Profiles §4.1.4.3, E26 | Always |

### Service provider: bearer confirmation

Code: `src/assertion_acceptance.rs`, `src/flow.rs`, `src/model/validation.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Identify bearer confirmations by the bearer URI after collapsing XML whitespace in `Method`. Use the same comparison for assertion selection, confirmation, and replay expiry | Mandatory | Core §1.3.2, §2.4.1.1, `SubjectConfirmationType`, Profiles §4.1.4.3, E26 | Always |
| Verify that a bearer confirmation's `NotOnOrAfter` has not passed and its whitespace-collapsed `Recipient` matches the assertion consumer URL. For a solicited response, also match the whitespace-collapsed `InResponseTo` to the request ID | Mandatory | Profiles §4.1.4.3, E26, `SubjectConfirmationDataType`, XML Schema Part 2 §4.3.6 | Always |
| Require the selected bearer assertion of a solicited or unsolicited response to have one satisfied confirmation whose `Recipient` matches the receiving assertion consumer URL | Mandatory | Core §3.2.2, Profiles §4.1.3, §4.1.4.3, E26 | `SamlValidationContext::with_recipient_endpoint` |
| Accept one satisfied confirmation as sufficient to confirm the assertion | Mandatory | Profiles §4.1.4.3, E26 | Always |
| Leave a bearer confirmation without `NotOnOrAfter` unsatisfied, because its expiry cannot be verified | Mandatory | Profiles §4.1.4.3, E26, E52 | Always |
| Leave a bearer confirmation of an unsolicited response unsatisfied when it carries `InResponseTo`, empty or not. Another bearer confirmation can still confirm the assertion | Mandatory | Profiles §4.1.4.3, E26 | Always |
| Reject a bearer confirmation whose `NotBefore` has not been reached, after skew. A `NotBefore` that has been reached is accepted | Recommended | Core §2.4.1.2, Profiles §4.1.4.2, §4.1.4.3, E26 | Always |

### Service provider: conditions and time windows

Code: `src/assertion_acceptance.rs`, `src/validator.rs`, `src/model/extract.rs`, `src/model/sso.rs`, `src/model/validation.rs`, `src/xml/date_time.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject the selected assertion when a `Conditions` child is not understood | Mandatory | Core §2.5.1.1 | Always |
| Reject the selected assertion when its `Conditions`, `AudienceRestriction`, `OneTimeUse`, or `ProxyRestriction` carries an attribute that its type does not declare, unqualified or in a namespace. Namespace declarations do not count | Mandatory | Core §2.5.1.1, `ConditionsType`, `AudienceRestrictionType`, `OneTimeUseType`, `ProxyRestrictionType` | Always |
| Reject the selected bearer assertion when any `AudienceRestriction` lacks the SP's entity ID among its whitespace-collapsed `Audience` values | Mandatory | Core §2.5.1.1, §2.5.1.4, E46, XML Schema Part 2 §4.3.6 | Always |
| Reject the selected assertion when an `Audience` of its `AudienceRestriction` holds a child element | Mandatory | Core §2.5.1.1, `AudienceRestrictionType` | Always |
| Accept `OneTimeUse` and `ProxyRestriction`. The SP keeps no assertion of its own and issues no later assertion. The [application duties](metadata-and-replay.md#onetimeuse-application-duties) cover the returned session | Mandatory | Core §2.5.1.5, §2.5.1.6 | Always |
| Read `Conditions@NotBefore` and `NotOnOrAfter` only as a UTC `xs:dateTime`. A value with an offset or no time zone fails the check | Mandatory | Core §1.3.3, §2.5.1.1 | Always |
| Read bearer `SubjectConfirmationData@NotBefore` and `NotOnOrAfter`, and `AuthnStatement@SessionNotOnOrAfter`, only as a UTC `xs:dateTime`. A value with an offset or no time zone fails its check | Recommended | Core §1.3.3, §2.4.1.2, §2.7.2, Profiles §4.1.4.3, E26, E79 | Always |
| Require `NotBefore` to precede `NotOnOrAfter` when both appear in `Conditions` or bearer `SubjectConfirmationData`. Compare the bounds before applying clock skew | Mandatory | Core §2.4.1.2, §2.5.1.1, §2.5.1.2, E92 | Always |
| Allow five minutes of clock skew on `NotBefore` and `NotOnOrAfter` | Recommended | Core §1.3.3, E92 | `SamlValidationContext::with_clock_skew`, `ClockSkew::strict` |
| Reject an assertion whose earliest `SessionNotOnOrAfter`, widened by the `NotOnOrAfter` skew, has passed | Recommended | Profiles §4.1.4.3, E26, E79, E92 | `SamlValidationContext::with_clock_skew` |
| Expose the earliest explicit `SessionNotOnOrAfter` of the consumed assertion, before clock skew and as a `SystemTime`, so the application can cap its session | Optional | Profiles §4.1.4.3, E26, E79 | `SsoSession::session_not_on_or_after` |

[Metadata and replay](metadata-and-replay.md#replay) keeps the rules that
treat `OneTimeUse` as valid, report it with `SsoSession::is_one_time_use`, and
retain each bearer assertion `ID` with a replay cache.

<a id="namespace-declarations-with-character-references"></a>

### Service provider: response fields and `Destination`

Code: `src/api/sp.rs`, `src/flow.rs`, `src/flow/response_issuer.rs`, `src/model/validation.rs`, `src/xml/protocol_element.rs`, `src/xml/profile.rs`, `src/assertion_acceptance.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Compare XML namespace names in a `Response` and its assertions after normalizing the declaration value, so that a name written with a character reference is the same name | Mandatory | [Namespaces in XML 1.0 §2.3](https://www.w3.org/TR/REC-xml-names/#NSNameComparison) | Always |
| Compare a present unqualified `Destination` with the receiving URL after collapsing XML whitespace. Require it on a signed browser POST response | Mandatory | Core §3.2.2, Bindings §3.5.5.2, CS-01 §2.4, `StatusResponseType`, Namespaces in XML 1.0 §6.2, XML Schema Part 2 §4.3.6 | `SamlValidationContext::with_recipient_endpoint` |
| Accept a `RelayState` the identity provider adds when the request carried none, and on an unsolicited response | Optional | Bindings §3.4.3, §3.5.3, CS-01 §2.3 | Always |

[Identifiers](identifiers.md#identity-provider-and-service-provider-received-issuer)
keeps how a received `Issuer` is compared, and
[baseline receipt](xml-schema-validation.md#baseline-receipt) the policy that
reads the `Response` `IssueInstant` only in UTC, a leap second included.

### Service provider: `accept_unsolicited_sso_with_resolver`

Code: `src/api/sp.rs`, `src/flow/response_issuer.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| For unsolicited HTTP-POST, select a configured IdP by the direct SAML response issuer. When the response is unsigned and omits its issuer, use the common issuer of its plaintext assertions. Verify the message with the selected IdP | Optional | Profiles §4.1.4.2, §4.1.4.3, §4.1.5, E17 | `accept_unsolicited_sso_with_resolver` |

<a id="service-provider-outstanding-logout"></a>

### Service provider: `finish_sso_with_outstanding_logout`, `accept_unsolicited_sso_with_outstanding_logout`

Code: `src/model/outstanding_logout.rs`, `src/api/sp.rs`, `src/validator.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject an otherwise valid later assertion that matches any unexpired logout the caller supplies for the assertion issuer | Mandatory | Core §3.7.3.1 | Always |
| Match the `NameID` value, `NameQualifier`, `SPNameQualifier`, `SPProvidedID`, and effective `Format`. Collapse XML whitespace in the format URI and read an omitted format as `unspecified`. An assertion without a `NameID` does not match | Mandatory | Core §2.2.2, §3.3.4, §3.7.3.1, E60, `NameIDType` | Always |
| Require at least one matching `SessionIndex` when the request lists indexes. Apply a request without indexes to all sessions for that issuer and principal | Mandatory | Core §3.7.3.1, Profiles §4.4.4.1, E38, `LogoutRequestType` | Always |
| Stop applying the logout once its `NotOnOrAfter` is reached | Mandatory | Core §3.7.3.1 | Always |
| Apply the `NotOnOrAfter` clock skew to the logout deadline | Recommended | Core §1.3.3, E92 | `SamlValidationContext::with_clock_skew`, `ClockSkew::strict` |

Core §3.7.1 makes `NotOnOrAfter` optional, and §3.7.3.1 gives no expiry
rule when it is absent. The [documented logout flow](single-logout.md#session-matching)
records no request without `NotOnOrAfter`.
[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2Logout.cpp#L473-L474)
also [skips recording such requests](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/impl/StorageServiceSessionCache.cpp#L681-L731)
for later assertions.

<a id="scoped-attributes"></a>

### Service provider: `SsoSession::scoped_attribute_violations`

Code: `src/model/attribute_scope.rs`

The same rules apply to `SsoSession::check_attribute_scopes`.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Check the named attributes after acceptance against the assertion issuer's explicit policy or its unexpired registration-authority-signed metadata. Compare literal scopes case-sensitively | Mandatory | Subject Identifier §3.5.2, §4.2, saml2int SDP-SP17, E94 | Always |
| Ignore regular expression declarations for authorization | Optional | saml2int SDP-SP17 | Always |

Subject Identifier §4.2 requires a relying party that consumes metadata to
support this check.

<a id="operator-diagnostics"></a>

### Service provider: error responses

Code: `src/flow.rs`, `src/flow/error_response.rs`, `src/xml/protocol_element.rs`

These rows cover a non-success HTTP-POST or HTTP-POST-SimpleSign `Response`.
[Artifact acceptance](web-browser-sso-artifact.md#service-provider-receipt)
covers HTTP-Artifact.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read one nonempty, text-only protocol `StatusMessage` directly under `Status`. Omit diagnostics with attributes, child elements, or ambiguous cardinality | Optional | Core §3.2.2.1, §3.2.2.3, `StatusType` | Always |

<a id="status-codes"></a>

### Response recipient: `Status`

Code: `src/xml/status.rs`, `src/model/status.rs`

These rules apply to response recipients in SSO, Single Logout, name
identifier management, and artifact resolution.

Core §3.2.2.2 requires the responder to use `Success`, `Requester`, `Responder`,
or `VersionMismatch` as the top-level `StatusCode`. In SSO, only `Success`
can lead to a session. The same recipients apply the [`Status` policies](#status-shape)
for whitespace, message structure, and unknown top-level codes.

<a id="identity-provider"></a>

### Identity provider: `receive_sso` signatures and refusals

Code: `src/api/idp.rs`, `src/idp.rs`, `src/flow.rs`, `src/flow/embedded.rs`, `src/flow/detached.rs`, `src/browser/input.rs`, `src/model/authn.rs`, `src/model/status.rs`

`receive_sso` reads `IdpValidationPolicy::authn_request_signatures` and
`IdpValidationPolicy::xml_signatures`.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Require a signed `AuthnRequest`. Return only refusal data for an otherwise valid unsigned request | Optional | Metadata §2.4.3, E7 | `AuthnRequestValidationPolicy::RequireSigned` |
| Refuse an unsigned `AuthnRequest` when any SAML 2.0 `SPSSODescriptor` for the service provider sets `AuthnRequestsSigned` to true. Return only refusal data for an otherwise valid request | Mandatory | Metadata §2.4.4, E7 | Always |
| Verify a signature on an `AuthnRequest` against the SP's signing credentials. The request has at most one direct `ds:Signature`. Redirect also verifies the query signature, and SimpleSign the detached signature when present, even when the request also carries an XML signature | Mandatory | Core §3.2.1, Bindings §3.4.4.1, CS-01 §2.4 to §2.6, §2.10 | Always |
| Require `SigAlg` with a SimpleSign `Signature` | Mandatory | CS-01 §2.6, §2.10 | Always |
| Parse a SimpleSign `AuthnRequest` without `Signature` as HTTP-POST, with or without `SigAlg`, and apply the same request signature policy. Use the original binding to select the endpoint for the `Destination` check | Optional | CS-01 §2.10 | Always |
| Return refusal data, with its `AuthnRequestRefusalReason`, for an otherwise valid request refused for its signature, its `Version`, its `ProtocolBinding`, content it cannot read, a repeated `NameIDPolicy`, or its age, so the caller can send the error `Response` | Mandatory | Profiles §4.1.4.1, Core §3.4.1.4 | Always |
| Reject a request whose major version is not 2 | Mandatory | Core §4.1.3.1 | Always |
| Reject a request of a later minor version, such as 2.1 | Optional | Core §4.1.3.1 | Always |
| Return refusal data for a request of a later version after its signature and `Destination` checks, and read none of its other content, also when it is refused as `Unsigned` | Mandatory | Core §4.1.3.1, §4.1.3.2, Profiles §4.1.4.1 | Always |
| Return an error, and no refusal data, for a request whose `Version` declares a major version below 2, also when it is unsigned and must be signed, because no SAML 2.0 `Response` may answer it | Mandatory | Core §4.1.3.2 | Always |
| Refuse a `ProtocolBinding` that is HTTP-Redirect, SOAP, or a URI other than HTTP-POST, HTTP-POST-SimpleSign, and HTTP-Artifact, because the `Response` cannot use it | Mandatory | Profiles §4.1.3.5, §4.1.4.1, Core §3.4.1 | Always |
| Return no refusal data for a request whose present `Destination` names another location | Mandatory | Core §3.2.1 | Always |

The identity provider rejects request signatures that use
[weak algorithms or keys](xml-security-algorithms.md#weak-algorithms-and-keys)
unless `XmlSignatureProfile::AllowWeakAlgorithms` permits them.

### Identity provider: `receive_sso` request fields

Code: `src/api/idp.rs`, `src/model/authn.rs`, `src/model/extract.rs`, `src/xml/profile.rs`, `src/model/validation.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Compare XML namespace names in an `AuthnRequest` after normalizing the declaration value | Mandatory | Namespaces in XML 1.0 §2.3, `AuthnRequestType` | Always |
| Compare a present `Destination` with the receiving `SingleSignOnService` `Location` after collapsing XML whitespace. Require it on a signed request. `ResponseLocation` is unused | Mandatory | Core §3.2.1, Bindings §3.4.5.2, §3.5.5.2, CS-01 §2.4, Metadata §2.2.2, E41 | `SamlValidationContext::with_recipient_endpoint` |
| Expose `AttributeConsumingServiceIndex`. The application decides which attributes to release | Optional | Core §3.4.1 | `AuthnRequest::attribute_consuming_service_index` |
| Map a supplied index through a trusted source. The application must authenticate the [SP metadata](metadata-and-replay.md#attribute-services) or use another trusted mapping | Mandatory | Core §3.4.1 | `IdentityProvider::attribute_consuming_service` or application |
| Expose `ForceAuthn`, `IsPassive`, `RequestedAuthnContext`, the requested `Subject`, and `NameIDPolicy`. Presence never rejects the request, and the caller decides how to authenticate. A `Subject` with no identifier means the presenter | Optional | Core §3.4.1, §3.4.1.1, §3.4.1.4, E45, E75 | Always |
| Read the optional count, ordered providers with their names and locations, `GetComplete`, and ordered requesters. An unreadable scope fails the accessor without changing direct authentication | Optional | Core §3.4.1.2, §3.4.1.3 | `AuthnRequest::scoping` |
| Read the `ID` with XML whitespace collapsed. `respond_sso` writes that value as `InResponseTo` | Mandatory | `RequestAbstractType`, Core §3.2.2, XML Schema Part 2 §3.3.8, §4.3.6 | Always |

[Baseline receipt](xml-schema-validation.md#baseline-receipt) keeps the policy
that reads the `AuthnRequest` `IssueInstant` only in UTC, a leap second
included.

### Identity provider: requested assertion consumer

Code: `src/api/response_acs.rs`, `src/metadata/sp.rs`, `src/model/extract.rs`

`receive_sso` returns the requested URL and index without checking them
against the service provider metadata.
`respond_sso`, `respond_sso_refusal`, `respond_sso_artifact`, and
`respond_sso_refusal_artifact` check them before they deliver the response.
`sso_assertion_location` runs the same check for an assertion before the
user is authenticated.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Verify that a requested ACS URL or index used for delivery names the SP's assertion consumer. Collapse XML whitespace in a requested URL before comparing | Mandatory | Profiles §4.1.4.1, `AuthnRequestType`, XML Schema Part 2 §4.3.6 | Always |

[SSO generation](web-browser-sso-generation.md#endpoint-selection) keeps how
those operations choose the assertion consumer.

### Identity provider: `RequestedAuthnContext`

Code: `src/model/authn_context.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Keep the references in request order, most preferred first | Mandatory | Core §3.3.2.2.1, E45 | Always |
| Read each reference with XML whitespace collapsed | Mandatory | Core §1.3.2, `AuthnContextClassRef`, `AuthnContextDeclRef`, XML Schema Part 2 §4.3.6 | Always |
| Read an optional unqualified `Comparison` as `exact`, `minimum`, `maximum`, or `better`, and default it to `exact` | Mandatory | Core §3.3.2.2.1, E45, `RequestedAuthnContextType` | Always |

### Identity provider: requested `Subject`

Code: `src/model/authn.rs`, `src/model/subject.rs`, `src/api/requested_subject.rs`, `src/crypto/enc/decrypt.rs`, `src/xml/profile.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Permit schema-allowed foreign attributes on `SubjectConfirmationData` in the requested `Subject` | Mandatory | Core §2.4.1.2, §3.4.1, `SubjectConfirmationDataType` | Always |
| Process a requested encrypted `NameID` when decryption succeeds. If the key is absent, the unsigned ciphertext is ineligible, or decryption does not yield one `NameID` that passes the protocol profile, the XML limits, and the `XmlPolicy` schema check, retain the unread `EncryptedID`. Only an error response can answer that request | Mandatory | Conformance §3.4, Core §3.4.1, §3.4.1.4, Profiles §4.1.4.1 | Always |

## Library policies

### Service provider: signatures

Code: `src/flow.rs`, `src/flow/embedded.rs`, `src/flow/detached.rs`, `src/flow/error_response.rs`, `src/crypto/response_root.rs`, `src/browser/input.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Require each `Assertion`, a decrypted one included, to be covered by a verified signature that references it. A `Response` or SimpleSign signature alone does not count | The service provider enforces the `WantAssertionsSigned` it publishes, and an assertion that only inherits the `Response` signature loses it once taken out of the response. | Metadata §2.4.4, Core §5.3, Profiles §4.1.4.5, E26 | `AssertionSignaturePolicy::RequireSigned` |
| Require a signature covering every successful `Response`. A SimpleSign detached signature counts, and an error `Response` may be unsigned | A `Response` signature also protects the response fields, such as `InResponseTo` and `Destination`, and the set of assertions, which assertion signatures do not. | Profiles §4.1.4.5, E26, E93 | `ResponseSignaturePolicy::RequireSigned` |
| Reject an `EncryptedAssertion` with a missing or unrecognized data-encryption algorithm | The service provider cannot tell whether the ciphertext is CBC. | Core §6.2, E93 | `ResponseSignaturePolicy::RequireForEncryptedCbc` |
| Reject the whole response when a signature on the `Response` or on one of its assertions, a decrypted one included, fails, even when another assertion verifies | The service provider does not choose among the assertions of one response by their signature result. | Profiles §4.1.4.3, E26 | Always |
| Treat a SimpleSign `Response` without `Signature` as carrying no detached signature, with or without `SigAlg` | CS-01 §2.10 identifies a SimpleSign signature by the `Signature` field, and a `SigAlg` alone leaves nothing to verify. | CS-01 §2.4, §2.10 | Always |

### Service provider: encrypted elements

Code: `src/flow.rs`, `src/flow/embedded.rs`, `src/encrypted_elements.rs`, `src/crypto/enc.rs`, `src/crypto/enc/decrypt.rs`, `src/model/attributes.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| With a decryption key, reject a response when an `EncryptedAssertion`, `EncryptedID`, or `EncryptedAttribute` does not decrypt, such as one encrypted for another recipient | A ciphertext the configured keys cannot decrypt can come from a missed key rollover, a wrong certificate, or an unsupported algorithm, and skipping it would complete a login from a response read only in part. | Conformance §3.4 | Always |
| Without a decryption key, neither decrypt nor use an `EncryptedAssertion` or `EncryptedID`. Use only the plaintext assertions for the session and the assertion checks, and refuse a consumed assertion whose `Subject` holds an `EncryptedID` or that carries an `EncryptedAttribute` | A service provider without a key publishes no encryption key, so it accepts a login from its signed plaintext assertions, takes no value from ciphertext it can neither decrypt nor verify, and completes no login from an assertion it could read only in part. | Conformance §3.4, Profiles §4.1.4.3, E26 | `Credentials::with_decryption_credential` |
| Reject a plaintext `Assertion`, `NameID`, or `Attribute` once its encrypted form is required | Encrypting a sibling leaves the plaintext element exposed. | Core §3.3.3, §2.4.1, §2.7.3 | `XmlEncryptionPolicy` fields `assertions`, `identifiers`, and `attributes` set to `EncryptAssertions`, `EncryptIdentifiers`, and `EncryptAttributes` |
| Verify a signature that covers an `EncryptedID` or `EncryptedAttribute` before decrypting it under every non-CBC data-encryption algorithm | On every supported binding an accepted assertion is covered by a verified signature, so decrypting first would only expose the decryption key to ciphertext no signature covers, and an AES-GCM tag does not show who encrypted. | Core §6.2, E93 | Always |
| Reject a response with an `EncryptedAssertion` that holds anything but one `EncryptedData` followed only by `EncryptedKey` elements | The decrypter reads one `EncryptedData` and the keys after it, so accepting another child would complete a login from a wrapper read only in part. | `EncryptedElementType`, Core §2.3.4 | Always |
| Reject an `EncryptedAssertion` whose plaintext is not one `Assertion`, and an `EncryptedID` or `EncryptedAttribute` whose plaintext is not one `NameID` or `Attribute` in the assertion namespace | The decrypted element takes the place of its wrapper, so the service provider reads it only by the rules of the plaintext element it replaces. | Core §2.3.4, §2.2.4, §2.7.3.2 | Always |
| Reject an `EncryptedID` whose decrypted `NameID` has only XML whitespace, as one whose plaintext is not one `NameID` | Core §1.3.1 makes such a `NameID` invalid. The signer of a response need not be the party that encrypted its CBC ciphertext, and an empty `NameID` is the only plaintext the service provider would accept that fits in one AES block, so accepting it would tell that signer whether a block it chose decrypts to one, the oracle of XML Encryption 1.1 §6.1.1. OpenSAML 5.3.0 accepts it. A `NameID` sent in the clear with only XML whitespace is still accepted. | Core §1.3.1, §6.2, E93, XML Encryption 1.1 §6.1.1 | Always |

<a id="assertion-selection-policies"></a>

### Service provider: assertion selection and content

Code: `src/assertion_acceptance.rs`, `src/model/sso.rs`, `src/model/extract.rs`, `src/model/authn_details.rs`, `src/api/sp.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Use the first bearer assertion with an `AuthnStatement` for the session, in document order, with each decrypted assertion in the place of its `EncryptedAssertion` | Combining roles across assertions could grant permissions absent from the assertion that authenticated the principal. | Profiles §4.1.4.2, §4.1.4.3, E26 | Always |
| Reject a response in which no bearer assertion has an `AuthnStatement` | Without one, the identity provider does not state that the principal authenticated, so the assertion cannot start a login session. | Profiles §4.1.4.2, E26 | Always |
| Reject the whole response, without falling back to another assertion, when the selected bearer assertion fails its confirmation, audience, or `Conditions` check, or breaks a statement-shape or `AuthnInstant` rule | Accepting another assertion would discard the authentication evidence selected for the session. | Profiles §4.1.4.3, E26 | Always |
| Reject a response whose assertions repeat an unqualified `ID` after XML whitespace collapse, even after decryption or without an embedded signature. See also the [document-wide identifier check](xml-security-algorithms.md#reference-and-coverage-processing) | A signature `Reference` and the replay cache both use the `ID` to identify one assertion. | XML 1.0 VC: ID, `AssertionType`, XML Schema Part 2 §3.3.8 | Always |
| Reject a response with more than 16 direct assertions, decrypted ones included | Each assertion `ID` takes a replay record, so one signed response could otherwise fill the cache that later logins need. saml2int SDP-IDP10 has the identity provider send exactly one. | Core §3.3.3, Profiles §4.1.4.2, E26 | Always |
| Permit other assertions beside the selected one, with or without a bearer confirmation, whatever their `Subject`. Apply the issuer and signature rules to each. The session reads no value from them | E26 allows different identifiers for one principal. The SP need not infer whether they name the same person to discard the other statements. | Profiles §4.1.4.2, E26 | Always |
| Reject the whole response if any assertion's `Issuer` differs from the responding identity provider's entity ID | All assertion IDs recorded for one session must belong to the same identity provider. | Profiles §4.1.4.2, §4.1.4.3, E26 | Always |
| Reject a selected assertion whose `Subject` names the principal with a `BaseID` | Core §3.7.3.1 requires the SP to apply a logout that names this `BaseID`, and the library cannot interpret or compare an extension identifier. | Core §2.2.1, §2.4.1, §3.7.3.1 | Always |
| Accept an `AuthnContextClassRef`, `AuthnContextDeclRef`, or `AuthenticatingAuthority` that is not an absolute URI reference, also an empty one, and report it | A login whose assertion names a relative or empty value, such as `local-context`, still succeeds, and the caller still sees that value. | Core §1.3.2, §2.7.2.2 | Always |
| Require the selected assertion to carry a `NameID` that strongly matches the stored value, effective format and all qualifiers | An IdP can use the request to prefill an editable username. The SP must detect a switch to another account before it creates a session. | Core §3.3.4, §3.4.1.4, E75 | `StartSso::require_subject` |
| For a solicited login, require at least one validated `AuthnStatement` of the consumed assertion to match a requested class or declaration reference stored in pending state | Core §3.3.2.2.1 obligates the IdP, and step-up logins need to reject weaker or missing contexts. | Core §3.3.2.2.1, E45 | `StartSso::require_exact_authn_context` |
| With a replay cache, store every direct assertion `ID`. Use each sibling's latest bearer expiration, bounded by its own `IssueInstant` as the [time window policies](#bearer-deadline-policies) describe, plus skew, or the selected assertion's [replay deadline](metadata-and-replay.md#sso-replay-deadlines) when the sibling has no bearer expiration that is still ahead | A sibling could be presented again as the session assertion of a later response, so its identifier is kept at least as long as one of its bearer confirmations can still be satisfied. | Profiles §4.1.4.5 | `ReplayPolicy::RequireCache` |

E26 requires independent evaluation of each assertion but leaves the semantics
of multiple authentication statements open for both [POST](web-browser-sso-generation.md)
and [Artifact](web-browser-sso-artifact.md). In the [OpenSAML POST comparison](../../interop/spring/selection.md),
Spring Security 7.2.0 and saml-rs exposed only the first role and session index
when both assertions qualified, even when the order reversed. The comparison
does not cover Artifact or an invalid first assertion.

<a id="bearer-deadline-policies"></a>

### Service provider: conditions and time windows

Code: `src/assertion_acceptance.rs`, `src/validator.rs`, `src/model/sso.rs`, `src/xml/date_time.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Treat a generic `Condition` as not understood, even when its `xsi:type` names `AudienceRestrictionType`, `OneTimeUseType`, or `ProxyRestrictionType` | Core §2.5.1 makes `Condition` the extension point for a type from an extension schema, and Profiles §4.1.4.2 has the identity provider send the audience in an `AudienceRestriction` element. No identity provider is known to send this form. [OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/profile/impl/ConditionsRule.cpp#L163-L173) checks the audience of the `AudienceRestrictionType` form, and [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-api/src/main/java/org/opensaml/saml/saml2/assertion/SAML20AssertionValidator.java#L757-L767) finds no validator for it and answers Indeterminate. | Core §2.5.1, §2.5.1.1, `ConditionsType`, Profiles §4.1.4.2, E26 | Always |
| Accept an attribute in the XML Schema instance namespace, such as `xsi:type`, `xsi:schemaLocation`, or `xsi:nil`, on `Conditions`, `AudienceRestriction`, `OneTimeUse`, and `ProxyRestriction`, and evaluate the element as the condition its name declares, whatever type `xsi:type` names | It keeps conditions that carry schema annotations usable, because the service provider evaluates a known condition by its element name. | Core §2.5.1.1, §2.5.1.3, XML Schema Part 1 §3.3.4, §3.4.4 | Always |
| Require an `AudienceRestriction` in the selected bearer assertion | The deployment requires explicit audience targeting. | Profiles §4.1.4.2, E26 | `AudienceValidationPolicy::RequireRestriction` |
| Accept a bearer confirmation until its `NotOnOrAfter` or 24 hours after the assertion's `IssueInstant`, whichever is earlier, plus skew. Use `NotOnOrAfter` alone when the runtime cannot compare the `IssueInstant` | The [replay record](metadata-and-replay.md#sso-replay-deadlines) lasts as long as the confirmation, so the sender's `NotOnOrAfter` alone could keep it in the cache for years. A login delivers its assertion within minutes. pysaml2 7.5.5 applies the same day to the `Response` without an option. crewjam/saml 0.6.3 applies the same rule to the assertion with 90 seconds. | Profiles §4.1.4.3, §4.1.4.5, E26, E92 | Always |
| Leave a bearer confirmation unsatisfied while that deadline is more than 48 hours ahead, before skew | An `IssueInstant` far in the future would otherwise choose a far deadline. A sender clock up to 24 hours fast still passes. | Profiles §4.1.4.3, §4.1.4.5 | Always |
| Do not compare the `Response` `IssueInstant` with the clock | The assertion carries the deadlines that decide acceptance. | Profiles §4.1.4.3, E26 | Always |
| Fail the check of a UTC bound that the runtime cannot compare with the clock: a year outside 0001 through 9999, `24:00:00`, or a leap second outside the last minute of a UTC month | Such a value cannot be compared with the clock. | Core §1.3.3 | Always |
| For `Conditions` and bearer confirmation, treat an upper bound shifted past year 9999 as open and reject an unrepresentable shifted `NotBefore`. The 48-hour limit above still applies to the bearer bound. Reject an unrepresentable shifted session or replay deadline | The runtime cannot represent the shifted instant. | Core §1.3.3, E92 | `SamlValidationContext::with_clock_skew` |

### Service provider: response fields and `Destination`

Code: `src/api/sp.rs`, `src/api/peer.rs`, `src/flow.rs`, `src/flow/response_issuer.rs`, `src/assertion_acceptance.rs`, `src/model/validation.rs`, `src/model/sso.rs`, `src/xml/profile.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| For the session, read the unqualified `ID` and `IssueInstant` of the `Response` and the selected assertion. For response correlation, read the unqualified `InResponseTo` | A qualified attribute with the same local name identifies a different field. | `StatusResponseType`, `AssertionType`, Namespaces in XML 1.0 §6.2 | Always |
| Reject a `Response` with a qualified `ID`, `Version`, `IssueInstant`, `Destination`, or `InResponseTo`. Also reject it if an assertion, including a decrypted one, has a qualified `ID`, `Version`, or `IssueInstant` | A reader that matches only the local name could mistake the qualified attribute for the SAML field. | `StatusResponseType`, `AssertionType` | Always |
| Reject a second direct `Issuer` on the `Response` | The issuer checks compare one value, and a second `Issuer` could name an entity other than the one compared. | `StatusResponseType`, Core §3.2.2 | Always |
| Reject a present `Response` issuer other than the IdP's entity ID. An omitted issuer is accepted with a supplied descriptor, or by the resolver only through the plaintext fallback | A successful response then gets the `Issuer` check that an error response gets, so no session is accepted from a `Response` whose `Issuer` names another entity. | Profiles §4.1.4.2, E17, Core §3.2.2 | Always |
| Compare only the `Issuer` value on the `Response` and each assertion. Accept any `Format` except for IdP lookup | A signature verified with the IdP's keys authenticates the assertion, so a matching issuer with a different `Format` still permits login. | Profiles §4.1.4.2, E17, E26 | Always |
| Require a successful solicited `Response` to carry the pending request ID in `InResponseTo`, compared after XML whitespace collapse | Otherwise an assertion with a matching bearer confirmation could complete a pending login inside a response whose own request correlation is missing or inconsistent. | Core §3.2.2, Profiles §4.1.4.3, E26 | Always |
| Reject a response-level `InResponseTo` on an unsolicited `Success` response, empty or not | Profiles §4.1.4.3 names only the bearer confirmation, and a reply tied to a request must pass the pending request's correlation checks. | Core §3.2.2, Profiles §4.1.5 | Always |
| Reject a supplied recipient endpoint that this SP does not publish as an `AssertionConsumerService` for the incoming binding | The URL is caller input, and the restriction keeps a value derived from the request from naming an endpoint this SP does not operate for that binding. | Core §3.2.2 | `SamlValidationContext::with_recipient_endpoint` |
| Without a supplied URL, expect the assertion consumer stored in the pending request in `finish_sso`, and the default `AssertionConsumerService` for the incoming binding in `accept_unsolicited_sso` | The library is not told which endpoint received the response. | Profiles §4.1.4.1, §4.1.5 | `SamlValidationContext::with_recipient_endpoint` |
| In `finish_sso`, require the session `RelayState` to equal the pending request's when the request supplied one, and accept none in place of an empty one | Bindings §3.5.5.2 warns that an attacker can swap the `RelayState` values of two valid POST responses. An empty value carries no state, and OpenSAML 5.3.0, PySAML2 7.5.5, and Keycloak 26.8.2 on HTTP-POST return none for it. | Bindings §3.4.3, §3.5.3, §3.5.5.2, CS-01 §2.3 | Always |

### Service provider: `accept_unsolicited_sso_with_resolver`

Code: `src/flow/response_issuer.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| For IdP lookup, require one `Issuer` with an omitted or `entity` `Format` and no qualifier or child element | The SP needs one usable key to select the credentials, and only an unqualified entity `Issuer` is that key. | Core §2.2.5, §8.3.6, Profiles §4.1.4.2, E17 | Always |

The resolver receives the `Issuer` even if it exceeds 1024 characters or
is not a URI. See [peer entity identifiers](identifiers.md#peer-entity-identifiers).

### Service provider: `SsoSession::scoped_attribute_violations`

Code: `src/model/attribute_scope.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Report unscoped and unauthorized values across all formats. With `SsoSession::check_attribute_scopes`, fail on any violation. Neither method requires a named attribute to be present | Applications choose which attributes they require and how to handle violations. | Subject Identifier §3.5.2 | After acceptance |

### Service provider: error responses

Code: `src/flow.rs`, `src/flow/error_response.rs`, `src/api/sp.rs`

The two diagnostic rows cover a non-success HTTP-POST or
HTTP-POST-SimpleSign `Response`, as the error response rules do.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Report a status other than `Success` as an error after the signature, `Issuer`, correlation, and `Destination` checks | A failed check then takes precedence over the peer's status, so an unrelated or tampered error response reports the check it fails. | Core §3.2.2.2, Profiles §4.1.4.3 | Always |
| Permit omission of `InResponseTo` on an error `Response`. Compare a present value with the pending request ID after XML whitespace collapse for solicited errors, empty or not. Skip correlation for unsolicited errors | Core §3.2.2 has a responder omit `InResponseTo` when it cannot read the request `ID`, a value for another request indicates a different exchange, and an unsolicited error has no pending request to compare with. | Core §3.2.2 | Always |
| Expose the diagnostic after issuer and recipient checks only if a response signature or detached SimpleSign signature covers it | The text must be attributable to the peer. | Core §3.2.2, Bindings §3.5.5.2, CS-01 §2.4 | Always |
| For solicited errors, expose the diagnostic only when `InResponseTo` and any requested `RelayState` match. For unsolicited errors, require an absent `InResponseTo` to expose it | The text is then attached only to an error attributable to the current exchange. | Core §3.2.2, Bindings §3.5.3, CS-01 §2.3 | Always |

<a id="status-shape"></a>

### Response recipient: `Status`

Code: `src/xml/status.rs`, `src/model/status.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Collapse XML whitespace in both `StatusCode` values before comparing or reporting them | Whitespace around an `xs:anyURI` does not change its value, so a padded code identifies the same outcome. | Core §3.2.2.2, `StatusCodeType`, XML Schema Part 2 §3.2.17, [§4.3.6](https://www.w3.org/TR/xmlschema-2/#rf-whiteSpace) | Always |
| Require one `Status` with one top-level `StatusCode`, at most one subordinate `StatusCode`, and a `Value` on each of them | The recipient learns the outcome only from these codes, so a response without a top-level code, or with two codes at one level, states no single outcome. | `StatusResponseType`, `StatusType`, `StatusCodeType`, Core §3.2.2.1 | Always |
| Reject an unknown top-level `StatusCode` as a protocol violation | `TopLevelStatusCode` can represent only the four outcomes that Core defines. | Core §3.2.2.2 | Always |

### Identity provider: `receive_sso` signatures and refusals

Code: `src/api/idp.rs`, `src/browser/input.rs`, `src/flow/response_issuer.rs`, `src/model/authn.rs`, `src/model/identifiers.rs`, `src/model/status.rs`, `src/model/validation.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Look up one direct assertion-namespace `Issuer` with an omitted or entity `Format`, no qualifiers or child elements, and a [peer entity ID](identifiers.md#peer-entity-identifiers) that `EntityId::try_new` accepts. Require an exact descriptor match | The IdP needs one key to select trusted SP metadata before it can verify the request. Lookup alone cannot authenticate the sender. | Profiles §4.1.4.1, Core §2.2.5, §8.3.6 | `receive_sso_with_resolver` |
| Refuse an `AuthnRequest` with more than one `NameIDPolicy` | Core §3.4.1.1 binds the identity provider to the requested policy, and reading one of two policies, or neither, could issue an identifier that the other excludes. | `AuthnRequestType`, Core §3.2.1, §3.4.1.1 | Always |
| Return no refusal data for an authenticated request that passes every refusal check and whose `ID` the replay cache already holds | `receive_sso` already returned the first copy for the application to answer, and Core §3.4.1.4 asks for one reply to a request. | Core §3.4.1.4 | `ReplayPolicy::RequireCache` |
| By default, do not compare the `AuthnRequest` `IssueInstant` with the clock | SAML sets no maximum age. A fixed window could reject a conformant request if the clocks differ. The cache detects a replay only while it holds the authenticated request's `ID`. | Core §1.3.3, §3.2.1, E92 | `RequestAgePolicy::Disabled` |
| Accept an `AuthnRequest` `IssueInstant` from now − `max_age` − past tolerance through now + future tolerance, inclusive. A positive `NotOnOrAfter` skew supplies the past tolerance, and a negative `NotBefore` skew supplies the future tolerance | With `ReplayPolicy::RequireCache`, retention longer than `max_age` plus both tolerances keeps an authenticated request's `ID` until the window closes. Unauthenticated requests are never stored. | Core §1.3.3, E92 | `SamlValidationContext::with_authn_request_age`, `RequestAgePolicy::Bounded` |
| Return an error, and no refusal data, for an unsigned request of a later major version that must be signed | Core §4.1.3.2 forbids the `Unsigned` refusal's `Requester` answer to a later major version, and a `VersionMismatch` answer would give refusal data for the content of a request that fails the signature policy. | Core §4.1.3.2, Profiles §4.1.4.1 | Always |
| Return an error, and no refusal data, for a `Version` that is not `major.minor` | Such a value names no version, so the identity provider cannot tell whether a SAML 2.0 `Response` may answer it. | Core §4.1.3, §4.1.3.2 | Always |
| Return an error, and no refusal data, before replay storage, for a request whose `ID` is not an `xs:NCName` | The `Response` and its bearer `SubjectConfirmationData` must carry the request `ID` as `InResponseTo`, which `StatusResponseType` and `SubjectConfirmationDataType` type as `xs:NCName`, so no `Response` can answer the request. The error comes before the identity provider signs the user in. Core §3.2.1 allows a responder not to answer an invalid request. | Core §3.2.1, §3.2.2 | Always |

[Shibboleth IdP 5.2.3](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.2.3/idp-conf-impl/src/main/resources/net/shibboleth/idp/flows/saml/saml-abstract-flow.xml#L17)
rejects a major version other than 2 before it verifies the signature, with
a local error page, and processes a later minor version, and
[SimpleSAMLphp 2.5.5](https://github.com/simplesamlphp/saml2-legacy/blob/v4.20.10/src/SAML2/Message.php#L159-L162)
throws on any `Version` other than `2.0`.
[crewjam/saml v0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/identity_provider_error_response.go#L208-L245)
answers `VersionMismatch`, when `SendErrorResponses` is set, only to a
request that passes its signature checks, and
[PySAML2 v7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L1029-L1044)
raises `VersionMismatch` after the signature check.

### Identity provider: `receive_sso` request fields

Code: `src/api/idp.rs`, `src/model/validation.rs`, `src/model/authn.rs`, `src/model/endpoint.rs`, `src/xml/profile.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Limit `ProxyCount` to `u32` and reject a namespace-qualified count in `AuthnRequest::scoping` | XML Schema permits larger counts. Report overflow and misleading attributes so callers cannot silently lose a limit | Core §3.4.1.2, `ScopingType` | When reading the scope |
| Read `ForceAuthn`, `IsPassive`, and `AllowCreate` as `xs:boolean` and both `AssertionConsumerServiceIndex` and `AttributeConsumingServiceIndex` as `xs:unsignedShort`. Collapse XML whitespace and refuse invalid values | The [typed receive policy](xml-schema-validation.md#receiver-typed-receive-operations) explains why each value must fit its type. | `AuthnRequestType`, `NameIDPolicyType`, XML Schema Part 2 §3.2.2, §3.3.23, §4.3.6 | Always |
| Reject a qualified `ForceAuthn`, `IsPassive`, `AssertionConsumerServiceIndex`, or `AttributeConsumingServiceIndex`, a qualified `Format`, `SPNameQualifier`, or `AllowCreate` on `NameIDPolicy`, and a qualified `Format`, `NameQualifier`, `SPNameQualifier`, or `SPProvidedID` on the requested `NameID` | A qualified attribute is not the SAML attribute of that name, and a reader that matches only the local name would take its value. | `AuthnRequestType`, `NameIDPolicyType`, `NameIDType` | Always |
| When checking `Destination` in `receive_sso`, reject a supplied receiving URL that is not published for the incoming binding, and several published URLs without an explicit one | The URL is caller input, so the restriction keeps a value derived from the request from naming an endpoint this identity provider does not operate for that binding, and without the URL the library cannot tell which of several published endpoints received the request. | Core §3.2.1 | `SamlValidationContext::with_recipient_endpoint` |
| Refuse an `AssertionConsumerServiceURL` that fails `EndpointUrl` validation | The browser bindings need an absolute HTTP(S) URL. The library excludes control characters and surrounding whitespace because it uses the original URL text for delivery. | Core §3.4.1, Bindings §3.5.4, §3.6.3 | Always |
| Accept a request that carries `AssertionConsumerServiceIndex` with `AssertionConsumerServiceURL`, `ProtocolBinding`, or both | Core §3.4.1 calls them mutually exclusive but gives the receiver no rule, and when the indexed endpoint has that location and binding, the request names one endpoint. [SSO generation](web-browser-sso-generation.md) records where the error `Response` to a request whose values disagree goes. | Core §3.4.1, Profiles §4.1.3.5, §4.1.4.1 | Always |

[OpenSAML 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/common/binding/impl/DefaultEndpointResolver.java#L114-L146),
which Shibboleth IdP 5.3.0 uses, and
[SimpleSAMLphp 2.5.5](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.5/modules/saml/src/IdP/SAML2.php#L215-L295)
accept an `AssertionConsumerServiceURL` with an index when one endpoint has
both values,
[crewjam/saml v0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/identity_provider.go#L1207-L1222)
uses the index,
[PySAML2 v7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L331-L345)
and [Keycloak 26.8.2](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/protocol/saml/SamlService.java#L489)
use the URL, and
[simplesamlphp/saml2 v6.3.5](https://github.com/simplesamlphp/saml2/blob/v6.3.5/src/XML/samlp/AuthnRequest.php#L84-L97)
rejects the request.

For `ProtocolBinding` with an index, the same four first named accept a pair
whose endpoint has that binding, and simplesamlphp/saml2 v6.3.5 rejects it.
For a pair that disagrees,
[SimpleSAMLphp 2.5.5](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.5/modules/saml/src/IdP/SAML2.php#L215-L295)
answers at the default endpoint,
[crewjam/saml v0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/identity_provider.go#L1207-L1233)
at the indexed endpoint, and
[PySAML2 v7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L313-L356)
and Shibboleth IdP raise an error before any `Response`.

### Identity provider: `RequestedAuthnContext`

Code: `src/model/authn_context.rs`, `src/xml/profile.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Refuse a second `RequestedAuthnContext` | Core §3.3.2.2.1 binds the identity provider to the requested context, and reading only one of the two could authenticate the user with a context that the other excludes. | `AuthnRequestType`, Core §3.2.1, §3.3.2.2.1 | Always |
| Refuse a `RequestedAuthnContext` without references or with both class and declaration references, and reject a reference in another namespace | Core §3.3.2.2.1 compares the resulting context with one ordered set of class references or of declaration references, and skipping a foreign reference would compare it with a set that the requester did not send. | `RequestedAuthnContextType`, Core §3.2.1, §3.3.2.2.1 | Always |
| Refuse a `Comparison` other than `exact`, `minimum`, `maximum`, and `better` | Core §3.3.2.2.1 gives each comparison its own rule, and reading another value as one of them could satisfy a requirement that the requester did not state. | `AuthnContextComparisonType`, Core §3.2.1, §3.3.2.2.1 | Always |
| Accept a relative context reference | A request that lists one next to an absolute reference can still be answered with the absolute one, also under `exact`. | Core §1.3.2 | Always |

### Identity provider: requested `Subject`

Code: `src/model/authn.rs`, `src/model/subject.rs`, `src/crypto/enc/decrypt.rs`, `src/xml/profile.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Refuse a second `Subject` or a second identifier in a requested `Subject`, and reject an identifier in a foreign namespace | Core §3.4.1.4 has the assertion `Subject` strongly match the requested one, so the request must name one principal, and skipping a foreign identifier would read the request as naming the presenter. | `AuthnRequestType`, `SubjectType`, Core §3.2.1, §3.4.1, §3.4.1.4 | Always |
| Accept and expose a `SubjectConfirmation` in the requested `Subject` | Accepting it keeps working a request that Core §3.4.1 allows, since Profiles §4.1.4.1 forbids it only to the service provider and gives the identity provider no rejection rule. | Core §3.4.1, Profiles §4.1.4.1 | Always |
| In an unauthenticated `AuthnRequest`, decrypt the requested `EncryptedID` only with AES-GCM | Anyone can submit altered ciphertext, and AES-GCM detects tampering that AES-CBC and Triple DES CBC cannot detect. | Profiles §4.1.4.1, E93, XML Encryption 1.1 §6.1.1 | Always |
| Keep a signed request's `EncryptedID` unread when its decrypted `NameID` holds encrypted content, has only XML whitespace, or breaks the protocol profile, an XML limit, or the `XmlPolicy` schema check, as when it does not decrypt, instead of refusing the request as malformed | The signer need not be the party that encrypted its CBC ciphertext, so a distinct answer would tell a service provider whether a plaintext it cannot read is well-formed, the oracle of XML Encryption 1.1 §6.1.1. The request still gets only an error response. | Core §1.3.1, §3.4.1.4, §6.2, E93, XML Encryption 1.1 §6.1.1 | Always |

The `SHOULD` in Core §6.2 as amended by E93 covers CBC-encrypted assertions
and assertions containing CBC ciphertext. It does not cover the requested
`Subject` of an `AuthnRequest`.

<a id="caller-duties-in-the-identity-provider"></a>

## Application duties

| Duty | Level | Section |
| --- | --- | --- |
| Service provider: choose a default destination for the browser after a successful unsolicited login | Recommended | Profiles §4.1.5 |
| Service provider: end the application session at the earliest `SessionNotOnOrAfter`, which `SsoSession::session_not_on_or_after` returns, unless the principal signs in again | Recommended | Profiles §4.1.4.3, E26 |
| Service provider: in a saml2int deployment, accept a scoped identifier only from an identity provider authorized to assert its scope, with `SsoSession::check_attribute_scopes` or a policy set another way | Mandatory | saml2int SDP-SP17 |
| Identity provider: treat the content of an unauthenticated `AuthnRequest` as advisory. `Received::authentication` reports `MessageAuthentication::Unauthenticated` when no verified signature covers the request | Mandatory | Profiles §4.1.4.1 |
| Identity provider: read an absent `AllowCreate`, or an absent `NameIDPolicy`, as `false`. `NameIdCreationRequest::Unspecified` and a `None` policy report the absence | Mandatory | Core §3.4.1.1, E14 |
| Identity provider: ignore `AllowCreate` in a request for the transient format | Recommended | Core §3.4.1.1, E14 |
| Identity provider: never proxy at zero. If direct authentication is impossible at zero, return `Responder`. The second-level `ProxyCountExceeded` is optional | Mandatory | Core §3.4.1.2, §3.4.1.5.1, E65 |
| When proxying to a SAML provider, reduce a positive count by at least one, keep all listed providers in order, and preserve or strengthen request constraints except `NameIDPolicy` | Mandatory | Core §3.4.1.5.1 |
| Set a proxy limit when the original request omitted it | Recommended | Core §3.4.1.5.1 |

[Browser bindings](browser-bindings.md#application-duties) covers redirects
and response content derived from `RelayState`, including after unsolicited login.
[Metadata and replay](metadata-and-replay.md#onetimeuse-application-duties)
keeps the `OneTimeUse` duties for the returned session, and
[identifiers](identifiers.md#application-duties) the duty to check the scope
of a subject identifier. The identity provider's authentication and error
decisions are in
[SSO generation](web-browser-sso-generation.md#not-implemented).

<a id="not-implemented-in-the-service-provider"></a>
<a id="not-implemented-in-the-identity-provider"></a>

## Not supported

- Service provider: the check of the bearer `Address` against the client
  address. Optional, Profiles §4.1.4.3. The address that the identity
  provider recorded and the one the service provider sees can differ for the
  same user agent, behind a proxy, NAT, or a dual-stack network, and only the
  application knows which proxy to trust. `SsoSession::subject_confirmations`
  returns each `SubjectConfirmation` as XML for an application that checks
  it.
- Service provider: confirmation by holder-of-key, sender-vouches, or another
  method than bearer. The
  [SAML V2.0 Holder-of-Key Web Browser SSO Profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-holder-of-key-browser-sso.html)
  defines a holder-of-key login, and E26 leaves other confirmation methods
  outside this profile. The service provider confirms an assertion only by a
  bearer `SubjectConfirmation`.
- Service provider: the content of `Advice`. Optional, Core §2.6.1. An
  assertion in `Advice` can come from another issuer, with its own signature
  and conditions that no check of the service provider covers. An assertion
  nested inside the selected one is also a shape that XML signature wrapping
  uses, so reading it would need its own coverage check. Core §2.6.1 lets an
  application ignore `Advice` without changing the meaning or validity of the
  assertion. The service provider accepts the shape, reads nothing from
  `Advice`, and consumes only assertions that are direct children of the
  `Response`.
- Both roles: the identifier in a `BaseID`, and in an `EncryptedID` that
  carries a `BaseID` or an `Assertion`, as
  [identifiers](identifiers.md#not-supported) records. Decoding a `BaseID` in
  a requested `Subject` is Optional, Core §3.4.1. An `EncryptedID` that
  carries a `BaseID` or an `Assertion` is Optional, Core §2.2.4.
- Service provider: a successful `Response` by HTTP-Artifact without an XML
  signature. Optional, Profiles §4.1.3.5, §4.1.4.4, E93. The [HTTP-Artifact response](web-browser-sso-artifact.md#not-supported)
  record says what each side does instead.
- Identity provider: reading request `Conditions`. Optional, Core §3.4.1.
- Identity provider: proxying the request. Optional, Core §3.4.1.5.
  `Scoping` alone cannot establish that forwarding is safe. The crate
  does not expose request `Conditions` or the upstream assertion's
  `ProxyRestriction` (Core §2.5.1.6). Stop if you cannot enforce them.
  Use trusted metadata to select a peer. Never follow a requester-supplied
  `Loc` or `GetComplete` automatically.
