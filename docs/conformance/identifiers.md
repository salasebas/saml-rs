# SAML-defined identifiers

Both roles write their own entity identifiers, generate `ID` values, and
read peer identifiers in typed flows. The IdP issues a `NameId` and the
attributes in `SsoAssertion::attributes`. The SP reads them from `SsoSession`.
The same name identifier rules apply to
[name identifier management](name-id-management.md) and
[Single Logout](single-logout.md). The crate claims neither operational mode.

Normative text is Conformance Requirements §3.3, Core §1.3, §2.2, §2.7.2,
§2.7.3, §8.2, and §8.3, Profiles §8.1, and Metadata §2.2.1, as corrected by
Approved Errata 05 E49, E51, E55, E60, E78, and E86, and the
[Subject Identifier Attributes Profile](https://docs.oasis-open.org/security/saml-subject-id-attr/v1.0/cs01/saml-subject-id-attr-v1.0-cs01.html)
(Committee Specification 01). A URI reference, such as a `Format`, is read as
an `xs:anyURI` (XML Schema 1.0 Part 2 §3.2.17 and §4.3.6) with the escaping
of [XLink 1.0 §5.4](https://www.w3.org/TR/2001/REC-xlink-20010627/#link-locators),
RFC 2396, and RFC 2732.

<a id="encrypted-identifiers-and-attributes"></a>

The statuses hold on builds with a crypto provider. A build without one
neither encrypts nor decrypts identifiers and attributes. Its configuration
builders refuse `IdentifierEncryptionPolicy::EncryptIdentifiers` and
`AttributeEncryptionPolicy::EncryptAttributes`.

## Support

### Attributes

The identity provider writes attributes in the assertion of a `Response`, and
the service provider reads them. The service provider can publish
`RequestedAttribute` in [its metadata](metadata-and-replay.md). The [attribute query requester](attribute-query.md) writes
one URI-named `Attribute` without values in an
`AttributeQuery`.

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| `Attribute` with a `Name` in an `AttributeStatement` | Core §2.7.3.1 | Supported | Supported |
| The `unspecified`, `uri`, and `basic` name formats | Conformance §3.3, Core §8.2 | Supported | Supported |
| The Basic attribute profile: a `basic` name, and an `xsi:type` from XML Schema Part 2 §3 on each value | Profiles §8.1, E51 | Supported | Supported |
| Another `NameFormat` URI, or an omitted `NameFormat`, which means `unspecified` | Core §2.7.3.1 | Supported | Supported |
| `FriendlyName` | Core §2.7.3.1 | Supported | Supported |
| `EncryptedAttribute` | Core §2.7.3.2 | Supported | Supported |
| The `subject-id` attribute | Subject Identifier §3.3 | Supported | Supported |
| The `pairwise-id` attribute | Subject Identifier §3.4 | Supported | Supported |
| An `AttributeValue` whose content is a `NameID`, the SAML 2.0 form of `eduPersonTargetedID` | Core §2.7.3.1.1, §2.2.3 | Supported | Supported |

`Attribute::from_inet_org_person`, `Attribute::from_inet_org_person_text`, and `Attribute::inet_org_person_name`
use the SAML 2 names in [Shibboleth IdP 5.3.0's inetOrgPerson rules](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/module/conf/attributes/inetOrgPerson.xml#L13-L559).
The rules use the `uri` format, even for `postOfficeBox`, whose name is
`urn:mace:dir:attribute-def:postOfficeBox`.
These helpers map names only. The [X.500/LDAP profile](idp-sp-operational-modes.md#attribute-profiles)
requires the [LDAP constructors](#ldap-directory-values) to write `x500:Encoding`.

Metadata carries the `subject-id:req` requirement and the scope declarations
of Subject Identifier §3.5, as the
[metadata extensions](metadata-and-replay.md#metadata-extensions) show.

<a id="attribute-values-that-the-identity-provider-writes"></a>

### Attribute values

`Attribute::text` and `AttributeNameFormat::text` create one `AttributeValue::Text` per string in iteration order.
By default the IdP writes `AttributeValue::Text` as escaped `xs:string` text and
`AttributeValue::NameId` as a `NameID` element. Use `AttributeValue::from`
to convert a `NameId`. The SP distinguishes text, null, a `NameID`, and
other structured content. It preserves the XML of structured values.

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| A simple datatype outside the Basic and LDAP writers, declared with `xsi:type` | Core §2.7.3.1.1 | Not supported | [Partial](#received-simple-datatypes) |
| Structured content defined in an extension schema | Core §2.7.3.1.1 | Not supported | Supported |
| A null value: an empty `AttributeValue` with `xsi:nil` set to `true` or `1` | Core §2.7.3.1.1 | Supported | Supported |

### Name identifiers

The SP can request a subject in an `AuthnRequest`. The IdP reads that
identifier and issues the assertion subject in a `Response` for the SP.
Both roles read and write name identifiers in `LogoutRequest` and
`ManageNameIDRequest`. Neither writes a transient identifier in a
[`ManageNameIDRequest`](name-id-management.md#turning-the-protocol-on).

| Feature | Section | Identity provider writes | Identity provider reads | Service provider writes | Service provider reads |
| --- | --- | --- | --- | --- | --- |
| `NameID` | Core §2.2.3 | Supported | Supported | Supported | Supported |
| `NameQualifier`, `SPNameQualifier`, and `SPProvidedID` | Core §2.2.2 | Supported | Supported | Supported | Supported |
| An omitted `Format`, which means `unspecified` | Core §2.2.2, E60 | Supported | Supported | Supported | Supported |
| The `unspecified`, `emailAddress`, `X509SubjectName`, `WindowsDomainQualifiedName`, and `kerberos` formats | Conformance §3.3, Core §8.3.1 to §8.3.5 | Supported | Supported | Supported | Supported |
| The `entity` format | Conformance §3.3, Core §8.3.6 | Supported | Supported | Supported | Supported |
| The `persistent` format | Conformance §3.3, Core §8.3.7 | Supported | Supported | Supported | Supported |
| The `transient` format | Conformance §3.3, Core §8.3.8 | Supported | Supported | Supported | Supported |
| Another `Format` URI | Core §2.2.2 | Supported | Supported | Supported | Supported |
| `EncryptedID` that carries a `NameID` | Core §2.2.4 | Supported | Supported | Supported | Supported |
| The identifier in a `BaseID` | Core §2.2.1 | Not supported | Not supported | Not supported | Not supported |
| The identifier in an `EncryptedID` that carries a `BaseID` or an `Assertion` | Core §2.2.4 | Not supported | Not supported | Not supported | Not supported |

### Entity and generated identifiers

| Feature | Section | Identity provider | Service provider |
| --- | --- | --- | --- |
| The provider's own entity identifier, written as `entityID` and `Issuer` | Core §2.2.5, §8.3.6, Metadata §2.2.1 | Supported | [Partial](../../interop/spid/issuer.md) with `StartSso::spid_issuer`, supported otherwise |
| A peer's entity identifier, read from metadata and `Issuer` | Core §2.2.5, §8.3.6, Metadata §2.2.1 | Supported | Supported |
| The `ID` of each request, response, and assertion the provider writes | Core §1.3.4 | Supported | Supported |
| The value of each `SessionIndex` on an `AuthnStatement` | Core §2.7.2 | Supported | — |

## Partial support

### LDAP directory values

The [X.500/LDAP Attribute Profile §§2.3 to 2.5](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-x500-cs-01.pdf)
applies when the application selects LDAP encoding in assertions or metadata.

| Rule | Level | Section | API |
| --- | --- | --- | --- |
| Write an OID URN with URI name format and `x500:Encoding="LDAP"` on `Attribute` | Mandatory | §§2.3, 2.4 | `Attribute::ldap_text`, `Attribute::ldap_binary` |
| Write UTF-8 string syntaxes as `xs:string` and other syntaxes as `xs:base64Binary` without the LDAP OCTET STRING wrapper | Mandatory | §2.5 | The caller selects the constructor by directory syntax |
| Use a defined descriptor if supplying a friendly name | Recommended | §2.3 | Caller via `with_friendly_name` |
| Compare names under RFC 3061 and values under the directory matching rules | Mandatory | §§2.3.1, 2.5 | Caller |

The crate checks numeric OID syntax. It does not resolve the OID, transfer
tagging options, validate directory-specific syntax or implement directory
matching. Generic lookup uses exact names. Rust equality ignores the
encoding and declared types. No LDAP connection is involved.

XML 1.0 §2.2 excludes characters outside the `Char` production. As library
policy, issuance also rejects carriage returns that XML would normalize
and nonempty whitespace-only strings. The explicit readers require the
URI format, an OID URN, the
marker on every merged occurrence and the expected expanded type on every
value. Binary decoding accepts XML whitespace. A failed check stops
LDAP decoding and leaves generic receipt unchanged.
To reissue, decode and construct a new LDAP attribute. Generic writers
ignore received hints.

The [interop tests](../../src/tests/attribute_value_content.rs) use §2.7's
`givenName` example and a JPEG header fragment. OpenSSL Base64 encodes
the five bytes `ff d8 ff e0 00` as `/9j/4AA=`. E48 and §2.5 agree on
excluding the outer tag and length.

### Received simple datatypes

- **Supported:** the service provider reads a value of any declared simple
  type as `AttributeValue::Text`, with its text as received.
  `Attribute::declared_type(index)` reports the namespace URI and local
  name of a resolvable `xsi:type`, including unknown types, in assertions
  and metadata. `Attribute::values_with_types()` pairs each value with
  that hint. A missing or invalid name gives no hint.
  [Exclusive canonicalization](https://www.w3.org/TR/xml-exc-c14n/#sec-Limitations)
  can omit a namespace used only in a value. Never base authorization on
  the hint.
- **Not supported:** generic receipt does not convert the text or validate it
  against the declared type. Writers ignore the hint. The reader also
  discards namespace bindings for the content of an
  `xs:QName`. Two values of `p:member` read alike even if `p` refers to
  different namespaces.

## Rules

<a id="attribute-names-and-name-formats"></a>

### Identity provider: `SsoAssertion::attributes`

Code: `src/idp/login_response.rs`, `src/model/attributes.rs`, `src/xml/name.rs`, `src/xml/any_uri.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject a written `NameFormat` that is not an absolute URI reference | Mandatory | Core §1.3.2 | Always |
| Reject a `basic` attribute name that is not an `xs:Name` | Mandatory | Core §8.2.3 | Always |
| Declare `xsi:type="xs:string"` on each value of a `basic` attribute with only text or null values. An attribute with a `NameId` value is outside the Basic attribute profile, whose values take XML Schema simple types | Mandatory | Profiles §8.1.4, E49, E51 | Always |
| Reject a `uri` attribute name that is not an absolute URI reference, checked as written, without whitespace collapse | Mandatory | Core §1.3.2, §8.2.2, `AttributeType` | Always |
| Reject a written `Name`, `FriendlyName`, or nonempty value with no non-whitespace character | Mandatory | Core §1.3.1, §2.7.3.1.1, `AttributeType` | Always |
| Omit `AttributeStatement` when the assertion has no attributes | Mandatory | Core §2.7.3, `AttributeStatementType` | Always |
| Omit `AttributeValue` for an attribute without values | Mandatory | Core §2.7.3.1 | Always |
| Write each value as its own `AttributeValue` | Recommended | Core §2.7.3.1 | Always |
| Write empty text as an empty `AttributeValue` without `xsi:nil` | Mandatory | Core §2.7.3.1.1 | Always |
| Write a null value as an empty `AttributeValue` with `xsi:nil="true"` | Mandatory | Core §2.7.3.1.1 | `SsoAssertion::allow_null_attribute_values` |
| When an attribute has several values and any declares `xsi:type`, give every value the same datatype. The writer declares `xs:base64Binary` for LDAP binary values and `xs:string` for other typed values | Mandatory | Core §2.7.3.1, E49 | Always |
| Write a `FriendlyName`, XML-escaped, only when the caller sets one | Optional | Core §2.7.3.1 | `Attribute::with_friendly_name` |
| Write a `NameId` value as the one `NameID` child of its `AttributeValue`, under the [`NameId` rules](#issued-name-identifiers), and write no `xsi:type` on any value of that attribute | Optional | Core §2.7.3.1, §2.7.3.1.1, §2.2.3, E49 | `AttributeValue::from` |
| Write no `AttributeStatement` in an error `Response` | Mandatory | Profiles §4.1.4.2 | Always |

<a id="service-provider-attribute-values"></a>

### Service provider: `SsoSession::attributes`

Code: `src/model/attributes.rs`, `src/model/attribute_value.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject an accepted `<Attribute>` without an unqualified `Name` | Recommended | `AttributeType`, Profiles §4.1.4.3, E26 | Always |
| Reject an `AttributeValue` whose `xsi:nil` is not an `xs:boolean`, or is true on an element with text or child elements | Recommended | Core §2.7.3.1.1, XML Schema Part 1 §3.3.4, Profiles §4.1.4.3, E26 | Always |
| Read an `AttributeValue` whose `xsi:nil` is `true` or `1` as `AttributeValue::Null`, and an empty one without it as the empty string | Mandatory | Core §2.7.3.1.1, XML Schema Part 1 §2.6.2 | Always |
| Read an `AttributeValue` that has child elements as element content, never as its text | Mandatory | Core §2.7.3.1.1, `AttributeValue` of type `anyType` | Always |
| Read the `FriendlyName` of an accepted `<Attribute>`, also one decrypted from an `<EncryptedAttribute>`, as sent | Optional | Core §2.7.3.1 | Always |
| Match the `Name` in `Attributes::by_name`, never the `FriendlyName`. `Attributes::by_friendly_name` is a separate lookup | Mandatory | Core §2.7.3.1 | Always |
| Find an attribute by its `Name` and `NameFormat`, reading an omitted `NameFormat` as `unspecified` and comparing the format after XML Schema whitespace collapse | Optional | Core §2.7.3.1, E49 | `Attributes::get_by_name_and_format`, `Attributes::in_format` |
| Read an `AttributeValue` whose content is a `NameID` as `AttributeValue::NameId`, which `AttributeValue::name_id` also returns. Read its `Format` with XML Schema whitespace collapse, and its value and qualifiers as sent | Optional | Core §2.7.3.1.1, §2.2.3, `NameIDType` | Always |

<a id="subject-identifier-attributes"></a>
<a id="identity-provider"></a>

### Identity provider: `SubjectId`, `PairwiseId`

Code: `src/model/subject_identifier.rs`, `src/idp/login_response.rs`

`Attribute::from(SubjectId)` and `Attribute::from(PairwiseId)` supply the
profile name and format, and `SsoAssertion::attributes` writes them. The
writer applies these rows to every attribute with either profile name and the
`uri` or `unspecified` `NameFormat`, or none.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write the profile's `subject-id` or `pairwise-id` name with the `uri` `NameFormat` | Mandatory | Subject Identifier §3.3, §3.4 | Always |
| Write each of these attributes at most once per assertion, with exactly one value | Mandatory | Subject Identifier §3.2, §3.3.1, §3.4.1 | Always |
| Write a `uniqueID@scope` value. Each part starts with an ASCII letter or digit and has 1 to 127 characters. The unique ID also allows `=` and `-`. The scope also allows `-` and `.` | Mandatory | Subject Identifier §3.3.1, §3.4.1 | Always |
| Omit `xsi:type` from these values | Recommended | Subject Identifier §3.3.1, §3.4.1 | Always |
| Write the scope in lowercase | Recommended | Subject Identifier §3.3.1, §3.5.2 | Unless `IdpConfigBuilder::allow_uppercase_scopes` is set |
| Write the unique ID entirely in uppercase or entirely in lowercase | Recommended | Subject Identifier §3.3.1, §3.4.1 | Always |

<a id="service-provider"></a>

### Service provider: `SsoSession::subject_id`, `SsoSession::pairwise_id`

Code: `src/model/subject_identifier.rs`

These accessors interpret the attributes in an accepted assertion. The raw
values remain in `SsoSession::attributes`.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Remove leading and trailing XML whitespace before parsing an identifier value | Mandatory | Subject Identifier §3.3.1, §3.4.1 | Always |
| Compare identifier values without regard to ASCII case. The value returned by `as_str` preserves its case | Mandatory | Subject Identifier §3.3.1, §3.4.1 | Always |

The [application duties](#application-duties) say when publication is mandatory.
An identity provider can [publish scope declarations](metadata-and-replay.md#idp-scope-declarations)
under §4.1. A service provider can publish
[`subject-id:req`](metadata-and-replay.md#entity-attributes) and
[check an accepted session](web-browser-sso-acceptance.md#scoped-attributes)
under §4.2.

<a id="name-identifier-formats"></a>

### Identity provider and service provider: written `Format`

Code: `src/model/subject.rs`, `src/xml/any_uri.rs`, `src/idp.rs`, `src/sp.rs`, `src/logout/creation.rs`, `src/name_id_management/xml.rs`, `src/metadata/generate.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject a written `Format` that is not an absolute URI reference, in a `Response`, an `AuthnRequest` `NameID` or `NameIDPolicy`, a `LogoutRequest`, a `ManageNameIDRequest`, and metadata `NameIDFormat` | Mandatory | Core §1.3.2 | Always |

<a id="issued-name-identifiers"></a>

### Identity provider: `NameId` in a `Response`, a `LogoutRequest`, or a `ManageNameIDRequest`

Code: `src/model/subject.rs`, `src/model/attributes.rs`, `src/config/descriptors.rs`, `src/entity.rs`, `src/idp.rs`, `src/logout/creation.rs`, `src/name_id_management/xml.rs`

These rules cover each message's `NameID`, the `NewID` in a
`ManageNameIDRequest`, and `NameID` attribute values in a `Response`.
The 256-character and 1024-character limits count Unicode scalar values.
The IdP selects the limit after collapsing XML whitespace in the format.
If the issued `NameId` omits its format, the IdP uses its first configured
format. An attribute value keeps its own `Format` or omits it.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write only XML characters in the value, `NameQualifier`, `SPNameQualifier`, `SPProvidedID`, and `NewID` | Mandatory | [XML 1.0 §2.2](https://www.w3.org/TR/xml/#charsets) | Always |
| Reject a value, `NameQualifier`, `SPNameQualifier`, `SPProvidedID`, or `NewID` with no character other than XML whitespace | Mandatory | Core §1.3.1, XML 1.0 §2.3 | Always |
| Generate a transient value under the [generated-ID rules](#generated-message-and-assertion-identifiers) | Mandatory | Core §8.3.8, §1.3.4 | `NameId::generate_transient` |
| Generate a persistent value with no discernible correspondence to the subject, unique among those the identity provider issues for a service provider or affiliation | Mandatory | Core §8.3.7, E86 | `NameId::generate_persistent` |
| Reject a transient value of more than 256 characters in a `Response` or a `LogoutRequest` | Mandatory | Core §8.3.8 | Always |
| Reject a persistent value of more than 256 characters, in `NameId::persistent` and in each of these messages | Mandatory | Core §8.3.7 | Always |
| Reject an `entity` `NameID` whose value or `NewID` is not an absolute URI reference of at most 1024 characters, or that has `NameQualifier`, `SPNameQualifier`, or `SPProvidedID` | Mandatory | Core §8.3.6, §1.3.2 | Always |

A requested `NameIDPolicy` `SPNameQualifier` is checked as in
[Web Browser SSO generation](web-browser-sso-generation.md#identity-provider-response).

### Service provider: `NameId` in an `AuthnRequest`

Code: `src/model/subject.rs`, `src/sp/authn_request.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject a requested persistent identifier longer than 256 characters | Mandatory | Core §8.3.7 | `StartSso::require_subject` |
| Reject a requested `entity` identifier with qualifiers or a value that is not an absolute URI reference of at most 1024 characters | Mandatory | Core §8.3.6, §1.3.2 | `StartSso::require_subject` |
| Apply the [issued identifier](#issued-name-identifiers) XML character rule to the requested identifier | Mandatory | XML 1.0 §2.2 | `StartSso::require_subject` |
| Reject a requested identifier whose value or any qualifier contains only XML whitespace | Mandatory | Core §1.3.1, XML 1.0 §2.3 | `StartSso::require_subject` |

<a id="service-provider-name-id-strings"></a>

### Service provider: `NameId` in a `LogoutRequest` or a `ManageNameIDRequest`

Code: `src/model/subject.rs`, `src/logout/creation.rs`, `src/name_id_management/xml.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject a value, `NameQualifier`, `SPNameQualifier`, `SPProvidedID`, or `NewID` with no character other than XML whitespace, also in a `NameId` taken from an accepted assertion | Mandatory | Core §1.3.1, XML 1.0 §2.3 | Always |
| Before signing or encryption, reject an `entity` `NameID` that has `NameQualifier`, `SPNameQualifier`, or `SPProvidedID` or whose value is not an absolute URI reference of at most 1024 characters | Mandatory | Core §8.3.6, §1.3.2 | Always |

[`SsoSession::logout_subject`](single-logout.md#logout-subject) returns
`None` for an empty `NameID` or one containing only XML whitespace.
It preserves empty and whitespace-only qualifiers so an IdP
`LogoutRequest` can still match the session.

<a id="entity-identifiers"></a>

### Identity provider and service provider: `SpConfigBuilder::build`, `IdpConfigBuilder::build`, `generate_sp_metadata`, `generate_idp_metadata`

Code: `src/config/descriptors.rs`, `src/metadata/generate.rs`, `src/xml/any_uri.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject an own entity identifier that is not an absolute URI reference of at most 1024 characters, read as an `xs:anyURI`, which allows an inner space | Mandatory | Core §8.3.6, §1.3.2, Metadata §2.2.1, `entityIDType` | Always |

### Identity provider and service provider: received `Issuer`

Code: `src/xml/protocol_element.rs`, `src/flow/response_issuer.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Compare a received `Issuer` with the expected entity ID exactly, including in SOAP | Mandatory | Core §1.3.1, `NameIDType` | Always |

<a id="generated-message-and-assertion-identifiers"></a>

### Identity provider and service provider: generated `ID` values

Code: `src/entity.rs`

Each request, response, and assertion gets a 41-character `xs:ID`.
The crate prefixes 160 random bits in hexadecimal with `_`.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Generate an `xs:ID` with a pairwise collision probability of at most 2^-128 | Mandatory | Core §1.3.4 | Always |
| Keep the pairwise collision probability at most 2^-160 | Recommended | Core §1.3.4 | Always |

### Identity provider: `SessionIndex` of a login `Response`

Code: `src/idp.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Use the enclosing assertion's `ID` as each `SessionIndex`, so that the value cannot correlate the principal's activity across session participants | Recommended | Core §2.7.2 | Always |

Whether the identity provider writes a `SessionIndex` is a
[Web Browser SSO generation](web-browser-sso-generation.md#identity-provider-response)
rule: Profiles §4.1.4.2 requires one when the identity provider supports
Single Logout.

## Library policies

### Identity provider: `SsoAssertion::attributes`

Code: `src/model/attributes.rs`, `src/idp/login_response.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Map local `inetOrgPerson` names to Shibboleth SAML 2 names with the `uri` format | Applications can issue the same name and format that Shibboleth IdP publishes without maintaining a second copy of its rules. | Core §8.2.2 | `Attribute::from_inet_org_person`, `Attribute::from_inet_org_person_text` |
| Reject a null value by default | Forwarding attributes from a session can lose the distinction between null and empty text at the peer. For example, [crewjam 0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/samlsp/session_jwt.go#L142-L153) maps both to empty text in JWT sessions. | Core §2.7.3.1.1 | Unless `SsoAssertion::allow_null_attribute_values` |
| Reject `AttributeValue::Structured` | The writer cannot reproduce arbitrary element content. Rejecting the response prevents sending it as empty text. | Core §2.7.3.1.1 | Always |

<a id="service-provider-attribute-value-policies"></a>

### Service provider: `SsoSession::attributes`

Code: `src/model/attributes.rs`, `src/model/attribute_value.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Map a Shibboleth `inetOrgPerson` name only with the `uri` format | A fallback for `unspecified` could assign two distinct attributes to the same local field. | Core §2.7.3.1, E49, §8.2.2 | `Attribute::inet_org_person_name` |
| Accept `Name=""`, and a `basic` name that is not an `xs:Name` | A response with such an attribute, such as a `basic` attribute named `given name`, still logs the principal in with all its attributes. | Core §8.2.3, `AttributeType` | Always |
| Read a SAML `NameID` that is the only child of its `AttributeValue`, apart from XML whitespace, as `AttributeValue::NameId`, like the `NameID` of an assertion `Subject`. Report other element content as `AttributeValue::Structured` with its standalone XML | An `eduPersonTargetedID` value, and a structured value that the application never reads, keep the login working, and element content never reads like a text or null value. | Core §2.7.3.1.1 | Always |
| Collapse XML whitespace in a received `NameFormat` and preserve the parsed `Name` | Lookup respects the `whiteSpace` facet of each type, `collapse` for `xs:anyURI` and `preserve` for `xs:string`. | `AttributeType`, E49, XML Schema Part 2 §3.2.1, §3.2.17, §4.3.6 | Always |
| Report a received `NameFormat` whether or not it is an absolute URI reference | An attribute with a relative `NameFormat`, such as `local-format`, still reaches the caller with that format. | Core §1.3.2 | Always |
| Expose the expanded `xsi:type` of a text value separately from its text | A caller can distinguish integer `42` from string `42`, as [Spring Security 7.2.0](https://github.com/spring-projects/spring-security/blob/7.2.0/saml2/saml2-service-provider/src/main/java/org/springframework/security/saml2/provider/service/authentication/BaseOpenSamlAuthenticationProvider.java#L506-L522) does. Text access follows the [Shibboleth SP 3.6.1 default decoder](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/StringAttributeDecoder.cpp#L98-L105). | Core §2.7.3.1.1, E49, XML Schema Part 2 §3.2.18 | `Attribute::declared_type` |
| Merge `<Attribute>` elements with the same `Name` and `NameFormat` into one `Attribute`, in document order, whatever their `FriendlyName` values. Treat an omitted `NameFormat` as `unspecified`, and report the `NameFormat` and `FriendlyName` of the first element | E49 identifies an attribute by `NameFormat` and `Name` together, and the standard does not define how repeated elements combine. | Core §2.7.3.1, E49 | Always |

[ruby-saml 1.18.1](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/onelogin/ruby-saml/response.rb#L170-L185),
[simplesamlphp/saml2 6.3.5](https://github.com/simplesamlphp/saml2/blob/v6.3.5/src/XML/saml/AttributeValue.php#L97-L128),
and [crewjam/saml 0.6.3](https://github.com/crewjam/saml/blob/v0.6.3/schema.go#L1875-L1891)
also read a null value apart from the empty string and read a `NameID` child
of a value. [Shibboleth SP 3.5.0](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/shibsp/attribute/StringAttributeDecoder.cpp#L100-L110)
skips a string value with child elements, and its
[`NameID` decoder](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/shibsp/attribute/NameIDAttributeDecoder.cpp#L120-L148)
reads the `NameID` child.

### Service provider: `SsoSession::subject_id`, `SsoSession::pairwise_id`

Code: `src/model/subject_identifier.rs`, `src/model/attributes.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Match each attribute by its profile name and the `uri` format. Also accept an omitted or `unspecified` format for that name | An identity provider that sends these attributes with the `unspecified` format, or with none, still has its identifiers read. | Subject Identifier §3.3, §3.4, Core §2.7.3.1 | Always |
| Require exactly one value across matching attributes, a text value in the profile grammar, when the caller reads the identifier | The typed accessor needs one identifier. | Subject Identifier §3.2, §3.3.1 | Always |
| Read a received identifier by its text regardless of `xsi:type` | Subject Identifier §3.3.1 sets the `xsi:type` rule for the identity provider. The profile grammar, checked on the text, admits no character that a declared type such as `xs:token` reads differently, so a value labelled with that type still identifies the subject. [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/configs/attribute-map.xml#L12-L18) reads both identifiers with its [scoped decoder](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/ScopedAttributeDecoder.cpp#L115-L117), which also reads the text whatever its type. | Subject Identifier §3.3.1 | Always |

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/resolver/impl/XMLAttributeExtractor.cpp#L516-L543)
maps an attribute with an omitted or `unspecified` `NameFormat` that has no
rule of its own to the rule configured for the `uri` format.

### Identity provider: `NameId` in a `Response`, a `LogoutRequest`, or a `ManageNameIDRequest`

Code: `src/model/subject.rs`, `src/config/descriptors.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject an `entity` value that the `anyURI` whitespace collapse would change | A peer compares the value with an entity ID without collapsing it, so a value that collapse would change matches no entity ID. | Core §8.3.6 | Always |
| Accept a caller-supplied persistent or transient value without checking randomness, opacity, or reassignment | The crate cannot check those properties on a value it did not generate. | Core §8.3.7, §8.3.8 | `NameId::new` |

<a id="service-provider-request-policy"></a>

### Service provider: `NameId` in a `LogoutRequest` or a `ManageNameIDRequest`

Code: `src/logout/creation.rs`, `src/name_id_management/xml.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject an `entity` value that `anyURI` whitespace collapse would change | Changing the value would break strong matching against the issued identifier. The SP applies the same whitespace rule as the IdP. | Core §3.3.4, §8.3.6 | Always |
| Write a persistent value over 256 characters unchanged, and do the same for a transient value in a `LogoutRequest` | A `LogoutRequest` must repeat the identifier the identity provider issued, identical under Core §3.3.4, and a `ManageNameIDRequest` must name it as both providers know it, so a session accepted with such an identifier can still be logged out or managed. | Conformance §3.3, Core §3.3.4, §3.6.1, §8.3.7, §8.3.8, Profiles §4.4.4.1 | Always |

In a `LogoutRequest`, [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/handler/impl/SAML2LogoutInitiator.cpp#L528-L562),
the [SimpleSAMLphp 2.5.5 service provider](https://github.com/simplesamlphp/simplesamlphp/blob/v2.5.5/modules/saml/src/Auth/Source/SP.php#L1076-L1102),
and [PySAML2 7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L1093-L1160)
also send the session's `NameID` without these value checks, and PySAML2 writes the
[`ManageNameIDRequest` `NameID`](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L1278-L1330)
it is given the same way.
[simplesamlphp/saml2 6.3.5](https://github.com/simplesamlphp/saml2/blob/v6.3.5/src/XML/saml/NameID.php#L60-L67)
refuses an `entity` `NameID` with a qualifier when it parses one, so it holds no session that would need it.

<a id="identity-provider-and-service-provider-ssosessionname_id-logoutrequestname_id-requestedsubjectname_id-nameidpolicyformat-managenameidrequestname_id-1"></a>

### Identity provider and service provider: `SsoSession::name_id`, `LogoutRequest::name_id`, `RequestedSubject::name_id`, `NameIdPolicy::format`, `ManageNameIdRequest::name_id`

Code: `src/model/extract.rs`, `src/model/authn.rs`, `src/name_id_management.rs`, `src/config/algorithms.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Collapse XML whitespace in the `Format` of a received `NameID` in an assertion subject, `LogoutRequest`, `AuthnRequest` subject, or `ManageNameIDRequest`, and of a `NameIDPolicy` in an `AuthnRequest` | Surrounding whitespace leaves the same `xs:anyURI` value, so the caller gets the same format. | `NameIDType`, `NameIDPolicyType`, XML Schema Part 2 §3.2.17, §4.3.6 | Always |
| Accept a received `Format` that is not an absolute URI reference, and report it | A message whose `NameID` or `NameIDPolicy` has a relative `Format`, such as `local-format`, is still processed, and the caller still sees that format. | Core §1.3.2 | Always |
| Accept a received persistent or transient `<NameID>` that misses the producer rules, including one over 256 characters | A principal whose identity provider issued such an identifier, such as a persistent value over 256 characters, still logs in, and a logout or management request that repeats it unchanged is still accepted. | Conformance §3.3, Core §8.3.7, §8.3.8 | Always |

### Identity provider and service provider: `NameId::strongly_matches`

Code: `src/model/subject.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Compare the value, effective format, `NameQualifier`, `SPNameQualifier`, and `SPProvidedID`. An omitted format means `unspecified` | Applications can use the identifier part of a strong subject match without losing the distinction between stored formats in Rust equality. | Core §2.2.2, §3.3.4, E60 | `NameId::strongly_matches` |

### Identity provider and service provider: received `Issuer` format

Code: `src/xml/protocol_element.rs`, `src/flow/response_issuer.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Apply [XML Schema whitespace collapse](https://www.w3.org/TR/xmlschema-2/#rf-whiteSpace) to an `Issuer`'s `Format` where the flow checks it | The check recognizes the same `xs:anyURI` value for the entity format despite surrounding whitespace, while issuer text still compares exactly. | `NameIDType`, XML Schema Part 2 §3.2.17, §4.3.6 | Always |

### Identity provider and service provider: `SpConfigBuilder::build`, `IdpConfigBuilder::build`, `generate_sp_metadata`, `generate_idp_metadata`

Code: `src/config/descriptors.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject an own entity identifier that the `anyURI` whitespace collapse would change | A peer reads the metadata `entityID` with whitespace collapse but compares the `Issuer`, an `xs:string`, exactly, so the two would differ. | Core §8.3.6, §1.3.1 | Always |

<a id="identity-provider-and-service-provider-entityidtry_new-accept_unsolicited_sso_with_resolver"></a>
<a id="peer-entity-identifiers"></a>

### Identity provider and service provider: `EntityId::try_new`, `accept_unsolicited_sso_with_resolver`, `receive_sso_with_resolver`

Code: `src/config/descriptors.rs`, `src/flow/response_issuer.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Accept a peer entity identifier that is not an absolute URI reference or is longer than 1024 characters, in `EntityId::try_new` and as the `Issuer` passed to either the IdP or SP resolver. Reject only a value with nothing but XML whitespace | A peer whose entity ID is not a URI, such as `idp.example.com`, can still be configured and resolved. | Core §8.3.6, Metadata §2.2.1 | Always |

## Application duties

The crate has no identifier store or log.

| Duty | Level | Section |
| --- | --- | --- |
| Give the provider an entity identifier that is a URL containing its own domain name. `SpConfig::builder` and `IdpConfig::builder` accept any absolute URI, such as a URN, and check no domain | Recommended | Core §8.3.6 |
| When the Subject Identifier profile uses SAML metadata, the service provider must publish its identifier requirement in `subject-id:req`, even when the value is `none`. Use `SpConfigBuilder::entity_attributes` with `Attribute::from(SubjectIdRequirement)` | Mandatory | Subject Identifier §3.5.1, [saml2int SDP-SP15](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html) |
| When the Subject Identifier profile uses SAML metadata, the identity provider must publish every scope it issues identifiers under. Use `IdpConfigBuilder::scopes` for the [scope declarations](metadata-and-replay.md#idp-scope-declarations) | Mandatory | Subject Identifier §3.5.2 |
| Identity provider: when another profile such as Single Logout needs a `NameID` alongside a subject identifier attribute, issue a transient `NameID` for the same subject | Recommended | Subject Identifier §3.5.3 |
| Identity provider: in a saml2int deployment, include a transient `NameID` in each login assertion for logout | Mandatory | saml2int SDP-IDP12 |
| When creating a `NameId`, omit `NameQualifier` and `SPNameQualifier` unless the element or format explicitly defines their use and meaning | Recommended | Core §2.2.2 |
| Identity provider: assign a persistent value to one principal only, and never to another | Mandatory | Core §8.3.7, E78 |
| Identity provider: store a value from `NameId::generate_persistent` and reuse it through `NameId::persistent`, or derive the value with a keyed function from a principal identifier that is never reassigned and from the service provider or affiliation | Optional | E86 |
| Identity provider and service provider: keep a persistent value out of clear text shared with providers other than those that established it, and out of log files without appropriate controls | Mandatory | Core §8.3.7 |
| Identity provider: do not use the persistent format for values that are not opaque | Mandatory | Core §8.3.7 |
| Identity provider: generate a transient value passed to `NameId::new` under the Core §1.3.4 rules, as `NameId::generate_transient` does | Mandatory | Core §8.3.8, §1.3.4 |
| Identity provider: when a persistent or pairwise transient `NameId` carries `NameQualifier` or `SPNameQualifier`, set them with `NameId::with_name_qualifier` and `NameId::with_sp_name_qualifier` to the entities Core §8.3.7 names | Mandatory | Core §8.3.7, §8.3.8 |
| Identity provider: for a persistent or pairwise transient `NameId`, omit `NameQualifier` only when context identifies its creator, and `SPNameQualifier` only in a message solely for the service provider it would name | Optional | Core §8.3.7, §8.3.8 |
| Identity provider: set the `SPProvidedID` of a persistent `NameId` to the alternative identifier that the service provider or affiliation most recently set, with `NameId::with_sp_provided_id`, and set none if no such identifier exists | Mandatory | Core §8.3.7, §3.6.3, E55 |
| Identity provider: bind a `subject-id` or `pairwise-id` value to one subject and never reassign it. For a pairwise value, keep it stable within each relying party, vary it across relying parties, and prevent mapping to a non-pairwise identifier | Mandatory | Subject Identifier §3.3.2, §3.4.2 |
| Service provider: treat a transient value as opaque and temporary | Recommended | Core §8.3.8 |
| Service provider: identify an attribute by its `Name` and `NameFormat`, as `Attributes::get_by_name_and_format` does, not by its `FriendlyName`. Use `Attributes::by_friendly_name` for display only | Mandatory | Core §2.7.3.1, E49 |
| Service provider: before using `SsoSession::subject_id` or `SsoSession::pairwise_id`, check its scope with `SsoSession::check_attribute_scopes` or another policy, and discard a value whose scope the issuer may not assert | Recommended | Subject Identifier §3.5.2 |

[Metadata and replay](metadata-and-replay.md#entity-attributes) describes
where the generator writes `subject-id:req` and how that differs from
saml2int SDP-SP39. Its [application duties](metadata-and-replay.md#application-duties)
cover saml2int scope declarations and the response to `subject-id:req`.

The [name identifier management duties](name-id-management.md#after-the-exchange)
cover the `SPProvidedID` after a `NewID`.

## Not supported

- An `EncryptedID` containing an `Assertion` (optional, Core §2.2.4).
  The nested assertion's `Subject` identifies the principal. An invalid
  nested assertion invalidates the enclosing assertion. The crate cannot
  trust the nested assertion because it checks neither its signature,
  its `Issuer`, nor its conditions. The issuer could differ from the
  enclosing assertion's issuer.

  The SP rejects a response with this identifier in the assertion
  `Subject`. The IdP leaves it unread in a requested subject. Both roles
  return a `LogoutRequest` without a `NameID` if decryption yields an
  assertion. They answer a `ManageNameIDRequest` of this form with
  `Requester`.
- The identifier in a `BaseID`, and in an `EncryptedID` that carries a
  `BaseID`, for both roles. Core §2.2.1 defines `BaseID` as an extension
  point with no SAML-defined type. Neither role writes one, and
  no API returns the identifier in one. The identity provider reports a
  requested `BaseID` as `RequestedSubjectIdentifier::BaseId`, the service
  provider [refuses an assertion](web-browser-sso-acceptance.md#assertion-selection-policies)
  whose `Subject` carries one, and both roles
  [answer a `LogoutRequest`](single-logout.md#baseid-principal-identifier)
  that carries one without a `LogoutRequest::name_id`.
