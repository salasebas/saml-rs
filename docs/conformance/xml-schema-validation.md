# XML schema validation

Both providers can call `XmlPolicy::schema_validator` on every binding.
Metadata imports can use the same callback. The application supplies the
XSD validator. The callback alone establishes no SAML profile conformance.

Core §1.1 defines SAML syntax through the schemas and normative text.
Core §1.3 defines strings, times, and identifiers. OASIS neither specifies
this callback nor requires rejection of every schema-invalid message.
Under Core §3.2.1, a responder that considers a request invalid must use
`Requester` if it replies.

## Library policies

<a id="schema-validator-policies"></a>

### Receiver: `XmlPolicy::schema_validator`

Code: `src/schema.rs`, `src/flow.rs`, `src/encrypted_elements.rs`, `src/logout/encrypted_id.rs`, `src/logout/soap_signature.rs`, `src/api/requested_subject.rs`, `src/browser/input.rs`, `src/soap.rs`, `src/artifact.rs`, `src/name_id_management.rs`, `src/name_id_management/encryption.rs`, `src/metadata/read.rs`

The parser checks the [XML input limits](xml-input.md#resource-limits) and
rejects [document type declarations](xml-input.md#document-type-declarations)
before the callback runs.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Pass each received protocol document, SOAP envelope, and decrypted protocol document to the callback. Do not pass XML the crate generates | The application owns its schema set, so its validator can refuse input that no OASIS receiver rule refuses. | Core §1.1 | `XmlPolicy::schema_validator` |
| The callback can receive the same document more than once in one operation | The SOAP logout responder checks the request again to avoid sending a refusal for XML the callback rejects, and assertion element decryption passes its output to the callback even when the response is unchanged. | — | `XmlPolicy::schema_validator` |
| Pass the original metadata document to the callback only when the import takes an `XmlPolicy` | Metadata is imported before the role configuration exists. | Core §1.1 | `from_signed_metadata_with_xml_policy` and `from_metadata_xml_with_xml_policy` on `IdpDescriptor` and `SpDescriptor`, `metadata::IdpMetadata::from_xml_with_policy`, `metadata::SpMetadata::from_xml_with_policy`, and `metadata::Metadata::parse_with_policy` |
| Keep every built-in check that applies when the callback accepts the document | A schema-valid document can still fail its signature, trust, correlation, audience, time, or replay check. | — | Always |
| If the callback rejects the original `LogoutRequest`, `ManageNameIDRequest`, `NameIDMappingRequest`, or `ArtifactResolve`, return its error without a response, regardless of the signature | A refusal would rely on `ID`, `Issuer`, and `Version` from a rejected document. | Core §3.2.1, Profiles §4.4.3.4, §4.4.3.5, §4.5.3.2, §5.3.2, §7.3.2 | `XmlPolicy::schema_validator` |

Core §3.2.1 allows responders to leave invalid requests unanswered.
With `validate="true"`, Shibboleth SP 3.6.1 also sends no `LogoutResponse`
or `ManageNameIDResponse` when schema validation fails.

The validator must support every schema the configured role uses. At
Core §7.2 wildcard extension points, lax processing allows extension
elements that the validator's schemas do not declare.

<a id="baseline-receipt"></a>

### Receiver: typed receive operations

Code: `src/model/identifiers.rs`, `src/config/descriptors.rs`, `src/name_id_management.rs`, `src/api/name_id_mapping.rs`, `src/model/authn.rs`, `src/model/extract.rs`, `src/model/attribute_value.rs`, `src/assertion_acceptance.rs`, `src/xml/protocol_element.rs`, `src/xml/schema_value.rs`, `src/xml/date_time.rs`, `src/xml/profile.rs`, `src/xml/extract.rs`, `src/xml/dom.rs`, `src/xml/dom/element.rs`, `src/xml/dom/namespaces.rs`, `src/xml/dom/reader.rs`

Without a `SchemaValidator`, typed operations check only the values they
read and return. These request types require stricter `ID` checks because
`StatusResponseType` declares `InResponseTo` as `xs:NCName`. The flow
records cover [`AuthnRequest`](web-browser-sso-acceptance.md),
[`LogoutRequest`](single-logout.md),
[`ManageNameIDRequest`](name-id-management.md),
[`NameIDMappingRequest`](name-id-mapping.md), and
[`ArtifactResolve`](artifact-resolution.md).

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Except for those request IDs, require at least one non-whitespace character in returned message and assertion `ID` and `InResponseTo` values. Skip `xs:ID` and `NCName` checks. Collapse XML whitespace in `AuthnRequest` IDs and returned `InResponseTo` values | This accepts peers that use UUIDs starting with a digit, as does [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/configs/security-policy.xml#L9) with schema validation off by default. | Core §1.3.4, `RequestAbstractType`, `StatusResponseType`, `AssertionType` | Always |
| Treat entity IDs, message and assertion IDs, `SessionIndex` values, and instants as empty only if they contain nothing except XML whitespace (space, tab, carriage return, or line feed) | Other characters, including U+00A0, count as content under Core §1.3.1. | Core §1.3.1, XML 1.0 §2.3 | Always |
| Accept XML whitespace in `Terminate`. Reject [other content](name-id-management.md#received-request-policies), including U+00A0 | A serializer may indent the empty element. | `TerminateType`, XML Schema Part 1 §3.4.4 | Always |
| Reject returned `xs:boolean`, `xs:unsignedShort`, and `xs:dateTime` attributes outside their datatype's lexical space | A typed result cannot represent an invalid value. | Core §3.2.1, protocol and assertion schemas | Always |
| Read an `xs:unsignedShort`, such as `AssertionConsumerServiceIndex` or a metadata endpoint `index`, as digits after an optional `+`, or after `-` when the value is zero | XML Schema 1.1 states the sign that the 1.0 derivation from `nonNegativeInteger` implies, so a request and the metadata it selects from read one index. | XML Schema Part 2 §3.3.20.1, §3.3.23.1, XML Schema 1.1 Part 2 §3.4.23.1 | Always |
| Return a non-null `AttributeValue` without child elements as `AttributeValue::Text`, regardless of `xsi:type`. [Report the declared type separately](identifiers.md#received-simple-datatypes) | Core makes `xsi:type` optional, and E49 leaves decoding to the caller based on `Name` and `NameFormat`. | `AttributeType`, Core §2.7.3.1, §2.7.3.1.1, E49 | Always |
| Accept `IssueInstant` only in UTC with a final `Z` | Converting an offset would hide an invalid SAML timestamp. | Core §1.3.3 | Always |
| Unless a flow specifies otherwise, ignore undeclared unqualified attributes, unexpected children, sibling order, text between children, and empty `Extensions`. Read only direct text in text-only elements such as `NameID` | SAML sets no general rejection rule, and lookup by expanded name keeps ignored content out of results. | Core §3.2.1, §7.2 | `XmlPolicy::schema_validator` |
| Once the IdP is known, allow duplicate `Issuer` or `Subject` elements in unselected SSO assertions. Compare only the first `Issuer` | Profiles §4.1.4.3 recommends discarding invalid assertions, and the session uses no values from those assertions. | `AssertionType`, Profiles §4.1.4.2, §4.1.4.3, E26 | Always |

For `Terminate`, [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/core/impl/TerminateUnmarshaller.java#L27-L29)
[trims the whitespace](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-core-api/src/main/java/org/opensaml/core/xml/io/AbstractXMLObjectUnmarshaller.java#L361-L367).
[OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/saml2/core/impl/Protocols20Impl.cpp#L1256-L1274)
accepts [text in the element](https://codeberg.org/Shibboleth/cpp-xmltooling/src/tag/3.3.1/xmltooling/AbstractSimpleElement.cpp#L75-L94).

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/StringAttributeDecoder.cpp#L100-L110)
also reads attribute text regardless of type, including `xs:string` and
extension types such as eIDAS types. [Identifiers](identifiers.md#service-provider-attribute-values)
covers null values, child elements, and
[what the text leaves out](identifiers.md#received-simple-datatypes).

The base unmarshallers in [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-core-api/src/main/java/org/opensaml/core/xml/io/AbstractXMLObjectUnmarshaller.java#L379-L411)
and [OpenSAML C++ 3.3.2 with xmltooling 3.3.1](https://codeberg.org/Shibboleth/cpp-xmltooling/src/tag/3.3.1/xmltooling/io/AbstractXMLObjectUnmarshaller.cpp#L221-L230)
reject unknown attributes and child elements. Java enables
[strict mode](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-core-api/src/main/java/org/opensaml/core/xml/io/AbstractXMLObjectUnmarshaller.java#L105)
by default.

[SSO acceptance](web-browser-sso-acceptance.md#service-provider) rejects
undeclared `Conditions` attributes, children in text-only values, and duplicate
`Issuer` or `Subject` elements in the selected assertion. It also rejects
duplicate `Issuer` elements in an assertion used for IdP lookup.

### Producer and receiver: name datatype checks

Code: `src/xml/name.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Check an `xs:Name`, `xs:NCName`, or `xs:ID` value, such as a basic attribute name or a written `InResponseTo`, against the XML 1.0 Fifth Edition name characters | The older table that XML Schema 1.0 cites rejects names that current XML accepts, such as one starting with U+037F, and generated IDs are ASCII. | XML 1.0 §2.3, XML Schema Part 2 §3.3.6, §3.3.7, §3.3.8 | Always |
