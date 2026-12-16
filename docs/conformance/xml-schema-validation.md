# XML schema validation

`XmlPolicy::schema_validator` is an optional application callback, not an XSD
engine, and it claims no conformance with a SAML profile. The typed operations
of the identity provider and the service provider pass it the XML they receive
on every binding, and an explicit metadata import passes it the metadata.

Normative text is Core §1.1, under which the schema documents and the
normative text define the syntax, and Core §1.3, which defines string, time,
and identifier values. No OASIS document defines this callback. Core §3.2.1
lets a responder decide that a request is invalid and requires the `Requester`
status only when it answers, and no OASIS rule tells a receiver to reject every
schema-invalid message.

## Library policies

<a id="schema-validator-policies"></a>

### Receiver: `XmlPolicy::schema_validator`

Code: `src/schema.rs`, `src/flow.rs`, `src/encrypted_elements.rs`, `src/logout/encrypted_id.rs`, `src/logout/soap_signature.rs`, `src/api/requested_subject.rs`, `src/browser/input.rs`, `src/soap.rs`, `src/artifact.rs`, `src/name_id_management.rs`, `src/name_id_management/encryption.rs`, `src/metadata/read.rs`

The callback receives a document only after the parser accepts it: within the
[XML input limits](xml-input.md#resource-limits), and without a
[document type declaration](xml-input.md#document-type-declarations).

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Pass each received protocol document, SOAP envelope, and decrypted protocol document to the callback. Do not pass XML the crate generates | The application owns its schema set, so its validator can refuse input that no OASIS receiver rule refuses. | Core §1.1 | `XmlPolicy::schema_validator` |
| The callback can receive the same document more than once in one operation | The SOAP logout responder checks the request again to avoid sending a refusal for XML the callback rejects, and assertion element decryption passes its output to the callback even when the response is unchanged. | — | `XmlPolicy::schema_validator` |
| Pass the original metadata document to the callback only when the import takes an `XmlPolicy` | Metadata is imported before the role configuration exists. | Core §1.1 | `XmlPolicy::schema_validator` on `IdpDescriptor::from_metadata_xml_with_xml_policy`, `SpDescriptor::from_metadata_xml_with_xml_policy`, `metadata::IdpMetadata::from_xml_with_policy`, `metadata::SpMetadata::from_xml_with_policy`, and `metadata::Metadata::from_xml_with_policy` |
| Keep every built-in check that applies when the callback accepts the document | A schema-valid document can still fail its signature, trust, correlation, audience, time, or replay check. | — | Always |
| Return the callback's error, and no refusal, whatever the signature, for a `LogoutRequest`, `ManageNameIDRequest`, or `ArtifactResolve` that it rejects as received | A refusal relies on values of the request, such as its `ID`, `Issuer`, and `Version`, which the receiver would read from a document that the application has rejected. Shibboleth SP 3.6.1, when its policy sets `validate="true"`, also sends no `LogoutResponse` or `ManageNameIDResponse` for a request that fails schema validation. Core §3.2.1 allows a responder not to answer an invalid request. | Core §3.2.1, Profiles §4.4.3.4, §4.4.3.5, §4.5.3.2, §5.3.2 | `XmlPolicy::schema_validator` |

A validator supports the schemas of every input that the configured role
reads. It keeps the lax processing of the Core §7.2 wildcard extension points,
so an extension element that its schema set does not declare is not an error
there.

<a id="baseline-receipt"></a>

### Receiver: typed receive operations

Code: `src/model/identifiers.rs`, `src/config/descriptors.rs`, `src/name_id_management.rs`, `src/model/authn.rs`, `src/model/extract.rs`, `src/model/attribute_value.rs`, `src/assertion_acceptance.rs`, `src/xml/protocol_element.rs`, `src/xml/schema_value.rs`, `src/xml/date_time.rs`, `src/xml/profile.rs`, `src/xml/extract.rs`, `src/xml/dom.rs`

Without a `SchemaValidator`, the typed receive operations check the schema
rules of the values they read and return. They do not validate the rest of a
message against the SAML schemas.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Read a returned request, response, or assertion `ID`, and a returned `InResponseTo`, as a string with a character other than XML whitespace, without the `xs:ID` or `NCName` check, except the `ID` of a received `AuthnRequest`, `LogoutRequest`, `ManageNameIDRequest`, or `ArtifactResolve`, which the [SSO acceptance](web-browser-sso-acceptance.md), [single logout](single-logout.md), [name identifier management](name-id-management.md), and [artifact resolution](artifact-resolution.md) rules check. Collapse XML whitespace in an `AuthnRequest` `ID` and in a returned `InResponseTo` | Peers that write a response or assertion `ID` that is not an `NCName`, such as a UUID that starts with a digit, keep working, as they do with [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/configs/security-policy.xml#L9), whose default policy does not validate received messages against the schema. A received request `ID` is checked because its response must name it in `InResponseTo`, which `StatusResponseType` types as `xs:NCName`. | Core §1.3.4, `RequestAbstractType`, `StatusResponseType`, `AssertionType` | Always |
| Treat an entity ID, a message or assertion `ID`, a `SessionIndex`, or an instant as empty only when it holds nothing but XML whitespace: space, tab, carriage return, and line feed. Another character, such as U+00A0, is content | Core §1.3.1 counts only XML whitespace as whitespace, so treating another character as empty would refuse a valid SAML string. | Core §1.3.1, XML 1.0 §2.3 | Always |
| Accept a name identifier management `Terminate` that holds only XML whitespace. Another character, such as U+00A0, is content, which the [name identifier management policies](name-id-management.md#received-request-policies) refuse | A requester whose serializer indents the empty element still ends the identifier, as in [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/core/impl/TerminateUnmarshaller.java#L27-L29), which [trims the whitespace](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-core-api/src/main/java/org/opensaml/core/xml/io/AbstractXMLObjectUnmarshaller.java#L361-L367), and [OpenSAML C++ 3.3.2](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.2/saml/saml2/core/impl/Protocols20Impl.cpp#L1256-L1274), which accepts [text in the element](https://codeberg.org/Shibboleth/cpp-xmltooling/src/tag/3.3.1/xmltooling/AbstractSimpleElement.cpp#L75-L94). | `TerminateType`, XML Schema Part 1 §3.4.4 | Always |
| Read each returned `xs:boolean`, `xs:unsignedShort`, and `xs:dateTime` attribute by its datatype, and reject a value outside its lexical space | A typed result cannot hold a value that its datatype does not define, so the alternatives are to guess the value or to drop it. | Core §3.2.1, protocol and assertion schemas | Always |
| Read an `xs:unsignedShort`, such as `AssertionConsumerServiceIndex` or a metadata endpoint `index`, as digits after an optional `+`, or after `-` when the value is zero | XML Schema 1.1 states the sign that the 1.0 derivation from `nonNegativeInteger` implies, so a request and the metadata it selects from read one index. | XML Schema Part 2 §3.3.20.1, §3.3.23.1, XML Schema 1.1 Part 2 §3.4.23.1 | Always |
| Return an `AttributeValue` without child elements as `AttributeValue::Text` with its text, whatever its `xsi:type`. [Identifiers](identifiers.md#service-provider-attribute-values) keeps the rules for null values and element content, and [what the text leaves out](identifiers.md#received-simple-datatypes) | The text is the whole content of a value without child elements, so a value that declares `xs:string` or an extension type, such as an eIDAS type, reaches the caller as sent. Core §2.7.3.1.1 makes `xsi:type` optional, and E49 leaves the value syntax to the attribute's `Name` and `NameFormat`, so the caller decodes the text by attribute. [Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/StringAttributeDecoder.cpp#L100-L110) also reads the text whatever its type. | `AttributeType`, Core §2.7.3.1, §2.7.3.1.1, E49 | Always |
| Read a protocol message `IssueInstant` only in the UTC form that ends in `Z` | Core §1.3.3 makes another form an invalid SAML time value, and accepting an offset would convert a value that its sender had to write in UTC. | Core §1.3.3 | Always |
| Ignore an undeclared unqualified attribute, a child element in a position the reader does not read or inside a text-only element such as `NameID`, sibling order, text between children, and an empty `Extensions`, unless the flow record rejects it. Read a text-only element as its direct text. [SSO acceptance](web-browser-sso-acceptance.md#service-provider) rejects an undeclared `Conditions` attribute and a child element in a text-only value of the service provider's selected assertion | SAML sets no general requirement to reject this content, and the crate reads values by expanded name, so ignored content changes no returned value. | Core §3.2.1, §7.2 | `XmlPolicy::schema_validator` |
| In SSO receipt, once the identity provider is known, accept a second `Issuer` or a second `Subject` in an assertion other than the selected one, and compare only its first `Issuer`. [SSO acceptance](web-browser-sso-acceptance.md#service-provider) rejects both in the selected assertion, and a second `Issuer` in an assertion used for IdP lookup | Profiles §4.1.4.3 recommends discarding an invalid assertion, not refusing the response, and the session reads no value from that assertion. | `AssertionType`, Profiles §4.1.4.2, §4.1.4.3, E26 | Always |

The base unmarshallers in [OpenSAML Java 5.3.0](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-core-api/src/main/java/org/opensaml/core/xml/io/AbstractXMLObjectUnmarshaller.java#L379-L411)
and [OpenSAML C++ 3.3.2 with xmltooling 3.3.1](https://codeberg.org/Shibboleth/cpp-xmltooling/src/tag/3.3.1/xmltooling/io/AbstractXMLObjectUnmarshaller.cpp#L221-L230)
reject unknown attributes and child elements. Java enables
[strict mode](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.3.0/opensaml-core-api/src/main/java/org/opensaml/core/xml/io/AbstractXMLObjectUnmarshaller.java#L105)
by default.

A flow record can add a stricter rule. The
[SSO acceptance](web-browser-sso-acceptance.md) record states the rules for an
assertion the service provider relies on.

### Producer and receiver: name datatype checks

Code: `src/xml/name.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Check an `xs:Name`, `xs:NCName`, or `xs:ID` value, such as a basic attribute name or a written `InResponseTo`, against the XML 1.0 Fifth Edition name characters | The older table that XML Schema 1.0 cites rejects names that current XML accepts, such as one starting with U+037F, and generated IDs are ASCII. | XML 1.0 §2.3, XML Schema Part 2 §3.3.6, §3.3.7, §3.3.8 | Always |
