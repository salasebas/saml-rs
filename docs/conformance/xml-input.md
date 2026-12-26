# XML input limits and encoding

On every binding, both providers apply `XmlPolicy::limits` to received XML.
`MetadataAggregate::from_xml` and `MetadataAggregate::from_signed_metadata`
take `XmlLimits` directly. XML 1.0 sets no resource limits, so each limit
is library policy.

XML 1.0 (Fifth Edition) §2.6, §2.8, and §5.1 treat malformed processing
instructions and XML declarations as fatal errors. Sections 2.11 and 3.3.3
define line breaks and attribute value normalization. Section 4.3.3 defines
encoding support. Canonical XML 1.0 §2.1 requires UTF-8 and UTF-16 support
for signed documents.

Namespaces in XML 1.0 (Third Edition) §7 and §8 require processors to report
invalid element and attribute `QName`s and processing instruction targets
that contain a colon. Sections 2.3, 3, and 6.2 govern namespace comparison,
namespace declarations, and unprefixed attributes.

## Support

| Feature | Section | XML processor |
| --- | --- | --- |
| Report an XML declaration that does not match `XMLDecl` as a fatal error | XML 1.0 §2.8, §5.1 | Supported |
| Report a processing instruction whose target does not match `PITarget` or contains a colon | XML 1.0 §2.6, §5.1, Namespaces in XML 1.0 §7 | Supported |
| Report an element or attribute name that does not match `QName` | XML 1.0 §2.3, Namespaces in XML 1.0 §7, §8 | Supported |
| Compare namespace names after normalizing the declaration value | Namespaces in XML 1.0 §2.3 | Supported |
| Identify an attribute by its namespace and local name, apart from namespace declarations | Namespaces in XML 1.0 §3, §6.2, XML Information Set §2.2 | Supported |
| Read a literal CRLF or CR as one line feed | XML 1.0 §2.11 | Supported |
| Read a literal tab, line feed, or carriage return in an attribute value as a space | XML 1.0 §3.3.3 | Supported |
| Read an entity encoded in UTF-8, with or without a byte order mark | XML 1.0 §4.3.3 | Supported |
| Read an entity encoded in UTF-16, which starts with a byte order mark | XML 1.0 §4.3.3 | Supported |
| Read an entity encoded in ISO-8859-1 or US-ASCII that its `encoding` declaration names | XML 1.0 §4.3.3 | Supported |
| Read an entity in another encoding that its `encoding` declaration names | XML 1.0 §4.3.3 | Not supported |
| Report an `encoding` declaration that does not match the bytes as a fatal error | XML 1.0 §4.3.3 | Supported |

## Rules

### XML processor: browser binding receive operations

Code: `src/flow.rs`, `src/browser/input.rs`, `src/xml/encoding.rs`, `src/xml/dom/reader.rs`

The browser bindings decode the base64 or DEFLATE payload to bytes and read
them as XML, with no transport information about their encoding. SOAP
envelopes and metadata reach the crate as Rust strings that the caller
decoded.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Read a received browser binding payload that starts with the byte order mark `FE FF` or `FF FE` as UTF-16, big-endian or little-endian as the mark says | Mandatory | XML 1.0 §4.3.3, Canonical XML 1.0 §2.1 | Always |
| Read a payload as UTF-8 when it starts with the byte order mark `EF BB BF`, or when it has no byte order mark and its XML declaration names `UTF-8` or no encoding, so that UTF-16 without a byte order mark is refused | Mandatory | XML 1.0 §4.3.3 | Always |
| Refuse a payload with a byte sequence that is not legal in the encoding read: ill-formed UTF-8, a byte above `7F` in US-ASCII, an odd number of UTF-16 bytes, or an unpaired surrogate | Mandatory | XML 1.0 §4.3.3 | Always |
| Refuse a declaration that conflicts with the byte order mark. Without a mark, refuse any declared name other than `UTF-8`, `ISO-8859-1`, or `US-ASCII`, including `windows-1252`, `UTF-16`, and aliases such as `latin1` and `UTF8` | Mandatory | XML 1.0 §4.3.3 | Always |
| Compare character encoding names in the XML declaration without regard to case | Recommended | XML 1.0 §4.3.3 | Always |

[OpenSAML 5.1.3](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.1.3/opensaml-saml-impl/src/main/java/org/opensaml/saml/saml2/binding/decoding/impl/HTTPPostDecoder.java#L130-L132),
[cpp-opensaml 3.3.1](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.1/saml/saml2/binding/impl/SAML2POSTDecoder.cpp#L115-L124),
[PySAML2 7.5.2](https://github.com/IdentityPython/pysaml2/blob/v7.5.2/src/saml2/__init__.py#L85-L87),
and [SimpleSAMLphp saml2 5.0.0](https://github.com/simplesamlphp/saml2/blob/v5.0.0/src/Binding/HTTPPost.php#L97-L100)
hand the decoded bytes to Xerces, expat, or libxml2, which read UTF-16 and
the declared encoding. [crewjam/saml 0.5.1](https://github.com/crewjam/saml/blob/v0.5.1/service_provider.go#L950-L956)
reads the bytes as UTF-8 whatever the declaration names, through the
pass-through charset readers of [etree 1.5.0](https://github.com/beevik/etree/blob/v1.5.0/etree.go#L80-L85),
so it refuses UTF-16.

### XML processor: received messages, SOAP envelopes, and metadata

Code: `src/xml/dom.rs`, `src/xml/dom/element.rs`, `src/xml/dom/namespaces.rs`, `src/xml/dom/reader.rs`, `src/xml/name.rs`, `src/xml/profile.rs`, `src/xml/status.rs`, `src/soap.rs`, `src/assertion_acceptance.rs`, `src/crypto/document.rs`

Signature verification and decryption read received XML with the uppsala
parser, and the crate reads it with its own DOM. Both apply the line-end and
attribute-value rules, so a signature covers the values the crate returns.
Decrypted content reaches the DOM first, so the limits and the document type
refusal below apply before any other parser reads it.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject an XML declaration that does not match `XMLDecl`: `version` with a `1.x` number, then optional `encoding` and `standalone`, in that order, separated by whitespace, with no other pseudo-attribute | Mandatory | XML 1.0 §2.8, §2.9, §4.3.3, §5.1 | Always |
| Reject a processing instruction whose target is not an `NCName`, or is `xml` in any case, such as an XML declaration after the start of the input | Mandatory | XML 1.0 §2.6, §2.8, Namespaces in XML 1.0 §7 | Always |
| Reject an element or attribute name that does not match `QName`: one `NCName`, or two joined by one colon, of XML 1.0 Fifth Edition name characters | Mandatory | XML 1.0 §2.3, Namespaces in XML 1.0 §7, §8 | Always |
| Resolve each element and attribute name against the normalized value of its namespace declaration, so a namespace name written with a character reference, such as `urn:oasis:names:tc:SAML:2.0:&#x70;rotocol`, is the same name | Mandatory | Namespaces in XML 1.0 §2.3 | Always |
| Read no value from a namespace declaration. An `xmlns` or `xmlns:` name binds a prefix and is not an attribute of its element, even when its prefix spells a SAML attribute name | Mandatory | Namespaces in XML 1.0 §3, XML Information Set §2.2 | Always |
| Read each SAML protocol, assertion, and metadata attribute only from the attribute in no namespace. A prefixed attribute with the same local name, such as `x:NotOnOrAfter`, is another attribute | Mandatory | Namespaces in XML 1.0 §6.2, `attributeFormDefault` of the SAML assertion, protocol, and metadata schemas | Always |
| Read a literal CRLF or CR in text or CDATA as one line feed, and keep a carriage return written as `&#xD;` | Mandatory | XML 1.0 §2.11 | Always |
| Read a literal tab, line feed, carriage return, or CRLF in an attribute value as one space, and keep a character written as a reference such as `&#x9;` | Mandatory | XML 1.0 §3.3.3 | Always |

## Library policies

### Document type declarations

Code: `src/xml/dom/reader.rs`, `src/crypto/enc/decrypt.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject any document type declaration before reading browser messages, metadata, or decrypted elements, even without an internal subset | A DTD can declare entities that expand the input or load external resources. | XML 1.0 §2.8, §5.1 | Always |

[Artifact resolution](artifact-resolution.md#soap-receiver-policies) keeps
the same refusal for a received SOAP envelope, because SOAP 1.1 §3 forbids a
document type declaration in a SOAP message.

### Stylesheet processing instructions

Code: `src/xml/dom/reader.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Refuse a received document if an `xml-stylesheet` processing instruction appears anywhere in it | The refusal keeps unnecessary stylesheet references out of XML that applications may save and later display. | XML 1.0 §2.6 | Always |

### Resource limits

Code: `src/xml/dom.rs`, `src/xml/dom/element.rs`, `src/xml/dom/namespaces.rs`, `src/xml/dom/reader.rs`, `src/crypto/document.rs`

The table lists `XmlLimits::default()`. The parser counts UTF-8 bytes after
it decodes entity and character references in attribute values and text.
For UTF-16 and ISO-8859-1 browser payloads, it also checks the original
byte count before decoding.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Refuse input over 1 MiB (1,048,576 bytes) before parsing | It bounds the memory and time an unauthenticated message can use, and SAML messages are a few kilobytes. | — | `XmlLimits::max_bytes` |
| Limit normalized namespace names to 1 MiB in total. Count names written with a reference, literal tab, line feed, or carriage return, or containing a quotation mark. Count each use in an element or attribute name and each element that declares a namespace while such a default namespace is in scope | The signature parser can copy a normalized name on each use. Canonical XML writes a quotation mark as `&quot;`. | XML 1.0 §3.3.3 | `XmlLimits::max_bytes` |
| Limit repeated namespace declarations to 1 MiB in total. Count each inherited prefix and namespace name once per element that uses the binding in its name or an attribute name when its parent does not use it | Exclusive canonicalization can repeat a long declaration on many siblings, so a small input can produce a large canonical form. | [Exclusive XML Canonicalization 1.0 §3](https://www.w3.org/TR/xml-exc-c14n/#sec-Specification) | `XmlLimits::max_bytes` |
| Limit nesting to 1,024 levels | The limit bounds tree traversal even for messages much deeper than the usual dozen levels. | — | `XmlLimits::max_depth` |
| Reject nesting beyond 65,535 levels even if `max_depth` is higher | All readers enforce the same ceiling because quick-xml's namespace resolver stores depth in a 16-bit integer. | — | Always |
| Limit nesting to 128 levels for signing, signature verification, decryption, and encryption of identifiers and attributes, even if `max_depth` is higher | Uppsala enforces this limit, and deeper recursion during Bergshamra canonicalization risks stack exhaustion. | — | Always |
| Limit each document to 50,000 elements | The limit bounds tree memory while allowing federation aggregates larger than typical SAML messages. | — | `XmlLimits::max_elements` |
| Refuse an element with more than 64 attributes, namespace declarations included | SAML elements carry about a dozen attributes, and the limit bounds the work for one element. | — | `XmlLimits::max_attributes_per_element` |
| Refuse more than 64 namespace declarations other than `xmlns:xml` on an element and its ancestors | The cost of resolving and canonicalizing each element grows with the declarations in scope, and SAML messages declare about ten. | — | `XmlLimits::max_attributes_per_element` |
| Refuse prefixes and namespace names declared on an element and its ancestors that total more than 16 KiB (16,384 bytes) | Canonicalization copies the namespaces in scope for each element, and the namespace declarations of a SAML message total a few hundred bytes. | — | `XmlLimits::max_attribute_value_bytes` |
| Refuse an attribute value over 16 KiB (16,384 bytes) | SAML attribute values are identifiers, instants, and URIs, far below that size. | — | `XmlLimits::max_attribute_value_bytes` |
| Refuse more than 1 MiB (1,048,576 bytes) of direct text in one element | Base64 certificates and ciphertext are the largest text values, and with the default input limit no text reaches this one first. | — | `XmlLimits::max_element_text_bytes` |

### Character encoding

Code: `src/xml/encoding.rs`, `src/xml/dom/reader.rs`, `src/xml/dom/element.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Without a byte order mark, accept only two declared encodings beyond UTF-8 for browser messages, ISO-8859-1 and US-ASCII | [Xerces, expat, and libxml2](#xml-processor-browser-binding-receive-operations) all support these encodings but differ on others. | XML 1.0 §4.3.3 | Always |
| Read SOAP envelopes and metadata as Rust strings regardless of the `encoding` declaration | The caller has already decoded the bytes, even for encodings the crate cannot decode. | XML 1.0 §4.3.3, Appendix F.2 | Always |

XML 1.0 Appendix F.2 is informative. It leaves the choice between the XML
declaration and external encoding information to the transport protocol.

## Not supported

- Other encodings. XML 1.0 §4.3.3 requires no additional encodings.
  Browser bindings reject messages that declare one. For SOAP and
  metadata, the caller [decodes the document](#character-encoding) first.
