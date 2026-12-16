# Update XML policy and input checks

[Upgrade guide](README.md)

## Configure schema validation per role

Replace `context::set_schema_validator` with a callback on each local
role's policy. Import `SchemaValidator` from the crate root. Start with
`XmlPolicy::default()` because the struct is now non-exhaustive.

```rust
use saml_rs::{SchemaValidator, SpConfigBuilder, XmlPolicy};

fn with_schema(builder: SpConfigBuilder, validate: SchemaValidator) -> SpConfigBuilder {
    let mut xml = XmlPolicy::default();
    xml.schema_validator = Some(validate);
    builder.xml(xml)
}
```

The callback still takes `&str` and returns `Result<(), String>`. An error
becomes `SamlError::Invalid`. It can run several times per operation on
decoded messages, SOAP envelopes, and decrypted documents. Load all required
schemas locally and disable network resolution.

For metadata, pass `&xml` to `IdpDescriptor::from_metadata_xml_with_xml_policy`
or its `SpDescriptor` equivalent. The default constructors install no
validator. See [raw metadata readers](metadata-api.md).

## Rename limits and match typed errors

Keep your configured values. Match `SamlError::LimitExceeded { limit, .. }`
instead of searching `Invalid` messages. For SOAP client faults, inspect
the source of `SamlError::SoapEnvelope`.

| Old `XmlLimits` field | New field | `ResourceLimit` |
| --- | --- | --- |
| `max_nodes` | `max_elements` | `XmlElements` |
| `max_text_bytes` | `max_element_text_bytes` | `XmlElementTextBytes` |

Namespace limits apply independently before signature verification, even
when the input fits in `max_bytes`. SOAP headers use the document limits.

| `ResourceLimit` | What counts | Default |
| --- | --- | --- |
| `XmlNamespaceNameBytesInScope` | Prefixes and namespace names on an element and its ancestors | `max_attribute_value_bytes`, 16 KiB |
| `XmlDecodedNamespaceNameBytes` | Namespace names copied after normalization | `max_bytes`, 1 MiB |
| `XmlNamespaceRedeclarationBytes` | Bindings repeated by exclusive canonicalization | `max_bytes`, 1 MiB |

Ask peers to remove unused declarations and unnecessary character references
before raising limits. Increasing `max_bytes` lets unauthenticated inputs
consume more memory. See [XML input limits](../../conformance/xml-input.md).

## Check peer XML and comparisons

- Ask peers to put `version` first in XML declarations, then optional
  `encoding` and `standalone`, each at most once. Processing instruction
  targets must be XML NCNames without colons. Malformed input returns
  `SamlError::Xml` or a SOAP client fault. You can stop stripping UTF-8 BOMs.
- Expect collapsed XML whitespace in `Destination`, `Recipient`, bearer
  `Method`, `Audience`, and `AuthnRequest::acs_url()`. Compare `Issuer` exactly.
- Only spaces, tabs, carriage returns, and line feeds count as XML whitespace.
  Reject other blank-looking values yourself if needed. A nonbreaking space
  now passes the emptiness check for IDs, session indexes, and instants.
  It yields a logout subject in a NameID and fails inside `Terminate` with
  `SamlError::ProtocolProfile`. Outstanding logouts now block matching
  NameIDs even when empty.

## Check namespaces after decryption

Decrypted assertions, identifiers, and attributes now inherit the encrypted
wrapper's namespaces, including default namespace resets. A prefix declared
only there now resolves. A rebound prefix can move an element outside SAML
and cause rejection. Inherited declarations count toward
`max_attributes_per_element`, which defaults to 64.

If verification fails after decryption, ask the sender to use exclusive
canonicalization. Keep every `PrefixList` binding in scope at the assertion
exactly as signed, including prefixes in `xsi:type` values.
