# 9. Move schema validation into XML policy

[How to upgrade from 0.8 to 0.9](README.md)

**Affects:** integrations that register a global schema validator or construct
`XmlPolicy` by listing every field.

## 9.1 Configure each local role

`context::set_schema_validator` is removed. Set the optional callback on each
role's `XmlPolicy` before building its configuration:

```rust
use saml_rs::{SchemaValidator, SpConfigBuilder, XmlPolicy};

fn run(
    sp_builder: SpConfigBuilder,
    validate_schema: SchemaValidator,
) -> Result<(), saml_rs::SamlError> {
    let mut xml = XmlPolicy::default();
    xml.schema_validator = Some(validate_schema);
    let config = sp_builder.xml(xml).build()?;
    Ok(())
}
```

Import `saml_rs::SchemaValidator` in place of `context::SchemaValidator`.
The callback signature remains `fn(&str) -> Result<(), String>`. An error
rejects the input with `SamlError::Invalid`. Use `None` to build a configuration
without the additional schema check. A configuration does not change another
configuration's validator.

The callback receives decoded protocol documents, SOAP envelopes, and
protocol documents after decryption. It can run multiple times during
one operation. Support every document type used by that role, including SOAP
and extension schemas. Load schemas from trusted local resources and disable
network resolution in your validator.

`XmlPolicy` is non-exhaustive now. Replace a full
`XmlPolicy` literal as
[Assign fields instead of writing a struct literal](config.md#assign-fields-instead-of-writing-a-struct-literal)
describes.

## 9.2 Validate imported metadata explicitly

Metadata is imported before a local role receives a peer descriptor. Pass the
policy when importing it:

```rust
use saml_rs::{EntityId, IdpDescriptor, MetadataTrustPolicy, XmlPolicy};

fn run(
    expected_idp_entity_id: EntityId,
    metadata_xml: &str,
    trust: MetadataTrustPolicy<'_>,
    xml: XmlPolicy,
) -> Result<(), saml_rs::SamlError> {
    let idp = IdpDescriptor::from_metadata_xml_with_xml_policy(
        expected_idp_entity_id,
        metadata_xml,
        trust,
        &xml,
    )?;
    Ok(())
}
```

`SpDescriptor` has the same constructor. Raw metadata offers
`IdpMetadata::from_xml_with_policy`, `SpMetadata::from_xml_with_policy`, and
`Metadata::from_xml_with_policy`. Existing constructors keep their default XML
limits and have no callback.

## Update comparisons of received URI attributes

The built-in readers now collapse XML Schema whitespace in received SAML
URI values. Surrounding spaces no longer cause an endpoint comparison to
fail for a `Destination` or bearer `Recipient`, or prevent a bearer
`Method` from being recognized. Audience checks compare the collapsed
`Audience` value. `AuthnRequest::acs_url()`
returns the collapsed `AssertionConsumerServiceURL` value. If you test
these paths with padded URI values, expect the same result as for the
unpadded value.

Entity identifiers in `Issuer` use exact string comparison. See
[SOAP issuer comparison](soap-artifact-discovery.md#send-a-soap-issuer-without-surrounding-whitespace).

## Accept XML that starts with a UTF-8 byte order mark

The built-in XML parser now preserves the correct source positions when a
document starts with a UTF-8 byte order mark. If you stripped the mark to
work around parsing failures when importing metadata or receiving a
response, remove that workaround.
