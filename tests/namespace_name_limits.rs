use saml_rs::xml::dom::{DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES, DEFAULT_XML_MAX_BYTES};
use saml_rs::{EntityId, IdpDescriptor, MetadataTrustPolicy, SamlError};

const IDP: &str = "https://idp.example.com/metadata";

fn idp_metadata(declarations: &str, extensions: &str) -> String {
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" {declarations} entityID="{IDP}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:Extensions>{extensions}</md:Extensions><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
    )
}

fn import(xml: &str) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP)?,
        xml,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )
}

#[test]
fn metadata_import_bounds_the_namespace_names_a_document_makes_the_reader_copy(
) -> Result<(), Box<dyn std::error::Error>> {
    let long = "a".repeat(2_000);
    let uses = DEFAULT_XML_MAX_BYTES / (long.len() + "urn:x:A".len()) + 1;
    let extensions = "<n:e/>".repeat(uses);
    let half = "b".repeat(DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES / 2);

    import(&idp_metadata(
        &format!(r#"xmlns:n="urn:x:A{long}""#),
        &extensions,
    ))?;
    import(&idp_metadata(&format!(r#"xmlns:n="urn:x:{half}""#), ""))?;

    for (declarations, extensions, expected) in [
        (
            format!(r#"xmlns:n="urn:x:&#65;{long}""#),
            extensions.as_str(),
            format!(
                "ERR_XML_LIMIT_EXCEEDED: max XML decoded namespace name bytes exceeded ({DEFAULT_XML_MAX_BYTES})"
            ),
        ),
        (
            format!(r#"xmlns:n="urn:x:{half}" xmlns:o="urn:y:{half}""#),
            "",
            format!(
                "ERR_XML_LIMIT_EXCEEDED: max XML namespace name bytes in scope exceeded ({DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES})"
            ),
        ),
    ] {
        let result = import(&idp_metadata(&declarations, extensions));
        assert!(
            matches!(&result, Err(SamlError::Invalid(message)) if *message == expected),
            "expected Invalid({expected:?}), got {:?}",
            result.map(drop)
        );
    }
    Ok(())
}
