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
    let extensions = format!("<n:w>{}</n:w>", "<n:e/>".repeat(uses));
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

#[test]
fn metadata_import_bounds_the_declarations_exclusive_canonicalization_writes_again(
) -> Result<(), Box<dyn std::error::Error>> {
    let name = format!("urn:x:{}", "a".repeat(2_048 - "n".len() - "urn:x:".len()));
    let declaration = format!(r#"xmlns:n="{name}""#);
    let uses = DEFAULT_XML_MAX_BYTES / ("n".len() + name.len());
    assert_eq!(uses * ("n".len() + name.len()), DEFAULT_XML_MAX_BYTES);
    let element = r#"<n:e n:a="1"/>"#;

    import(&idp_metadata(&declaration, &element.repeat(uses)))?;
    import(&idp_metadata(
        &declaration,
        &format!("<n:w>{}</n:w>", element.repeat(uses + 1)),
    ))?;
    let result = import(&idp_metadata(&declaration, &element.repeat(uses + 1)));
    let expected = format!(
        "ERR_XML_LIMIT_EXCEEDED: max XML namespace redeclaration bytes exceeded ({DEFAULT_XML_MAX_BYTES})"
    );
    assert!(
        matches!(&result, Err(SamlError::Invalid(message)) if *message == expected),
        "expected Invalid({expected:?}), got {:?}",
        result.map(drop)
    );
    Ok(())
}
