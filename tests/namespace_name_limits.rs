use saml_rs::{EntityId, IdpDescriptor, MetadataTrustPolicy, ResourceLimit, SamlError};

#[test]
fn metadata_import_bounds_repeated_namespace_declarations() -> Result<(), Box<dyn std::error::Error>>
{
    let idp = "https://idp.example.com/metadata";
    let name = format!(
        "urn:x:{}",
        "a".repeat(2_048 - "peer".len() - "urn:x:".len())
    );
    let import = |extensions: &str| {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:peer="{name}" entityID="{idp}">
                <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <md:Extensions>{extensions}</md:Extensions>
                    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/>
                </md:IDPSSODescriptor>
            </md:EntityDescriptor>"#
        );
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(idp)?,
            &xml,
            MetadataTrustPolicy::Unverified,
        )
    };
    let at_limit = r#"<peer:e peer:a="1"/>"#.repeat(512);
    import(&at_limit)?;
    let leaves = "<peer:e>x</peer:e>".repeat(512);
    import(&leaves)?;
    assert!(matches!(
        import(&format!("{leaves}<peer:e>y</peer:e>")),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlNamespaceRedeclarationBytes,
            maximum: 1_048_576,
            ..
        })
    ));
    import(&format!("<peer:group>{at_limit}</peer:group>"))?;

    let over = import(&format!(r#"{at_limit}<e peer:a="1"/>"#));
    assert!(
        matches!(
            over,
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlNamespaceRedeclarationBytes,
                maximum: 1_048_576,
                ..
            })
        ),
        "{:?}",
        over.map(drop)
    );
    Ok(())
}
