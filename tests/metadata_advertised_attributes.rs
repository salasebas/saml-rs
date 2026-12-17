use saml_rs::metadata::IdpMetadata;
use saml_rs::{
    Attribute, AttributeNameFormat, AttributeValue, EntityId, IdentityProvider, IdpConfig,
    IdpDescriptor, MetadataTrustPolicy, SamlError, SsoEndpoint,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const IDP: &str = "https://idp.example.org/metadata";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";

#[test]
fn reads_only_direct_attributes_of_selected_idp_roles_in_order() -> TestResult {
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
        xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" entityID="{IDP}">
        <IDPSSODescriptor protocolSupportEnumeration="urn:other">
            <a:Attribute Name="other-protocol"/>
        </IDPSSODescriptor>
        <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}">
            <Extensions><a:Attribute Name="nested"/></Extensions>
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
            <Attribute Name="wrong-namespace"/>
            <a:Attribute Name="role"/>
        </IDPSSODescriptor>
        <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}">
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/redirect"/>
            <a:Attribute Name="role" NameFormat="urn:example:format"><a:AttributeValue>member</a:AttributeValue></a:Attribute>
        </IDPSSODescriptor>
        <AttributeAuthorityDescriptor protocolSupportEnumeration="{PROTOCOL}">
            <a:Attribute Name="authority"/>
        </AttributeAuthorityDescriptor>
    </EntityDescriptor>"#
    );
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(
        idp.advertised_attributes()?,
        [
            Attribute::new("role", []),
            Attribute::new("role", [AttributeValue::new("member")])
                .with_name_format(AttributeNameFormat::Custom("urn:example:format".into())),
        ]
    );
    Ok(())
}

#[test]
fn publishes_capabilities_separately_from_entity_attributes() -> TestResult {
    let advertised = [
        Attribute::new("urn:oid:1.3.6.1.4.1.5923.1.1.1.6", [])
            .with_friendly_name("eduPersonPrincipalName")
            .with_name_format(AttributeNameFormat::Uri),
        Attribute::new(
            "affiliation",
            [
                AttributeValue::new("student"),
                AttributeValue::new("staff & faculty"),
            ],
        ),
    ];
    let entity = Attribute::new("category", []);
    let config = IdpConfig::builder(
        EntityId::try_new(IDP)?,
        SsoEndpoint::post("https://idp.example.org/sso")?,
    )
    .entity_attribute(entity.clone())
    .advertised_attributes(advertised.clone())
    .build()?;
    let idp = IdentityProvider::new(config);
    let document = roxmltree::Document::parse(idp.metadata_xml())?;
    let role = document
        .root_element()
        .children()
        .find(|node| node.has_tag_name("IDPSSODescriptor"))
        .ok_or("missing IdP role")?;
    let children: Vec<_> = role
        .children()
        .filter(roxmltree::Node::is_element)
        .map(|node| node.tag_name().name())
        .collect();
    assert_eq!(children, ["SingleSignOnService", "Attribute", "Attribute"]);
    let parsed = IdpMetadata::from_xml(idp.metadata_xml())?;
    assert_eq!(parsed.advertised_attributes()?, advertised);
    assert_eq!(
        parsed.as_metadata().entity_attributes()?.as_slice(),
        [entity]
    );
    Ok(())
}

#[test]
fn structured_declarations_survive_import_but_cannot_be_published_as_text() -> TestResult {
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}"
        xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:x="urn:example">
        <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}">
            <a:Attribute Name="role"><a:AttributeValue><x:Role>staff</x:Role></a:AttributeValue></a:Attribute>
        </IDPSSODescriptor>
    </EntityDescriptor>"#
    );
    let declarations = IdpMetadata::from_xml(&xml)?.advertised_attributes()?;
    let [AttributeValue::Structured(value)] = declarations[0].values() else {
        return Err("expected a structured role".into());
    };
    assert!(value.xml().contains("<x:Role>staff</x:Role>"));
    let result = IdpConfig::builder(
        EntityId::try_new(IDP)?,
        SsoEndpoint::post("https://idp.example.org/sso")?,
    )
    .advertised_attributes(declarations)
    .build();
    assert!(matches!(result, Err(SamlError::Invalid(_))));
    Ok(())
}

#[test]
fn missing_name_fails_only_when_reading_declarations() -> TestResult {
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}">
        <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}">
            <Attribute xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>
        </IDPSSODescriptor>
    </EntityDescriptor>"#
    );
    let parsed = IdpMetadata::from_xml(&xml)?;
    assert!(matches!(
        parsed.advertised_attributes(),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}
