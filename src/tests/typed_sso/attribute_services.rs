use super::*;
use saml_rs::metadata::{AttributeConsumingService, LocalizedValue, RequestedAttribute};
use saml_rs::{Attribute, AttributeNameFormat, AttributeValue};

fn service(index: u16) -> AttributeConsumingService {
    AttributeConsumingService::new(
        index,
        LocalizedValue::new("en", "Library & loans"),
        RequestedAttribute::new(Attribute::new("mail", [])),
    )
}

#[test]
fn publishes_attribute_services_independently_of_the_request_index(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut first = service(0);
    let mut optional = RequestedAttribute::new(Attribute::new("displayName", []));
    optional.is_required = Some(false);
    first.requested_attributes.push(optional);
    let mut second = service(7);
    second.is_default = Some(true);
    second
        .service_descriptions
        .push(LocalizedValue::new("es", "Préstamos"));
    second.requested_attributes = vec![RequestedAttribute {
        attribute: Attribute::new("urn:example:role", [AttributeValue::new("A&B")])
            .with_name_format(AttributeNameFormat::Uri)
            .with_friendly_name("Role"),
        is_required: Some(true),
    }];
    let config = SpConfig::builder(
        EntityId::try_new(SP_ENTITY_ID)?,
        AcsEndpoint::post(SP_ACS_POST)?,
    )
    .credentials(signing_credentials())
    .validation(signing_sp_validation())
    .attribute_consuming_service(first)
    .attribute_consuming_service(second)
    .build()?;
    let sp = ServiceProvider::new(config);
    let doc = roxmltree::Document::parse(sp.metadata_xml())?;
    let md = "urn:oasis:names:tc:SAML:2.0:metadata";
    let services: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name((md, "AttributeConsumingService")))
        .collect();
    assert_eq!(services.len(), 2);
    assert!(services[0]
        .prev_sibling_element()
        .ok_or("missing XML element")?
        .has_tag_name((md, "AssertionConsumerService")));
    assert_eq!(services[0].attribute("index"), Some("0"));
    assert_eq!(services[0].attribute("isDefault"), None);
    let attributes: Vec<_> = services[0]
        .children()
        .filter(|node| node.has_tag_name((md, "RequestedAttribute")))
        .collect();
    assert_eq!(attributes.len(), 2);
    assert_eq!(attributes[0].attribute("isRequired"), None);
    assert_eq!(attributes[1].attribute("isRequired"), Some("false"));
    assert_eq!(services[1].attribute("index"), Some("7"));
    assert_eq!(services[1].attribute("isDefault"), Some("true"));
    let children: Vec<_> = services[1]
        .children()
        .filter(roxmltree::Node::is_element)
        .collect();
    assert_eq!(children[0].text(), Some("Library & loans"));
    assert_eq!(
        children[1].attribute((roxmltree::NS_XML_URI, "lang")),
        Some("es")
    );
    assert!(children[2].has_tag_name((md, "RequestedAttribute")));
    assert_eq!(children[2].attribute("isRequired"), Some("true"));
    assert_eq!(children[2].attribute("Name"), Some("urn:example:role"));
    assert_eq!(children[2].attribute("FriendlyName"), Some("Role"));
    assert_eq!(
        children[2].attribute("NameFormat"),
        Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
    );
    let value = children[2]
        .first_element_child()
        .ok_or("missing XML element")?;
    assert!(value.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "AttributeValue")));
    assert_eq!(value.text(), Some("A&B"));
    let idp = IdentityProvider::new(idp_config()?);
    let (peer, target) = descriptors(&sp, &idp)?;
    for index in [None, Some(0), Some(7), Some(99)] {
        let options = index.map_or_else(StartSso::post, |i| {
            StartSso::post().attribute_consuming_service_index(i)
        });
        let started = sp.start_sso(&target, options)?;
        let xml = authn_request_xml(&started.outbound)?;
        assert_eq!(
            roxmltree::Document::parse(&xml)?
                .root_element()
                .attribute("AttributeConsumingServiceIndex"),
            index.map(|i| i.to_string()).as_deref()
        );
        idp.receive_sso(
            &peer,
            Inbound::post(post_fields(&started.outbound)?),
            validation(),
        )?;
    }
    Ok(())
}

#[test]
fn attribute_services_reject_ambiguous_or_incomplete_metadata() -> Result<(), SamlError> {
    use saml_rs::metadata::{generate_sp_metadata, Endpoint, SpMetadataInput};
    let mut input = SpMetadataInput {
        entity_id: SP_ENTITY_ID.into(),
        assertion_consumer_services: vec![Endpoint::new(Binding::Post, SP_ACS_POST)],
        ..SpMetadataInput::default()
    };
    let mut first = service(0);
    first.is_default = Some(false);
    let mut second = service(u16::MAX);
    second.is_default = Some(true);
    input.attribute_consuming_services = vec![first.clone(), second.clone()];
    assert!(generate_sp_metadata(&input)?.contains("isDefault=\"false\""));
    first.is_default = Some(true);
    let mut invalid = |services| {
        input.attribute_consuming_services = services;
        assert!(matches!(
            generate_sp_metadata(&input),
            Err(SamlError::Invalid(_))
        ));
    };
    invalid(vec![first, second]);
    invalid(vec![service(7), service(7)]);
    let mut missing_name = service(0);
    missing_name.service_names.clear();
    invalid(vec![missing_name]);
    let mut missing_attribute = service(0);
    missing_attribute.requested_attributes.clear();
    invalid(vec![missing_attribute]);
    let mut bad_lang = service(0);
    bad_lang.service_names[0].lang = "en_US".into();
    invalid(vec![bad_lang]);
    let mut blank = service(0);
    blank.service_names[0].value = " ".into();
    invalid(vec![blank]);
    let mut bad_value = service(0);
    bad_value.requested_attributes[0].attribute =
        Attribute::new("role", [AttributeValue::new("\0")]);
    invalid(vec![bad_value]);
    let mut null = service(0);
    null.requested_attributes[0].attribute = Attribute::new("role", [AttributeValue::Null]);
    invalid(vec![null]);
    Ok(())
}
