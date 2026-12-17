use super::*;
use saml_rs::metadata::AttributeConsumingServiceSelection as Selection;
use saml_rs::metadata::{AttributeConsumingService, LocalizedValue, RequestedAttribute};
use saml_rs::{Attribute, AttributeNameFormat, AttributeValue, SsoAssertionLocation};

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
        let received = idp.receive_sso(
            &peer,
            Inbound::post(post_fields(&started.outbound)?),
            validation(),
        )?;
        assert_eq!(
            received.message().attribute_consuming_service_index(),
            index
        );
        let selected =
            idp.attribute_consuming_service(&peer, &received, SsoResponseBinding::Post)?;
        match (index, selected) {
            (Some(0), Selection::Requested(service)) => {
                assert_eq!(service.index, 0);
                assert_eq!(service.requested_attributes[0].attribute.name(), "mail");
                assert_eq!(service.requested_attributes[1].is_required, Some(false));
            }
            (None, Selection::Default(service))
            | (Some(7), Selection::Requested(service))
            | (
                Some(99),
                Selection::UnknownIndex {
                    index: 99,
                    default: Some(service),
                    ..
                },
            ) => {
                assert_eq!(service.index, 7);
                assert_eq!(service.service_descriptions[0].lang, "es");
                let role = &service.requested_attributes[0];
                assert_eq!(role.is_required, Some(true));
                assert_eq!(role.attribute.friendly_name(), Some("Role"));
                assert_eq!(role.attribute.text_values()?, ["A&B"]);
            }
            other => return Err(format!("unexpected service selection: {other:?}").into()),
        }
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

#[test]
fn attribute_service_comes_from_the_response_role_of_the_signed_aggregate(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, target) = descriptors(&sp, &idp)?;
    let other = r#"<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://other.example.org/acs" index="9"/>
        <AttributeConsumingService index="7">
            <ServiceName xml:lang="en">Other</ServiceName>
            <RequestedAttribute Name="other"/>
        </AttributeConsumingService>
    </SPSSODescriptor>"#;
    let services = r#"<x:AttributeConsumingService index="7"/>
        <AttributeConsumingService index="+007">
            <ServiceName xml:lang="en">Library</ServiceName>
            <x:RequestedAttribute Name="foreign"/>
            <RequestedAttribute Name="role" isRequired="1">
                <saml:AttributeValue xsi:nil="true"/>
                <saml:AttributeValue><x:role>reader</x:role></saml:AttributeValue>
            </RequestedAttribute>
        </AttributeConsumingService>"#;
    let entity = sp
        .metadata_xml()
        .replacen("<SPSSODescriptor ", &format!("{other}<SPSSODescriptor "), 1)
        .replacen(
            "</SPSSODescriptor></EntityDescriptor>",
            &format!("{services}</SPSSODescriptor></EntityDescriptor>"),
            1,
        );
    let xml = format!(
        r#"<EntitiesDescriptor ID="_fed" xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
        xmlns:x="urn:example:custom" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">{entity}</EntitiesDescriptor>"#
    );
    let signed = sign_saml_xml(
        &xml,
        true,
        &read_private_key(PRIVKEY, None)?,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    let aggregate = saml_rs::MetadataAggregate::from_xml(
        &signed,
        MetadataTrustPolicy::RequireSignature {
            trusted_certificates: &[CertificatePem::new(CERT)],
        },
        saml_rs::XmlLimits::default(),
    )?;
    let peer = aggregate.sp_descriptor(&EntityId::try_new(SP_ENTITY_ID)?)?;
    let started = sp.start_sso(
        &target,
        StartSso::redirect().attribute_consuming_service_index(7),
    )?;
    let (resolved, received) = idp.receive_sso_with_resolver(
        authn_request_input(&started.outbound)?,
        validation(),
        |issuer| (issuer == SP_ENTITY_ID).then_some(&peer),
    )?;
    let other_id = "https://other.example.org/metadata";
    let other_peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(other_id)?,
        &sp.metadata_xml().replace(SP_ENTITY_ID, other_id),
        MetadataTrustPolicy::Unverified,
    )?;
    let other_app = idp.service_provider(&other_peer);
    let binding = SsoResponseBinding::Post;
    assert!(matches!(
        other_app.sso_assertion_location(&received, binding),
        Err(SamlError::IssuerMismatch { .. })
    ));
    assert!(matches!(
        other_app.attribute_consuming_service(&received, binding),
        Err(SamlError::IssuerMismatch { .. })
    ));
    let app = idp.service_provider(resolved);
    assert_eq!(
        app.sso_assertion_location(&received, binding)?,
        SsoAssertionLocation::Published(EndpointUrl::try_new(SP_ACS_POST)?)
    );
    let Selection::Requested(service) = app.attribute_consuming_service(&received, binding)? else {
        return Err("missing service in the response role".into());
    };
    let [attribute] = service.requested_attributes.as_slice() else {
        return Err("expected one requested attribute".into());
    };
    assert_eq!(attribute.attribute.name(), "role");
    assert_eq!(attribute.is_required, Some(true));
    assert!(
        matches!(attribute.attribute.values(), [AttributeValue::Null, AttributeValue::Structured(value)] if value.xml().contains("reader"))
    );
    let authorized = [Attribute::new("role", [AttributeValue::new("reader")])];
    assert_eq!(service.filter_text_attributes(authorized), None);
    let response = app
        .respond_login(&received, SsoOutcome::request_denied())
        .post()?;
    assert_eq!(response.post_form()?.action().as_str(), SP_ACS_POST);
    assert!(matches!(
        sp.finish_sso(
            &target,
            &started.pending,
            Inbound::post(post_fields(&response)?),
            post_validation(&mut Default::default()),
        ),
        Err(SamlError::StatusNotSuccess { status, .. })
            if status == Status::responder().with_subordinate(SubordinateStatusCode::request_denied())
    ));
    Ok(())
}

#[test]
fn attribute_service_defaults_and_errors_are_local_to_lookup(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = unsigned_request_facades()?;
    let (_, target) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&target, StartSso::post())?;
    let lookup = |services: &str| -> Result<Result<Selection, SamlError>, SamlError> {
        let xml = sp.metadata_xml().replace(
            "</SPSSODescriptor>",
            &format!("{services}</SPSSODescriptor>"),
        );
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            &xml,
            MetadataTrustPolicy::Unverified,
        )?;
        let received = idp.receive_sso(
            &peer,
            Inbound::post(post_fields(&started.outbound)?),
            validation(),
        )?;
        Ok(idp.attribute_consuming_service(&peer, &received, SsoResponseBinding::Post))
    };
    let first = r#"<AttributeConsumingService index="1" isDefault="0"><ServiceName xml:lang="en">One</ServiceName><RequestedAttribute Name="mail"/></AttributeConsumingService>"#;
    let second = r#"<AttributeConsumingService index="2"><ServiceName xml:lang="en">Two</ServiceName><RequestedAttribute Name="role"/></AttributeConsumingService>"#;
    assert_eq!(lookup("")??, Selection::Unspecified);
    let both = format!("{first}{second}");
    assert!(matches!(lookup(&both)??, Selection::Default(service) if service.index == 2));
    let neither = both.replace("index=\"2\"", "index=\"2\" isDefault=\"false\"");
    assert!(matches!(lookup(&neither)??, Selection::Default(service) if service.index == 1));
    for malformed in [
        both.replace("index=\"2\"", "index=\"+01\""),
        first.replace("isDefault=\"0\"", "isDefault=\"no\""),
        first.replace("index=\"1\"", "index=\"65536\""),
        second.replace("Name=\"role\"", "isRequired=\"true\""),
        second.replace("Name=\"role\"", "Name=\"role\" isRequired=\"yes\""),
    ] {
        assert!(
            matches!(lookup(&malformed)?, Err(SamlError::Invalid(_))),
            "{malformed}"
        );
    }
    Ok(())
}

#[test]
fn attribute_service_lookup_requires_a_deliverable_indexed_acs(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = unsigned_request_facades()?;
    let (_, target) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&target, StartSso::post().acs_index(0))?;
    let xml = sp.metadata_xml().replace(SP_ACS_POST, "urn:example:acs").replace(
        "</SPSSODescriptor>",
        r#"<AttributeConsumingService index="7"><ServiceName xml:lang="en">Library</ServiceName><RequestedAttribute Name="mail"/></AttributeConsumingService></SPSSODescriptor>"#,
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let received = idp.receive_sso(&peer, authn_request_input(&started.outbound)?, validation())?;
    assert!(matches!(
        idp.attribute_consuming_service(&peer, &received, SsoResponseBinding::Post),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn releases_only_requested_text_authorized_for_each_sp() -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdentityProvider::new(idp_config()?);
    let mut library = service(7);
    let mut role = RequestedAttribute::new(Attribute::new("role", [AttributeValue::new("reader")]));
    role.is_required = Some(true);
    library.requested_attributes.push(role);
    for entity in [SP_ENTITY_ID, "https://other.example.org"] {
        let sp = ServiceProvider::new(
            SpConfig::builder(EntityId::try_new(entity)?, AcsEndpoint::post(SP_ACS_POST)?)
                .credentials(signing_credentials())
                .validation(signing_sp_validation())
                .attribute_consuming_service(library.clone())
                .build()?,
        );
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new(entity)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let target = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let started = sp.start_sso(&target, StartSso::post())?;
        let received = idp.receive_sso(
            &peer,
            Inbound::post(post_fields(&started.outbound)?),
            validation(),
        )?;
        let app = idp.service_provider(&peer);
        let Selection::Default(selected) =
            app.attribute_consuming_service(&received, SsoResponseBinding::Post)?
        else {
            return Err("missing default service".into());
        };
        let mut authorized = vec![
            Attribute::new(
                "role",
                [AttributeValue::new("reader"), AttributeValue::new("editor")],
            )
            .with_name_format(AttributeNameFormat::Unspecified),
            Attribute::new("mail", [AttributeValue::new("private")])
                .with_name_format(AttributeNameFormat::Basic),
            Attribute::new("uid", [AttributeValue::new("alice")]).with_friendly_name("mail"),
        ];
        if peer.entity_id().as_str() == SP_ENTITY_ID {
            authorized.push(Attribute::new(
                "mail",
                [AttributeValue::new("alice@example.org")],
            ));
        }
        let released = selected
            .filter_text_attributes(authorized)
            .ok_or("missing required role")?;
        let assertion = SsoAssertion::new(principal(), SystemTime::now()).attributes(released);
        let response = app.respond_login(&received, assertion).post()?;
        let session = sp.finish_sso(
            &target,
            &started.pending,
            Inbound::post(post_fields(&response)?),
            post_validation(&mut Default::default()),
        )?;
        let attributes = session.attributes();
        assert_eq!(
            attributes
                .by_name("role")
                .next()
                .ok_or("missing role")?
                .text_values()?,
            ["reader"]
        );
        if entity == SP_ENTITY_ID {
            assert_eq!(attributes.as_slice().len(), 2);
            assert_eq!(
                attributes
                    .by_name("mail")
                    .next()
                    .ok_or("missing mail")?
                    .text_values()?,
                ["alice@example.org"]
            );
        } else {
            assert_eq!(attributes.as_slice().len(), 1);
        }
    }
    Ok(())
}

#[test]
fn requested_by_name_preserves_each_declaration_in_service_order() {
    let mut library = service(7);
    let alias = RequestedAttribute::new(Attribute::new("uid", []).with_friendly_name("mail"));
    let mut work = RequestedAttribute::new(
        Attribute::new("mail", [AttributeValue::new("work")])
            .with_name_format(AttributeNameFormat::Basic),
    );
    work.is_required = Some(true);
    library.requested_attributes.extend([alias, work]);

    let requests = &library.requested_attributes;
    assert_eq!(
        library.requested_by_name("mail").collect::<Vec<_>>(),
        [&requests[0], &requests[2]]
    );
    assert_eq!(library.requested_by_name("Mail").next(), None);
}

#[test]
fn required_request_needs_its_own_authorized_text_match() {
    let mut library = service(7);
    let mut required =
        RequestedAttribute::new(Attribute::new("mail", [AttributeValue::new("work")]));
    required.is_required = Some(true);
    library.requested_attributes.push(required);
    let other = Attribute::new("mail", [AttributeValue::new("home"), AttributeValue::Null]);
    assert_eq!(library.filter_text_attributes([other]), None);
    assert_eq!(library.filter_text_attributes([]), None);
    assert_eq!(
        service(7).filter_text_attributes([Attribute::new("mail", [AttributeValue::Null])]),
        Some(saml_rs::Attributes::default())
    );
}
