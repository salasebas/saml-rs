#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use policies_without_crypto::sp_validation_without_crypto;

use std::time::Duration;

use saml_rs::constants::name_id_format;
use saml_rs::constants::Binding;
use saml_rs::metadata::{
    generate_idp_metadata, generate_sp_metadata, Endpoint, IdpMetadata, IdpMetadataInput, Metadata,
    SpMetadata, SpMetadataInput,
};
use saml_rs::{
    AcsEndpoint, AdditionalMetadataLocation, ContactPerson, ContactType, EntityId,
    IdentityProvider, IdpConfig, IdpDescriptor, LocalizedValue, MetadataLifetime,
    MetadataTrustPolicy, Organization, SamlError, ServiceProvider, SpConfig, SpDescriptor,
    SsoEndpoint,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const SP_XML: &str = include_str!("fixtures/metadata/description-sp.xml");
const IDP_XML: &str = include_str!("fixtures/metadata/description-idp.xml");
const ERROR_URL: &str = "https://example.com/error?one=1&two=2";

fn organization() -> Organization {
    let mut organization = Organization::default();
    organization.names = vec![
        LocalizedValue::new("en", "Example & Co"),
        LocalizedValue::new("es-MX", "Ejemplo"),
    ];
    organization.display_names = vec![
        LocalizedValue::new("en", "Example <SSO>"),
        LocalizedValue::new("es", "Ejemplo SSO"),
    ];
    organization.urls = vec![
        LocalizedValue::new("en", "https://example.com/?one=1&two=2"),
        LocalizedValue::new("es", "https://example.com/es"),
    ];
    organization
}

fn contacts() -> Vec<ContactPerson> {
    let mut technical = ContactPerson::new(ContactType::Technical);
    technical.company = Some("Example & Co".into());
    technical.given_name = Some("Alice <Admin>".into());
    technical.surname = Some("O'Connor".into());
    technical.email_addresses = vec![
        "mailto:alice@example.com".into(),
        "mailto:team@example.com?subject=SSO&cc=backup@example.com".into(),
    ];
    technical.telephone_numbers = vec!["+1 555 0100".into(), "+1 555 0101".into()];
    let mut security = ContactPerson::new(ContactType::Security);
    security.given_name = Some("Security Response Team".into());
    security.email_addresses = vec!["mailto:security@example.com".into()];
    let mut contacts = vec![technical];
    for (contact_type, detail) in [
        (ContactType::Support, "Help Desk"),
        (ContactType::Administrative, "Identity Office"),
        (ContactType::Billing, "Accounts"),
        (ContactType::Other, "Partners"),
    ] {
        let mut contact = ContactPerson::new(contact_type);
        contact.given_name = Some(detail.into());
        contacts.push(contact);
    }
    contacts.push(security);
    contacts
}

fn raw_sp() -> SpMetadataInput {
    let mut config = SpMetadataInput::default();
    config.entity_id = "https://sp.example.com/metadata".into();
    config.assertion_consumer_services =
        vec![Endpoint::new(Binding::Post, "https://sp.example.com/acs")];
    config.organization = Some(organization());
    config.contacts = contacts();
    config.error_url = Some(ERROR_URL.into());
    config.lifetime = Some(MetadataLifetime::CacheDuration(Duration::from_secs(3600)));
    config
}

fn raw_idp() -> IdpMetadataInput {
    let mut config = IdpMetadataInput::default();
    config.entity_id = "https://idp.example.com/metadata".into();
    config.single_sign_on_services =
        vec![Endpoint::new(Binding::Post, "https://idp.example.com/sso")];
    config.name_id_formats = vec![name_id_format::EMAIL_ADDRESS.into()];
    config.organization = Some(organization());
    config.contacts = contacts();
    config.error_url = Some(ERROR_URL.into());
    config.lifetime = Some(MetadataLifetime::CacheDuration(Duration::from_secs(3600)));
    config
}

#[test]
fn raw_metadata_writes_descriptions_after_roles() -> TestResult {
    let xml = generate_sp_metadata(&raw_sp())?;
    assert_eq!(xml, SP_XML.trim_end());
    let parsed = SpMetadata::from_xml(&xml)?;
    assert_eq!(parsed.as_metadata().organization()?, Some(organization()));
    assert_eq!(parsed.as_metadata().contacts()?, contacts());

    let xml = generate_idp_metadata(&raw_idp())?;
    assert_eq!(xml, IDP_XML.trim_end());
    let parsed = IdpMetadata::from_xml(&xml)?;
    assert_eq!(parsed.as_metadata().organization()?, Some(organization()));
    assert_eq!(parsed.as_metadata().contacts()?, contacts());

    Ok(())
}

#[test]
fn typed_builders_publish_the_same_descriptions() -> TestResult {
    let locations = vec![
        AdditionalMetadataLocation::new("urn:example:c", "urn:example:second"),
        AdditionalMetadataLocation::new("urn:example:z&b", "https://other.invalid/?a=1&b=2"),
        AdditionalMetadataLocation::new("urn:example:c", "urn:example:second"),
        AdditionalMetadataLocation::new("urn:example:last", "urn:example:final"),
    ];
    let suffix = concat!(
        r#"<AdditionalMetadataLocation namespace="urn:example:c">urn:example:second</AdditionalMetadataLocation>"#,
        r#"<AdditionalMetadataLocation namespace="urn:example:z&amp;b">https://other.invalid/?a=1&amp;b=2</AdditionalMetadataLocation>"#,
        r#"<AdditionalMetadataLocation namespace="urn:example:c">urn:example:second</AdditionalMetadataLocation>"#,
        r#"<AdditionalMetadataLocation namespace="urn:example:last">urn:example:final</AdditionalMetadataLocation>"#,
        "</EntityDescriptor>"
    );
    let expected = |xml: &str| xml.trim_end().replace("</EntityDescriptor>", suffix);
    let sp = SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .organization(organization())
    .error_url(ERROR_URL)
    .metadata_lifetime(MetadataLifetime::CacheDuration(Duration::from_secs(3600)))
    .additional_metadata_locations(locations.clone())
    .contacts(contacts())
    .validation(sp_validation_without_crypto());
    let idp = IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::post("https://idp.example.com/sso")?,
    )
    .name_id_format(saml_rs::NameIdFormat::EmailAddress)
    .organization(organization())
    .error_url(ERROR_URL)
    .metadata_lifetime(MetadataLifetime::CacheDuration(Duration::from_secs(3600)))
    .additional_metadata_locations(locations.clone())
    .contacts(contacts());
    let sp = ServiceProvider::new(sp.build()?);
    let idp = IdentityProvider::new(idp.build()?);
    assert_eq!(sp.metadata_xml(), expected(SP_XML));
    assert_eq!(idp.metadata_xml(), expected(IDP_XML));
    let sp_peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(sp_peer.additional_metadata_locations()?, locations);
    assert_eq!(idp_peer.additional_metadata_locations()?, locations);
    assert_eq!(sp_peer.organization()?, Some(organization()));
    assert_eq!(idp_peer.contacts()?, contacts());
    assert_eq!(idp_peer.error_url(), Some(ERROR_URL));
    Ok(())
}

#[test]
fn locations_without_contacts_are_scoped_to_the_entity() -> TestResult {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:peer">
        <Extensions><AdditionalMetadataLocation namespace="urn:wrong">urn:nested</AdditionalMetadataLocation></Extensions>
        <AdditionalMetadataLocation xmlns="urn:foreign"/>
        <AdditionalMetadataLocation namespace=" urn:example:root ">
            urn:example:document
        </AdditionalMetadataLocation>
    </EntityDescriptor>"#;
    assert_eq!(
        Metadata::parse(xml)?.additional_metadata_locations()?,
        [AdditionalMetadataLocation::new(
            "urn:example:root",
            "urn:example:document"
        )]
    );
    Ok(())
}

#[test]
fn aggregate_locations_belong_only_to_the_selected_entity() -> TestResult {
    let idp = IDP_XML.replace("</EntityDescriptor>",
        r#"<AdditionalMetadataLocation namespace="urn:root">urn:doc</AdditionalMetadataLocation></EntityDescriptor>"#);
    let xml = format!(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">{SP_XML}{idp}</EntitiesDescriptor>"#
    );
    let aggregate = saml_rs::MetadataAggregate::from_xml(
        &xml,
        MetadataTrustPolicy::Unverified,
        Default::default(),
    )?;
    let sp = aggregate.sp_descriptor(&EntityId::try_new("https://sp.example.com/metadata")?)?;
    let idp = aggregate.idp_descriptor(&EntityId::try_new("https://idp.example.com/metadata")?)?;
    assert!(sp.additional_metadata_locations()?.is_empty());
    assert_eq!(
        idp.additional_metadata_locations()?,
        [AdditionalMetadataLocation::new("urn:root", "urn:doc")]
    );
    Ok(())
}

#[test]
fn malformed_locations_fail_only_when_read_or_published() -> TestResult {
    for element in [
        r#"<AdditionalMetadataLocation xmlns:f="urn:foreign" f:namespace="urn:a">urn:b</AdditionalMetadataLocation>"#,
        r#"<AdditionalMetadataLocation namespace="urn:a">urn:b<extra/></AdditionalMetadataLocation>"#,
        r#"<AdditionalMetadataLocation namespace="urn:a">relative</AdditionalMetadataLocation>"#,
    ] {
        let xml = IDP_XML.replace(
            "</EntityDescriptor>",
            &format!("{element}</EntityDescriptor>"),
        );
        let parsed = IdpMetadata::from_xml(&xml)?;
        assert!(
            matches!(parsed.as_metadata().additional_metadata_locations(),
            Err(SamlError::Invalid(message)) if message.contains("AdditionalMetadataLocation"))
        );
    }
    for (namespace, location) in [("relative", "urn:b"), ("urn:a", "relative")] {
        let mut cfg = raw_sp();
        cfg.additional_metadata_locations =
            vec![AdditionalMetadataLocation::new(namespace, location)];
        assert!(matches!(generate_sp_metadata(&cfg),
            Err(SamlError::Invalid(message)) if message.contains("AdditionalMetadataLocation")));
    }
    Ok(())
}

#[test]
fn unset_descriptions_leave_existing_output_unchanged() -> TestResult {
    let mut cfg = raw_sp();
    cfg.organization = None;
    cfg.contacts.clear();
    cfg.error_url = None;
    let xml = generate_sp_metadata(&cfg)?;
    assert_eq!(xml, concat!(
        "<EntityDescriptor entityID=\"https://sp.example.com/metadata\" cacheDuration=\"PT3600S\" xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:assertion=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
        "<SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"false\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">",
        "<AssertionConsumerService index=\"0\" Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sp.example.com/acs\"/>",
        "</SPSSODescriptor></EntityDescriptor>"
    ));
    let parsed = SpMetadata::from_xml(&xml)?;
    assert_eq!(parsed.as_metadata().organization()?, None);
    assert!(parsed.as_metadata().contacts()?.is_empty());
    let mut idp = raw_idp();
    idp.organization = None;
    idp.contacts.clear();
    idp.error_url = None;
    let xml = generate_idp_metadata(&idp)?;
    assert!(!xml.contains("Organization"));
    assert!(!xml.contains("ContactPerson"));
    assert!(!xml.contains("errorURL"));
    assert_eq!(IdpMetadata::from_xml(&xml)?.error_url(), None);
    Ok(())
}

#[test]
fn generation_validates_localized_values_contacts_and_error_uris() -> TestResult {
    for lang in [
        "",
        "en_US",
        "en-",
        "123",
        "abcdefghi",
        "en-123456789",
        " en",
        "en\n",
    ] {
        let mut cfg = raw_sp();
        if let Some(org) = &mut cfg.organization {
            org.names[0].lang = lang.into();
        }
        assert!(
            matches!(generate_sp_metadata(&cfg), Err(SamlError::Invalid(_))),
            "{lang:?}"
        );
    }
    for lang in [
        "en",
        "es-MX",
        "zh-Hant-TW",
        "x-private",
        "i-klingon",
        "en-001",
    ] {
        let mut cfg = raw_sp();
        if let Some(org) = &mut cfg.organization {
            org.names[0].lang = lang.into();
        }
        generate_sp_metadata(&cfg)?;
    }
    for email in [
        "alice@example.com",
        "https://example.com",
        "mailto:",
        "mailto:alice%zz@example.com",
        "mailto:alice@example.com#fragment",
    ] {
        let mut cfg = raw_sp();
        cfg.contacts[0].email_addresses = vec![email.into()];
        assert!(
            matches!(generate_sp_metadata(&cfg), Err(SamlError::Invalid(_))),
            "{email:?}"
        );
    }
    let mut cfg = raw_sp();
    cfg.contacts[0].email_addresses = vec!["MAILTO:alice@example.com".into()];
    generate_sp_metadata(&cfg)?;
    for missing in 0..3 {
        let mut cfg = raw_sp();
        if let Some(org) = &mut cfg.organization {
            match missing {
                0 => org.names.clear(),
                1 => org.display_names.clear(),
                _ => org.urls.clear(),
            }
        }
        assert!(matches!(
            generate_sp_metadata(&cfg),
            Err(SamlError::Invalid(_))
        ));
    }
    let mut cfg = raw_sp();
    if let Some(org) = &mut cfg.organization {
        org.urls[0].value = "/relative".into();
    }
    assert!(matches!(
        generate_sp_metadata(&cfg),
        Err(SamlError::Invalid(_))
    ));
    cfg = raw_sp();
    cfg.contacts[0].given_name = Some("invalid\u{1}".into());
    assert!(matches!(
        generate_sp_metadata(&cfg),
        Err(SamlError::Invalid(_))
    ));
    let mut cfg = raw_idp();
    cfg.error_url = Some("/relative".into());
    assert!(matches!(
        generate_idp_metadata(&cfg),
        Err(SamlError::Invalid(_))
    ));
    for detail in 0..6 {
        let mut contact = ContactPerson::new(ContactType::Support);
        match detail {
            0 => contact.company = Some("Example".into()),
            1 => contact.given_name = Some("Alice".into()),
            2 => contact.surname = Some("Smith".into()),
            3 => contact.email_addresses = vec!["mailto:help@example.com".into()],
            4 => contact.telephone_numbers = vec!["+1 555 0100".into()],
            _ => {}
        }
        let mut cfg = raw_sp();
        cfg.contacts = vec![contact];
        let generated = generate_sp_metadata(&cfg);
        if detail < 5 {
            generated?;
        } else {
            assert!(matches!(generated, Err(SamlError::Invalid(_))));
        }
    }
    let mut invalid_email = ContactPerson::new(ContactType::Technical);
    invalid_email.email_addresses = vec!["invalid".into()];
    let config = SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .validation(sp_validation_without_crypto())
    .contact(invalid_email)
    .build();
    assert!(matches!(config, Err(SamlError::Invalid(_))));
    Ok(())
}

#[test]
fn imported_descriptions_use_entity_scope_and_resolved_namespaces() -> TestResult {
    let xml = r#"<md:EntitiesDescriptor xmlns:xml="&#x68;ttp://www.w3.org/XML/1998/namespace" xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:r="http://refeds.org/metadata" xmlns:f="urn:foreign">
        <md:EntityDescriptor entityID="https://idp.example.com/metadata">
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:ContactPerson contactType="billing"/>
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/>
          </md:IDPSSODescriptor>
          <f:Organization><f:OrganizationName xml:lang="en">Wrong</f:OrganizationName></f:Organization>
          <md:Organization>
            <f:OrganizationName xml:lang="en">Wrong</f:OrganizationName>
            <md:OrganizationName xml:lang="en">Example</md:OrganizationName>
            <md:OrganizationDisplayName xml:lang="en">Example SSO</md:OrganizationDisplayName>
            <md:OrganizationURL xml:lang="en">https://example.com</md:OrganizationURL>
          </md:Organization>
          <f:ContactPerson contactType="billing"/>
          <md:ContactPerson r:contactType="http://refeds.org/metadata/contactType/security" contactType="other">
            <f:EmailAddress>mailto:wrong@example.com</f:EmailAddress>
            <md:EmailAddress>mailto:security@example.com</md:EmailAddress>
          </md:ContactPerson>
          <md:ContactPerson f:contactType="http://refeds.org/metadata/contactType/security" contactType="other"/>
        </md:EntityDescriptor>
      </md:EntitiesDescriptor>"#;
    let metadata = IdpMetadata::from_xml(xml)?;
    assert_eq!(
        metadata.as_metadata().organization()?.map(|org| org.names),
        Some(vec![LocalizedValue::new("en", "Example")])
    );
    let mut security = ContactPerson::new(ContactType::Security);
    security.email_addresses = vec!["mailto:security@example.com".into()];
    assert_eq!(
        metadata.as_metadata().contacts()?,
        vec![security, ContactPerson::new(ContactType::Other)]
    );
    assert_eq!(metadata.as_metadata().metadata_xml(), xml);
    assert_eq!(
        Metadata::parse(xml)?.contacts()?,
        metadata.as_metadata().contacts()?
    );
    Ok(())
}

#[test]
fn malformed_optional_descriptions_do_not_change_import_acceptance() -> TestResult {
    let invalid_role = IDP_XML.replace(
        "<NameIDFormat>",
        "<Organization/><Organization/><NameIDFormat>",
    );
    let idp = IdpMetadata::from_xml(&invalid_role)?;
    assert!(matches!(
        idp.role_descriptions(),
        Err(SamlError::Invalid(_))
    ));
    assert_eq!(idp.as_metadata().organization()?, Some(organization()));

    let xml = IDP_XML
        .replace("contactType=\"technical\"", "contactType=\"unknown\"")
        .replace("xml:lang=\"en\"", "lang=\"en\"");
    let parsed = IdpMetadata::from_xml(&xml)?;
    assert!(matches!(
        parsed.as_metadata().contacts(),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        parsed.as_metadata().organization(),
        Err(SamlError::Invalid(_))
    ));
    IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(())
}

#[test]
fn idp_support_url_comes_from_the_first_selected_role_that_supplies_one() -> TestResult {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
        xmlns:x="urn:example" entityID="https://idp.example.org">
        <IDPSSODescriptor protocolSupportEnumeration="urn:other" errorURL="https://other.example.org"/>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" x:errorURL="https://foreign.example.org"/>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" errorURL=" "/>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" errorURL=" https://idp.example.org/ERRORURL_CODE "/>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" errorURL="https://later.example.org"/>
    </EntityDescriptor>"#;
    let idp = IdpMetadata::from_xml(xml)?;
    let first = Some("https://idp.example.org/ERRORURL_CODE");
    assert_eq!(idp.error_url(), first);
    assert!(idp.roles().iter().map(|role| role.error_url()).eq([
        None,
        None,
        first,
        Some("https://later.example.org")
    ]));
    Ok(())
}

#[test]
fn refeds_expansion_replaces_only_literal_error_codes() {
    use saml_rs::metadata::RefedsErrorCode;

    assert_eq!(RefedsErrorCode::OtherError.expand(ERROR_URL), ERROR_URL);
    for (code, expected) in [
        (
            RefedsErrorCode::IdentificationFailure,
            "IDENTIFICATION_FAILURE",
        ),
        (
            RefedsErrorCode::AuthenticationFailure,
            "AUTHENTICATION_FAILURE",
        ),
        (
            RefedsErrorCode::AuthorizationFailure,
            "AUTHORIZATION_FAILURE",
        ),
        (RefedsErrorCode::OtherError, "OTHER_ERROR"),
    ] {
        assert_eq!(
            code.expand("https://idp.example.org/ERRORURL_CODE?code=ERRORURL_CODE&rp=ERRORURL_RP&ctx=ERRORURL%5FCODE"),
            format!("https://idp.example.org/{expected}?code={expected}&rp=ERRORURL_RP&ctx=ERRORURL%5FCODE")
        );
    }
}

fn support(name: &str) -> saml_rs::RoleDescription {
    let mut description = saml_rs::RoleDescription::default();
    let mut org = organization();
    org.names = vec![LocalizedValue::new("en", name)];
    description.organization = Some(org);
    let mut contact = ContactPerson::new(ContactType::Support);
    contact
        .email_addresses
        .push(format!("mailto:{name}@example.com"));
    description.contacts.push(contact);
    description
}

#[test]
fn role_descriptions_follow_keys_and_precede_services() -> TestResult {
    let mut sp = raw_sp();
    sp.signing_certs.push("AQID".into());
    sp.role_description = support("sp");
    let mut idp = raw_idp();
    idp.signing_certs.push("AQID".into());
    idp.role_description = support("idp");
    for (xml, name, next) in [
        (generate_sp_metadata(&sp)?, "sp", "AssertionConsumerService"),
        (generate_idp_metadata(&idp)?, "idp", "NameIDFormat"),
    ] {
        assert!(xml.contains(&format!(r#"</KeyDescriptor><Organization><OrganizationName xml:lang="en">{name}</OrganizationName>"#)));
        assert!(xml.contains(&format!(r#"</Organization><ContactPerson contactType="support"><EmailAddress>mailto:{name}@example.com</EmailAddress></ContactPerson><{next}"#)));
    }
    sp.role_description.contacts[0].email_addresses.clear();
    assert!(matches!(
        generate_sp_metadata(&sp),
        Err(SamlError::Invalid(_))
    ));
    idp.role_description.organization = Some(Organization::default());
    assert!(matches!(
        generate_idp_metadata(&idp),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn typed_publishers_keep_role_support_separate_from_entity_support() -> TestResult {
    let entity = EntityId::try_new("https://example.com/metadata")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            entity.clone(),
            AcsEndpoint::post("https://example.com/acs")?,
        )
        .validation(sp_validation_without_crypto())
        .contacts(contacts())
        .role_description(support("sp"))
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            entity.clone(),
            SsoEndpoint::post("https://example.com/sso")?,
        )
        .organization(organization())
        .role_description(support("idp"))
        .build()?,
    );
    let mut entity_contacts = contacts().into_iter();
    let direct_sp = ServiceProvider::builder(entity.as_str())
        .acs_post("https://example.com/acs")
        .validation(sp_validation_without_crypto())
        .contact(entity_contacts.next().ok_or("missing entity contact")?)
        .role_description(support("sp"))
        .contacts(entity_contacts)
        .build()?;
    let direct_idp = IdentityProvider::builder(entity.as_str())
        .sso_post("https://example.com/sso")
        .organization(organization())
        .role_description(support("idp"))
        .build()?;
    assert_eq!(direct_sp.metadata_xml(), sp.metadata_xml());
    assert_eq!(direct_idp.metadata_xml(), idp.metadata_xml());
    let sp_peer = SpDescriptor::from_metadata_xml(
        entity.clone(),
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_peer = IdpDescriptor::from_metadata_xml(
        entity,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(sp_peer.role_descriptions()?, [support("sp")]);
    assert_eq!(sp_peer.contacts()?, contacts());
    assert_eq!(sp_peer.organization()?, None);
    assert_eq!(idp_peer.role_descriptions()?, [support("idp")]);
    assert_eq!(idp_peer.organization()?, Some(organization()));
    assert!(idp_peer.contacts()?.is_empty());
    Ok(())
}

#[test]
fn selected_roles_keep_their_own_descriptions_in_document_order() -> TestResult {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:f="urn:foreign" entityID="https://example.com">
      <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <ContactPerson contactType="support"><GivenName>SP</GivenName></ContactPerson>
      </SPSSODescriptor>
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <ContactPerson contactType="support"><GivenName>IdP</GivenName></ContactPerson>
      </IDPSSODescriptor>
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
      <SPSSODescriptor protocolSupportEnumeration="urn:other"><ContactPerson/></SPSSODescriptor>
      <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <f:ContactPerson/><f:Organization/>
      </SPSSODescriptor>
      <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <ContactPerson contactType="support"><GivenName>Second SP</GivenName></ContactPerson>
      </SPSSODescriptor>
      <Organization>
        <OrganizationName xml:lang="en">Entity</OrganizationName>
        <OrganizationDisplayName xml:lang="en">Entity</OrganizationDisplayName>
        <OrganizationURL xml:lang="en">https://example.com</OrganizationURL>
      </Organization>
      <ContactPerson contactType="support"><GivenName>Entity</GivenName></ContactPerson>
    </EntityDescriptor>"#;
    let sp = SpMetadata::from_xml(xml)?;
    let idp = IdpMetadata::from_xml(xml)?;
    let roles = sp.role_descriptions()?;
    assert_eq!(roles.len(), 3);
    assert_eq!(roles[0].contacts[0].given_name.as_deref(), Some("SP"));
    assert_eq!(roles[1], saml_rs::RoleDescription::default());
    assert_eq!(
        roles[2].contacts[0].given_name.as_deref(),
        Some("Second SP")
    );
    let roles = idp.role_descriptions()?;
    assert_eq!(roles.len(), 2);
    assert_eq!(roles[1], saml_rs::RoleDescription::default());
    assert_eq!(roles[0].contacts[0].given_name.as_deref(), Some("IdP"));
    assert_eq!(
        idp.as_metadata().contacts()?[0].given_name.as_deref(),
        Some("Entity")
    );
    Ok(())
}

#[test]
fn ui_info_stays_with_the_selected_role() -> TestResult {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:u="urn:oasis:names:tc:SAML:metadata:ui" entityID="https://example.com">
        <Extensions><u:UIInfo/></Extensions>
        <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><u:UIInfo><u:DisplayName xml:lang="en">Library</u:DisplayName></u:UIInfo></Extensions>
        </SPSSODescriptor>
        <IDPSSODescriptor protocolSupportEnumeration="urn:other"><Extensions><u:UIInfo/></Extensions></IDPSSODescriptor>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><UIInfo xmlns="urn:foreign"/></Extensions>
        </IDPSSODescriptor>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><u:UIInfo><u:DisplayName xml:lang="es">Escuela</u:DisplayName></u:UIInfo></Extensions>
        </IDPSSODescriptor>
    </EntityDescriptor>"#;
    assert_eq!(
        SpMetadata::from_xml(xml)?.ui_info()?[0].display_names,
        [LocalizedValue::new("en", "Library")]
    );
    let roles = IdpMetadata::from_xml(xml)?.ui_info()?;
    assert_eq!(roles.len(), 2);
    assert!(roles[0].display_names.is_empty());
    assert_eq!(
        roles[1].display_names,
        [LocalizedValue::new("es", "Escuela")]
    );
    Ok(())
}

#[test]
fn roles_keep_independent_descriptions_and_extensions() -> TestResult {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:u="urn:oasis:names:tc:SAML:metadata:ui" entityID="urn:dual">
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <Extensions><u:UIInfo/><u:DiscoHints><u:DomainHint>first.example</u:DomainHint></u:DiscoHints></Extensions>
        <ContactPerson contactType="support"><GivenName>First</GivenName></ContactPerson>
      </IDPSSODescriptor>
      <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <Extensions><u:UIInfo><u:DisplayName xml:lang="en">SP</u:DisplayName></u:UIInfo></Extensions>
        <ContactPerson/>
      </SPSSODescriptor>
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <Extensions><u:UIInfo><u:DisplayName xml:lang="en">Last</u:DisplayName></u:UIInfo><u:DiscoHints/></Extensions>
      </IDPSSODescriptor>
      <ContactPerson contactType="support"><GivenName>Entity</GivenName></ContactPerson>
    </EntityDescriptor>"#;
    let entity = EntityId::try_new("urn:dual")?;
    let idp =
        IdpDescriptor::from_metadata_xml(entity.clone(), xml, MetadataTrustPolicy::Unverified)?;
    let [first, empty, last] = idp.roles() else {
        return Err("expected three IdP roles".into());
    };
    assert!(matches!(first.ui_info(), Err(SamlError::Invalid(_))));
    assert_eq!(first.disco_hints()?.domain_hints, ["first.example"]);
    assert_eq!(
        first.description()?.contacts[0].given_name.as_deref(),
        Some("First")
    );
    assert_eq!(empty.description()?, saml_rs::RoleDescription::default());
    assert_eq!(empty.ui_info()?, saml_rs::UiInfo::default());
    assert_eq!(empty.disco_hints()?, saml_rs::DiscoHints::default());
    assert_eq!(
        last.ui_info()?.display_names,
        [LocalizedValue::new("en", "Last")]
    );
    assert!(matches!(last.disco_hints(), Err(SamlError::Invalid(_))));
    let sp = SpDescriptor::from_metadata_xml(entity, xml, MetadataTrustPolicy::Unverified)?;
    let [role] = sp.roles() else {
        return Err("expected one SP role".into());
    };
    assert!(matches!(role.description(), Err(SamlError::Invalid(_))));
    assert_eq!(
        role.ui_info()?.display_names,
        [LocalizedValue::new("en", "SP")]
    );
    Ok(())
}

#[test]
fn typed_publishers_exchange_localized_ui_and_idp_hints() -> TestResult {
    let mut ui = saml_rs::UiInfo::default();
    ui.display_names = vec![
        LocalizedValue::new("en", "Books & <More>"),
        LocalizedValue::new("es", "Libros"),
    ];
    ui.descriptions
        .push(LocalizedValue::new("en", "University library"));
    ui.keywords
        .push(LocalizedValue::new("en", "books study+rooms"));
    ui.information_urls
        .push(LocalizedValue::new("en", "https://example.com/?a=1&b=2"));
    ui.privacy_statement_urls
        .push(LocalizedValue::new("es", "https://example.com/privacidad"));
    ui.logos.push(saml_rs::Logo {
        url: "https://example.com/logo.png".into(),
        width: 120.try_into()?,
        height: 60.try_into()?,
        lang: Some("es".into()),
    });
    ui.logos.push(saml_rs::Logo {
        url: "data:image/png;base64,YQ==".into(),
        width: 16.try_into()?,
        height: 16.try_into()?,
        lang: None,
    });
    let mut hints = saml_rs::DiscoHints::default();
    hints.ip_hints = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
    hints.domain_hints.push("example.com".into());
    hints.geolocation_hints.push("geo:40.7,-74".into());
    let entity = EntityId::try_new("https://example.com/metadata")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            entity.clone(),
            AcsEndpoint::post("https://example.com/acs")?,
        )
        .validation(sp_validation_without_crypto())
        .ui_info(ui.clone())
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            entity.clone(),
            SsoEndpoint::post("https://example.com/sso")?,
        )
        .ui_info(ui.clone())
        .disco_hints(hints.clone())
        .scopes([saml_rs::MetadataScope {
            value: "example.com".into(),
            regexp: false,
        }])
        .build()?,
    );
    assert!(sp.metadata_xml().contains(r#"<mdui:Logo width="120" height="60" xml:lang="es">https://example.com/logo.png</mdui:Logo>"#));
    assert!(idp
        .metadata_xml()
        .contains("<mdui:IPHint>2001:db8::/32</mdui:IPHint>"));
    assert_eq!(idp.metadata_xml().matches("<Extensions").count(), 1);
    let sp = SpDescriptor::from_metadata_xml(
        entity.clone(),
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdpDescriptor::from_metadata_xml(
        entity,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(sp.ui_info()?, [ui.clone()]);
    assert_eq!(idp.ui_info()?, [ui]);
    assert_eq!(idp.disco_hints()?, [hints]);
    Ok(())
}

#[test]
fn malformed_ui_fails_only_on_explicit_access() -> TestResult {
    for content in [
        "",
        "<DisplayName>Missing language</DisplayName>",
        r#"<DisplayName xml:lang="en">A</DisplayName><DisplayName xml:lang="EN">B</DisplayName>"#,
        r#"<Logo width="0" height="16">https://example.com/logo</Logo>"#,
        r#"<Description xml:lang="en"><b>HTML</b></Description>"#,
        r#"<InformationURL xml:lang="en">javascript:alert(1)</InformationURL>"#,
        r#"<DisplayName xml:lang="en">A</DisplayName></UIInfo><UIInfo xmlns="urn:oasis:names:tc:SAML:metadata:ui"><DisplayName xml:lang="es">B</DisplayName>"#,
    ] {
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://example.com">
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><UIInfo xmlns="urn:oasis:names:tc:SAML:metadata:ui">{content}</UIInfo></Extensions>
        </IDPSSODescriptor></EntityDescriptor>"#
        );
        let peer = IdpMetadata::from_xml(&xml)?;
        assert_eq!(
            peer.role_descriptions()?,
            [saml_rs::RoleDescription::default()]
        );
        assert!(
            matches!(peer.ui_info(), Err(SamlError::Invalid(_))),
            "{content}"
        );
    }
    Ok(())
}

#[test]
fn generators_reject_invalid_ui_and_discovery_values() {
    let mut sp = raw_sp();
    sp.ui_info
        .display_names
        .push(LocalizedValue::new("en", "bad\0text"));
    assert!(matches!(
        generate_sp_metadata(&sp),
        Err(SamlError::Invalid(_))
    ));
    let mut idp = raw_idp();
    idp.disco_hints.ip_hints.push("192.0.2.1/33".into());
    assert!(matches!(
        generate_idp_metadata(&idp),
        Err(SamlError::Invalid(_))
    ));
}

#[test]
fn discovery_hints_can_stand_alone() -> TestResult {
    let mut idp = raw_idp();
    idp.disco_hints.domain_hints.push("school.example".into());
    let xml = generate_idp_metadata(&idp)?;
    assert!(!xml.contains("UIInfo"));
    assert!(xml.contains("<mdui:DomainHint>school.example</mdui:DomainHint>"));
    let malformed = xml.replace("school.example", "bad domain");
    let peer = IdpMetadata::from_xml(&malformed)?;
    assert_eq!(peer.ui_info()?, [saml_rs::UiInfo::default()]);
    assert!(matches!(peer.disco_hints(), Err(SamlError::Invalid(_))));
    Ok(())
}

#[test]
fn publication_checks_xml_uri_syntax_before_url_parsing() -> TestResult {
    for url in ["ht\ntps://example.com/logo", "https://example.com/%zz"] {
        let mut sp = raw_sp();
        sp.ui_info.logos.push(saml_rs::Logo {
            url: url.into(),
            width: 16.try_into()?,
            height: 16.try_into()?,
            lang: None,
        });
        assert!(
            matches!(generate_sp_metadata(&sp), Err(SamlError::Invalid(_))),
            "{url:?}"
        );
    }
    Ok(())
}
