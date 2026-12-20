use saml_rs::constants::CertUse;
use saml_rs::metadata::{generate_metadata_aggregate, MetadataMember};
use saml_rs::{EntityId, MetadataAggregate, MetadataTrustPolicy, SamlError, XmlLimits};

const FEDERATION: &str = include_str!("fixtures/metadata/federation-aggregate.xml");

#[test]
fn declared_certificates_belong_to_the_selected_entity_role_and_use(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
        xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <EntityDescriptor entityID="other">
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>QUFB</ds:X509Certificate></ds:X509Data></ds:KeyInfo><EncryptionMethod Algorithm="urn:other"/></KeyDescriptor>
            </IDPSSODescriptor>
        </EntityDescriptor>
        <EntityDescriptor entityID="dual">
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>QkJC</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
            </IDPSSODescriptor>
            <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>Q0ND</ds:X509Certificate></ds:X509Data></ds:KeyInfo><EncryptionMethod Algorithm="urn:dual"/></KeyDescriptor>
            </SPSSODescriptor>
        </EntityDescriptor>
    </EntitiesDescriptor>"#;
    let aggregate =
        MetadataAggregate::from_xml(xml, MetadataTrustPolicy::Unverified, XmlLimits::default())?;
    let entity = EntityId::try_new("dual")?;
    let idp = aggregate.idp_descriptor(&entity)?;
    let sp = aggregate.sp_descriptor(&entity)?;
    assert_eq!(idp.x509_certificates(CertUse::Signing), ["QkJC"]);
    assert!(idp.x509_certificates(CertUse::Encryption).is_empty());
    assert_eq!(sp.x509_certificates(CertUse::Encryption), ["Q0ND"]);
    assert!(sp.x509_certificates(CertUse::Signing).is_empty());
    assert!(idp.encryption_key_descriptors().next().is_none());
    let keys = sp.encryption_key_descriptors().collect::<Vec<_>>();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].certificates, ["Q0ND"]);
    assert_eq!(keys[0].algorithms, ["urn:dual"]);
    let other = aggregate.idp_descriptor(&EntityId::try_new("other")?)?;
    let shared = other
        .encryption_key_descriptors()
        .next()
        .ok_or("missing shared key")?;
    assert_eq!(shared.algorithms, ["urn:other"]);
    Ok(())
}

#[test]
fn federation_import_distinguishes_missing_ids_from_duplicate_ids(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp_id = EntityId::try_new("https://sp.example.com/metadata")?;
    let absent_id = EntityId::try_new("https://missing.example.com/metadata")?;
    let xml = FEDERATION.replacen(
        "https://other.example.com/metadata",
        " https://sp.example.com/metadata ",
        1,
    );
    let aggregate =
        MetadataAggregate::from_xml(&xml, MetadataTrustPolicy::Unverified, XmlLimits::default())?;

    assert!(matches!(
        aggregate.idp_descriptor(&absent_id),
        Err(SamlError::MetadataEntityNotFound { entity_id, .. }) if entity_id == absent_id
    ));
    assert!(matches!(
        aggregate.sp_descriptor(&sp_id),
        Err(SamlError::DuplicateMetadataEntity { entity_id, .. }) if entity_id == sp_id
    ));
    let idp = aggregate.idp_descriptor(&EntityId::try_new("https://idp.example.com/metadata")?)?;
    assert!(idp.signed_metadata_xml().is_none());
    Ok(())
}

#[test]
fn federation_import_requires_a_metadata_group_root() {
    for xml in [
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"/>"#,
        r#"<EntitiesDescriptor xmlns="urn:example:extension"/>"#,
    ] {
        assert!(matches!(
            MetadataAggregate::from_xml(xml, MetadataTrustPolicy::Unverified, XmlLimits::default()),
            Err(SamlError::MissingMetadata(element)) if element == "EntitiesDescriptor"
        ));
    }
}

#[test]
fn entity_descriptors_outside_metadata_groups_are_not_aggregate_members(
) -> Result<(), Box<dyn std::error::Error>> {
    let extension = FEDERATION.replacen(
        "<md:Extensions>",
        r#"<md:Extensions><custom:Extension xmlns:custom="urn:example:extension">
            <md:EntityDescriptor entityID="https://idp.example.com/metadata"/>
        </custom:Extension>"#,
        1,
    );
    let foreign_members = FEDERATION.replacen(
        "<md:EntityDescriptor",
        r#"<EntityDescriptor xmlns="urn:example:extension" entityID="https://idp.example.com/metadata"/>
        <EntitiesDescriptor xmlns="urn:example:extension">
            <md:EntityDescriptor entityID="https://sp.example.com/metadata"/>
        </EntitiesDescriptor>
        <md:EntityDescriptor"#,
        1,
    );
    let idp = EntityId::try_new("https://idp.example.com/metadata")?;
    let sp = EntityId::try_new("https://sp.example.com/metadata")?;
    for xml in [extension, foreign_members] {
        let aggregate = MetadataAggregate::from_xml(
            &xml,
            MetadataTrustPolicy::Unverified,
            XmlLimits::default(),
        )?;
        aggregate.idp_descriptor(&idp)?;
        aggregate.sp_descriptor(&sp)?;
    }
    Ok(())
}

#[test]
fn idp_enumeration_reports_ambiguous_and_invalid_members_and_continues(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">
        <EntityDescriptor entityID="same"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>
        <EntityDescriptor entityID=" same "><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>
        <EntityDescriptor entityID="same"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>
        <EntityDescriptor><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>
        <EntityDescriptor entityID="broken"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="bad"/></EntityDescriptor>
        <EntityDescriptor entityID="bad-date" validUntil="invalid"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>
        <EntityDescriptor entityID="old"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol"/></EntityDescriptor>
        <EntityDescriptor entityID="dual">
            <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
        </EntityDescriptor>
    </EntitiesDescriptor>"#;
    let aggregate =
        MetadataAggregate::from_xml(xml, MetadataTrustPolicy::Unverified, XmlLimits::default())?;
    check_members(aggregate.idp_descriptors())?;
    check_members(aggregate.unexpired_idp_descriptors(std::time::UNIX_EPOCH))
}

fn check_members(
    mut members: impl Iterator<Item = Result<saml_rs::IdpDescriptor, SamlError>>
        + std::panic::UnwindSafe,
) -> Result<(), Box<dyn std::error::Error>> {
    assert!(
        matches!(members.next(), Some(Err(SamlError::DuplicateMetadataEntity {entity_id, ..})) if entity_id.as_str() == "same")
    );
    assert!(
        matches!(members.next(), Some(Err(SamlError::MissingMetadata(name))) if name == "entityID")
    );
    assert!(
        matches!(members.next(), Some(Err(SamlError::Invalid(message))) if message.contains("WantAuthnRequestsSigned"))
    );
    assert!(matches!(
        members.next(),
        Some(Err(SamlError::TimeWindowInvalid {
            field: saml_rs::TimeWindowField::MetadataValidUntil,
            ..
        }))
    ));
    assert_eq!(
        members
            .next()
            .ok_or("missing dual-role IdP")??
            .entity_id()
            .as_str(),
        "dual"
    );
    assert!(members.next().is_none());
    Ok(())
}

#[test]
fn published_members_keep_their_endpoints_and_inherit_the_group_cache_duration(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::Binding;
    use saml_rs::metadata::{Endpoint, IdpMetadataInput, MetadataLifetime, SpMetadataInput};
    use std::time::{Duration, UNIX_EPOCH};

    let acs = "https://sp.example/acs?a=1&b=2";
    let sso = "https://idp.example/sso";
    let mut sp = SpMetadataInput::default();
    sp.entity_id = "https://sp.example".into();
    sp.assertion_consumer_services
        .push(Endpoint::new(Binding::Post, acs));
    let mut idp = IdpMetadataInput::default();
    idp.entity_id = "https://idp.example".into();
    idp.single_sign_on_services
        .push(Endpoint::new(Binding::Redirect, sso));
    let hour = Duration::from_secs(3600);
    let two_days = Duration::from_secs(172800);
    idp.lifetime = Some(MetadataLifetime::CacheDuration(hour));
    let xml = generate_metadata_aggregate(
        &[MetadataMember::Sp(&sp), MetadataMember::Idp(&idp)],
        Some(MetadataLifetime::CacheDuration(two_days)),
    )?;
    let aggregate =
        MetadataAggregate::from_xml(&xml, MetadataTrustPolicy::Unverified, XmlLimits::default())?;
    let service = aggregate.sp_descriptor(&EntityId::try_new(&sp.entity_id)?)?;
    let identity = aggregate.idp_descriptor(&EntityId::try_new(&idp.entity_id)?)?;
    assert_eq!(
        service.assertion_consumer_location(saml_rs::SsoResponseBinding::Post)?,
        Some(saml_rs::EndpointUrl::try_new(acs)?)
    );
    assert_eq!(
        identity.single_sign_on_location(saml_rs::SsoRequestBinding::Redirect)?,
        Some(saml_rs::EndpointUrl::try_new(sso)?)
    );
    assert_eq!(service.refresh_at(UNIX_EPOCH)?, Some(UNIX_EPOCH + two_days));
    assert_eq!(identity.refresh_at(UNIX_EPOCH)?, Some(UNIX_EPOCH + hour));
    Ok(())
}

#[test]
fn an_aggregate_requires_at_least_one_member_and_distinct_ids(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::Binding;
    use saml_rs::metadata::{Endpoint, SpMetadataInput};

    assert!(matches!(
        generate_metadata_aggregate(&[], None),
        Err(SamlError::MissingMetadata(name)) if name == "EntityDescriptor"
    ));
    let mut sp = SpMetadataInput::default();
    sp.entity_id = "https://sp.example".into();
    sp.assertion_consumer_services
        .push(Endpoint::new(Binding::Post, "https://sp.example/acs"));
    let member = MetadataMember::Sp(&sp);
    let xml = generate_metadata_aggregate(&[member], None)?;
    let document = roxmltree::Document::parse(&xml)?;
    let root = document.root_element();
    assert_eq!(root.tag_name().name(), "EntitiesDescriptor");
    assert_eq!(root.attribute("cacheDuration"), Some("PT86400S"));
    let duplicate = generate_metadata_aggregate(&[member; 2], None);
    assert!(
        matches!(duplicate, Err(SamlError::DuplicateMetadataEntity { entity_id, .. }) if entity_id.as_str() == sp.entity_id)
    );
    Ok(())
}
