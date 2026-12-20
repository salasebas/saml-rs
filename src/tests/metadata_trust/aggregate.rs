use super::{idp_metadata_xml, sign_metadata_root, sign_root_metadata, trust, CERT};
use saml_rs::{
    CertificatePem, EndpointUrl, EntityId, MetadataAggregate, MetadataTrustPolicy, ResourceLimit,
    RootValidUntilReason, SamlError, SsoRequestBinding, SsoResponseBinding, TimeWindowField,
    XmlLimits,
};
use std::time::{Duration, UNIX_EPOCH};

const FEDERATION: &str = include_str!("../../../tests/fixtures/metadata/federation-aggregate.xml");
const IDP: &str = "https://idp.example.com/metadata";
const SP: &str = "https://sp.example.com/metadata";
const IDP_GROUP_EXPIRY: u64 = 1_893_456_000;
const FEDERATION_EXPIRY: u64 = 1_924_992_000;

#[test]
fn signed_federation_import_selects_named_idp_and_sp() -> Result<(), Box<dyn std::error::Error>> {
    let federation = FEDERATION.replace(
        r#"Location="https://idp.example.com/sso"/>"#,
        r#"Location="https://idp.example.com/sso"/>
        <saml:Attribute Name="role">
            <saml:AttributeValue><saml:Audience>urn:staff</saml:Audience></saml:AttributeValue>
        </saml:Attribute>"#,
    );
    let xml = sign_metadata_root(&federation, &[])?;
    let aggregate = MetadataAggregate::from_xml(
        &xml,
        trust(&[CertificatePem::new(CERT)]),
        XmlLimits::default(),
    )?;
    let idp = aggregate.idp_descriptor(&EntityId::try_new(IDP)?)?;
    let sp = aggregate.sp_descriptor(&EntityId::try_new(SP)?)?;
    let mut visible = Vec::new();
    for candidate in aggregate.idp_descriptors() {
        let candidate = candidate?;
        if candidate
            .entity_attributes()?
            .assurance_certifications()
            .contains(&"https://refeds.org/sirtfi")
        {
            visible.push((
                candidate.entity_id().clone(),
                candidate.effective_valid_until()?,
                candidate.signed_metadata_xml().map(str::to_owned),
            ));
        }
    }
    assert_eq!(
        visible,
        [(
            EntityId::try_new(IDP)?,
            Some(UNIX_EPOCH + Duration::from_secs(IDP_GROUP_EXPIRY)),
            Some(xml.trim().to_owned())
        )]
    );
    drop(aggregate);

    assert_eq!(idp.entity_id().as_str(), IDP);
    let declarations = idp.roles()[0].advertised_attributes()?;
    let [saml_rs::AttributeValue::Structured(value)] = declarations.as_slice()[0].values() else {
        return Err("expected a structured declaration".into());
    };
    let fragment = roxmltree::Document::parse(value.xml())?;
    let audience = fragment
        .root_element()
        .first_element_child()
        .ok_or("missing audience")?;
    assert!(audience.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Audience")));
    assert_eq!(audience.text(), Some("urn:staff"));
    assert_eq!(
        idp.single_sign_on_location(SsoRequestBinding::Post)?,
        Some(EndpointUrl::try_new("https://idp.example.com/sso")?)
    );
    assert_eq!(sp.entity_id().as_str(), SP);
    assert_eq!(
        sp.assertion_consumer_location(SsoResponseBinding::Post)?,
        Some(EndpointUrl::try_new("https://sp.example.com/acs")?)
    );
    assert_eq!(
        idp.entity_attributes()?.assurance_certifications(),
        ["https://refeds.org/sirtfi"]
    );
    assert!(sp
        .entity_attributes()?
        .assurance_certifications()
        .is_empty());
    assert_eq!(idp.metadata_xml(), xml);
    assert_eq!(sp.metadata_xml(), xml);
    assert_eq!(idp.signed_metadata_xml(), Some(xml.trim()));
    assert_eq!(sp.signed_metadata_xml(), idp.signed_metadata_xml());

    let nested_expiry = UNIX_EPOCH + Duration::from_secs(IDP_GROUP_EXPIRY);
    idp.ensure_valid_at(nested_expiry - Duration::from_secs(1))?;
    assert!(matches!(
        idp.ensure_valid_at(nested_expiry),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil
        })
    ));
    let root_expiry = UNIX_EPOCH + Duration::from_secs(FEDERATION_EXPIRY);
    sp.ensure_valid_at(root_expiry - Duration::from_secs(1))?;
    assert!(matches!(
        sp.ensure_valid_at(root_expiry),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil
        })
    ));
    Ok(())
}

#[test]
fn chooser_skips_only_expired_members() -> Result<(), Box<dyn std::error::Error>> {
    let aggregate = unverified_aggregate(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">
        <EntitiesDescriptor validUntil="2030-01-01T00:00:00Z">
            <EntityDescriptor entityID="inherited">
                <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
            </EntityDescriptor>
        </EntitiesDescriptor>
        <EntityDescriptor entityID="dated" validUntil="2030-01-01T00:00:00Z">
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
        </EntityDescriptor>
        <EntityDescriptor entityID="undated">
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
        </EntityDescriptor>
    </EntitiesDescriptor>"#,
    )?;
    let id = |item: Result<saml_rs::IdpDescriptor, SamlError>| {
        item.map(|idp| idp.entity_id().as_str().to_owned())
    };
    let all = aggregate
        .idp_descriptors()
        .map(id)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(all, ["inherited", "dated", "undated"]);
    let choices = |now| {
        aggregate
            .unexpired_idp_descriptors(now)
            .map(id)
            .collect::<Result<Vec<_>, _>>()
    };
    let expiry = UNIX_EPOCH + Duration::from_secs(IDP_GROUP_EXPIRY);
    let tick = Duration::from_nanos(100);
    assert_eq!(choices(expiry - tick)?, all);
    assert_eq!(choices(expiry)?, ["undated"]);
    assert_eq!(choices(expiry + tick)?, ["undated"]);
    Ok(())
}

const MAX_VALIDITY: Duration = Duration::from_secs(28 * 86_400);
const ROOT_VALID_UNTIL: &str = r#" validUntil="2031-01-01T00:00:00Z""#;

fn unverified_aggregate(xml: &str) -> Result<MetadataAggregate, SamlError> {
    MetadataAggregate::from_xml(xml, MetadataTrustPolicy::Unverified, XmlLimits::default())
}

fn root_refused<T>(result: Result<T, SamlError>) -> Option<RootValidUntilReason> {
    match result {
        Err(SamlError::MetadataRootValidUntilRefused { reason }) => Some(reason),
        _ => None,
    }
}

#[test]
fn federation_root_valid_until_is_bounded_by_the_max_validity(
) -> Result<(), Box<dyn std::error::Error>> {
    let earliest_accepted = UNIX_EPOCH + Duration::from_secs(FEDERATION_EXPIRY) - MAX_VALIDITY;
    let aggregate = unverified_aggregate(FEDERATION)?
        .require_root_valid_until(earliest_accepted, MAX_VALIDITY)?;
    aggregate
        .idp_descriptor(&EntityId::try_new(IDP)?)?
        .require_root_valid_until(earliest_accepted, MAX_VALIDITY)?;

    let too_early = earliest_accepted - Duration::from_secs(1);
    assert_eq!(
        root_refused(
            unverified_aggregate(FEDERATION)?.require_root_valid_until(too_early, MAX_VALIDITY)
        ),
        Some(RootValidUntilReason::BeyondMaxValidity)
    );

    let nested_expiry = UNIX_EPOCH + Duration::from_secs(IDP_GROUP_EXPIRY);
    let idp = aggregate.idp_descriptor(&EntityId::try_new(IDP)?)?;
    idp.ensure_valid_at(nested_expiry - Duration::from_secs(86_400))?;
    assert_eq!(
        root_refused(
            idp.require_root_valid_until(nested_expiry - Duration::from_secs(86_400), MAX_VALIDITY)
        ),
        Some(RootValidUntilReason::BeyondMaxValidity)
    );
    Ok(())
}

#[test]
fn federation_root_without_valid_until_is_refused_despite_inner_bounds(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = FEDERATION.replace(ROOT_VALID_UNTIL, "");
    let now = UNIX_EPOCH + Duration::from_secs(IDP_GROUP_EXPIRY - 86_400);
    let aggregate = unverified_aggregate(&xml)?;
    let idp = aggregate.idp_descriptor(&EntityId::try_new(IDP)?)?;
    idp.ensure_valid_at(now)?;

    assert_eq!(
        root_refused(idp.require_root_valid_until(now, MAX_VALIDITY)),
        Some(RootValidUntilReason::Missing)
    );
    assert_eq!(
        root_refused(aggregate.require_root_valid_until(now, MAX_VALIDITY)),
        Some(RootValidUntilReason::Missing)
    );
    Ok(())
}

#[test]
fn federation_root_with_malformed_valid_until_is_refused_by_the_requirement(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = FEDERATION.replace(ROOT_VALID_UNTIL, r#" validUntil="soon""#);
    let now = UNIX_EPOCH + Duration::from_secs(IDP_GROUP_EXPIRY - 86_400);

    assert!(matches!(
        unverified_aggregate(&xml)?.require_root_valid_until(now, MAX_VALIDITY),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil
        })
    ));
    Ok(())
}

#[test]
fn federation_import_requires_a_root_signature_when_pinned(
) -> Result<(), Box<dyn std::error::Error>> {
    let certificates = [CertificatePem::new(CERT)];
    let limits = XmlLimits::default();
    assert!(matches!(
        MetadataAggregate::from_signed_metadata(FEDERATION, &certificates, limits),
        Err(SamlError::SignatureMissing)
    ));
    let signed_member = sign_root_metadata(idp_metadata_xml())?;
    let child_signed_only = FEDERATION.replace(
        "</md:EntitiesDescriptor>\n    <md:EntityDescriptor entityID=\"https://sp.example.com/metadata\">",
        &format!(
            "</md:EntitiesDescriptor>{signed_member}<md:EntityDescriptor entityID=\"{SP}\">"
        ),
    );
    assert!(matches!(
        MetadataAggregate::from_xml(&child_signed_only, trust(&certificates), limits),
        Err(SamlError::SignedReferenceMismatch)
    ));
    Ok(())
}

#[test]
fn signed_federation_import_honors_raised_byte_limit() -> Result<(), Box<dyn std::error::Error>> {
    let mut limits = XmlLimits::default();
    let end = "</md:EntitiesDescriptor>";
    let mut xml = FEDERATION
        .trim_end()
        .strip_suffix(end)
        .ok_or("missing group end")?
        .to_owned();
    let mut index = 0;
    while xml.len() + 512 < limits.max_bytes {
        xml.push_str(&format!(
            r#"<md:EntityDescriptor entityID="https://member-{index}.example.com/metadata"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://member-{index}.example.com/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>"#
        ));
        index += 1;
    }
    xml.push_str(end);
    let signed = sign_metadata_root(&xml, &[])?;
    let certificates = [CertificatePem::new(CERT)];
    assert!(matches!(
        MetadataAggregate::from_signed_metadata(&signed, &certificates, limits),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlBytes,
            ..
        })
    ));
    limits.max_bytes = signed.len();
    let aggregate = MetadataAggregate::from_signed_metadata(&signed, &certificates, limits)?;
    let sp = aggregate.sp_descriptor(&EntityId::try_new(format!(
        "https://member-{}.example.com/metadata",
        index - 1
    ))?)?;
    assert_eq!(
        sp.assertion_consumer_location(SsoResponseBinding::Post)?,
        Some(EndpointUrl::try_new(format!(
            "https://member-{}.example.com/acs",
            index - 1
        ))?)
    );
    Ok(())
}

#[test]
fn federation_checks_signed_members_without_losing_unsigned_peers(
) -> Result<(), Box<dyn std::error::Error>> {
    let idp = sign_root_metadata(idp_metadata_xml())?;
    let unsigned_sp = super::sp_metadata_xml();
    let group = format!(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="_group" cacheDuration="PT1H"><EntitiesDescriptor>{idp}</EntitiesDescriptor>{unsigned_sp}</EntitiesDescriptor>"#
    );
    let certificates = [CertificatePem::new(CERT)];
    let import = |xml: &str| {
        MetadataAggregate::from_signed_metadata(xml, &certificates, XmlLimits::default())
    };
    let signed = sign_root_metadata(&group)?;
    let aggregate = import(&signed)?;
    let idp_id = EntityId::try_new(IDP)?;
    let sp_id = EntityId::try_new(SP)?;
    assert_eq!(
        aggregate.idp_descriptor(&idp_id)?.signed_metadata_xml(),
        Some(signed.as_str())
    );
    aggregate.sp_descriptor(&sp_id)?;

    assert!(aggregate.excluded_entity_ids().is_empty());
    assert!(matches!(
        import(&signed.replace("/acs", "/changed")),
        Err(SamlError::SignatureVerification { .. })
    ));
    let changed = sign_root_metadata(&group.replace("/sso", "/changed"))?;
    let filtered = import(&changed)?;
    assert!(matches!(
        filtered.idp_descriptor(&idp_id),
        Err(SamlError::MetadataEntityNotFound { .. })
    ));
    assert_eq!(filtered.excluded_entity_ids(), [IDP]);
    assert!(filtered.idp_descriptors().next().is_none());
    assert!(filtered
        .unexpired_idp_descriptors(UNIX_EPOCH)
        .next()
        .is_none());
    filtered.sp_descriptor(&sp_id)?;

    let unnamed = sign_root_metadata(&group.replace(&format!(r#" entityID="{IDP}""#), ""))?;
    assert!(
        matches!(import(&unnamed), Err(SamlError::MissingMetadata(name)) if name == "entityID")
    );

    let blank = sign_root_metadata(&group.replace(IDP, " &#x9;"))?;
    assert!(matches!(import(&blank), Err(SamlError::MissingMetadata(name)) if name == "entityID"));
    let nonbreaking = sign_root_metadata(&group.replace(IDP, "&#xA0;"))?;
    assert_eq!(import(&nonbreaking)?.excluded_entity_ids(), ["\u{a0}"]);

    let duplicate = sign_root_metadata(&group.replace("/sso", "/changed").replace(SP, IDP))?;
    assert!(matches!(
        import(&duplicate)?.sp_descriptor(&idp_id),
        Err(SamlError::DuplicateMetadataEntity { .. })
    ));
    Ok(())
}

#[test]
fn federation_does_not_trust_a_members_inline_certificate() -> Result<(), Box<dyn std::error::Error>>
{
    let member_cert = include_str!("../../../tests/fixtures/key/idp/cert.cer");
    let member = super::sign_idp_metadata_with(
        super::RSA_SHA256,
        super::SHA256,
        include_str!("../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"),
        member_cert,
    )?;
    let xml = sign_root_metadata(&format!(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="_group" cacheDuration="PT1H">{member}</EntitiesDescriptor>"#
    ))?;
    let limits = XmlLimits::default();
    assert!(matches!(
        MetadataAggregate::from_signed_metadata(&xml, &[CertificatePem::new(member_cert)], limits),
        Err(SamlError::SignatureVerification {
            reason: saml_rs::SignatureVerificationReason::XmlSignature
        })
    ));
    let aggregate =
        MetadataAggregate::from_signed_metadata(&xml, &[CertificatePem::new(CERT)], limits)?;
    assert_eq!(aggregate.excluded_entity_ids(), [IDP]);
    assert!(matches!(
        aggregate.idp_descriptor(&EntityId::try_new(IDP)?),
        Err(SamlError::MetadataEntityNotFound { .. })
    ));
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn federation_excludes_only_the_member_using_a_disallowed_algorithm(
) -> Result<(), Box<dyn std::error::Error>> {
    let member = super::sign_idp_metadata_with(
        bergshamra::core::algorithm::RSA_MD5,
        super::SHA256,
        super::PRIVKEY,
        CERT,
    )?;
    let sp = super::sp_metadata_xml();
    let xml = sign_root_metadata(&format!(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="_group" cacheDuration="PT1H">{member}{sp}</EntitiesDescriptor>"#
    ))?;
    let aggregate = MetadataAggregate::from_xml(
        &xml,
        trust(&[CertificatePem::new(CERT)]),
        XmlLimits::default(),
    )?;
    assert_eq!(aggregate.excluded_entity_ids(), [IDP]);
    aggregate.sp_descriptor(&EntityId::try_new(SP)?)?;
    Ok(())
}
