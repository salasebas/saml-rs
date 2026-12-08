use saml_rs::{
    EntityId, IdpDescriptor, MetadataAggregate, MetadataTrustPolicy, SamlError, SpDescriptor,
    XmlLimits,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const OTHER_IDP: &str = "https://other-idp.example.org/metadata";
const NAMESPACES: &str = r#"xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi""#;
const SP_ROLE: &str = r#"<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs"/></SPSSODescriptor>"#;
const HOME_FEDERATION: &str = "http://www.swamid.se/";
const OTHER_FEDERATION: &str = "https://incommon.org";

fn registration_info(authority: &str) -> String {
    format!(
        r#"<Extensions><mdrpi:RegistrationInfo registrationAuthority="{authority}" registrationInstant="2020-01-01T00:00:00Z"><mdrpi:RegistrationPolicy xml:lang="en">https://registrar.example.org/policy</mdrpi:RegistrationPolicy></mdrpi:RegistrationInfo></Extensions>"#
    )
}

fn sp_entity(extensions: &str) -> String {
    format!(r#"<EntityDescriptor entityID="{SP}">{extensions}{SP_ROLE}</EntityDescriptor>"#)
}

fn idp_entity(entity_id: &str, extensions: &str) -> String {
    format!(
        r#"<EntityDescriptor entityID="{entity_id}">{extensions}<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{entity_id}/sso"/></IDPSSODescriptor></EntityDescriptor>"#
    )
}

fn group(extensions: &str, members: &str) -> String {
    format!(
        r#"<EntitiesDescriptor {NAMESPACES} Name="https://federation.example.org">{extensions}{members}</EntitiesDescriptor>"#
    )
}

fn sp_document(extensions: &str) -> String {
    sp_entity(extensions).replacen(
        "<EntityDescriptor",
        &format!("<EntityDescriptor {NAMESPACES}"),
        1,
    )
}

fn import_sp(xml: &str) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(EntityId::try_new(SP)?, xml, MetadataTrustPolicy::Unverified)
}

#[test]
fn registrar_comes_from_the_entity_or_an_enclosing_group() -> TestResult {
    let role_extensions = SP_ROLE.replacen(
        "<AssertionConsumerService",
        &format!(
            "{}<AssertionConsumerService",
            registration_info(OTHER_FEDERATION)
        ),
        1,
    );
    for (case, xml, expected) in [
        (
            "entity Extensions",
            sp_document(&registration_info(HOME_FEDERATION)),
            Some(HOME_FEDERATION),
        ),
        (
            "enclosing EntitiesDescriptor",
            group(&registration_info(HOME_FEDERATION), &sp_entity("")),
            Some(HOME_FEDERATION),
        ),
        (
            "value with surrounding spaces, an xs:string",
            sp_document(&registration_info(" http://www.swamid.se/ ")),
            Some(" http://www.swamid.se/ "),
        ),
        ("no RegistrationInfo", sp_document(""), None),
        (
            "role descriptor Extensions",
            format!(
                r#"<EntityDescriptor {NAMESPACES} entityID="{SP}">{role_extensions}</EntityDescriptor>"#
            ),
            None,
        ),
        (
            "RegistrationInfo outside the mdrpi namespace",
            sp_document(&registration_info(OTHER_FEDERATION).replace(
                "<mdrpi:RegistrationInfo ",
                r#"<mdrpi:RegistrationInfo xmlns:mdrpi="urn:example:other" "#,
            )),
            None,
        ),
    ] {
        assert_eq!(
            import_sp(&xml)?.registration_authority()?,
            expected,
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn aggregate_member_reads_its_own_or_its_group_registrar() -> TestResult {
    let xml = group(
        "",
        &[
            idp_entity(IDP, &registration_info(HOME_FEDERATION)),
            group(
                &registration_info(OTHER_FEDERATION),
                &idp_entity(OTHER_IDP, ""),
            )
            .replacen(&format!(" {NAMESPACES}"), "", 1),
        ]
        .concat(),
    );
    let aggregate =
        MetadataAggregate::from_xml(&xml, MetadataTrustPolicy::Unverified, XmlLimits::default())?;

    for (entity_id, expected) in [(IDP, HOME_FEDERATION), (OTHER_IDP, OTHER_FEDERATION)] {
        let idp = aggregate.idp_descriptor(&EntityId::try_new(entity_id)?)?;
        assert_eq!(idp.registration_authority()?, Some(expected), "{entity_id}");
    }
    Ok(())
}

#[test]
fn ambiguous_or_incomplete_registration_info_is_refused_when_read() -> TestResult {
    let info = registration_info(HOME_FEDERATION);
    let two_in_one = info.replacen(
        "</Extensions>",
        &format!(
            "{}</Extensions>",
            registration_info(OTHER_FEDERATION)
                .trim_start_matches("<Extensions>")
                .trim_end_matches("</Extensions>")
        ),
        1,
    );
    for (case, xml) in [
        ("two in one Extensions", sp_document(&two_in_one)),
        (
            "same registrar on the group and the entity",
            group(&info, &sp_entity(&info)),
        ),
        (
            "missing registrationAuthority",
            sp_document(&info.replace(r#" registrationAuthority="http://www.swamid.se/""#, "")),
        ),
    ] {
        let sp = import_sp(&xml)?;
        assert!(
            matches!(sp.registration_authority(), Err(SamlError::Invalid(_))),
            "{case}"
        );
    }

    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        &group(&info, &idp_entity(IDP, &info)),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        idp.registration_authority(),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}
