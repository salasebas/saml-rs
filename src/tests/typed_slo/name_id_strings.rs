use super::*;

#[test]
fn service_provider_logout_request_needs_a_character_other_than_xml_whitespace(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;

    let non_xml_whitespace = NameId::new("\u{a0}")
        .with_name_qualifier("\u{2003}")
        .with_sp_name_qualifier("\u{a0}")
        .with_sp_provided_id("\u{2003}");
    sp.start_slo(
        &idp_descriptor,
        &subject_for(non_xml_whitespace)?,
        StartSlo::post(),
    )?;

    for refused in [
        NameId::new(""),
        NameId::new(" \t\r\n"),
        NameId::new("alice").with_name_qualifier(""),
        NameId::new("alice").with_sp_name_qualifier(" "),
        NameId::new("alice").with_sp_provided_id("\t"),
    ] {
        let subject = subject_for(refused)?;
        let started = sp.start_slo(&idp_descriptor, &subject, StartSlo::post());
        assert!(
            matches!(started, Err(SamlError::Invalid(_))),
            "{subject:?}: {started:?}"
        );
        let started = sp.start_async_slo(&idp_descriptor, &subject, StartSlo::redirect());
        assert!(
            matches!(started, Err(SamlError::Invalid(_))),
            "asynchronous {subject:?}: {started:?}"
        );
    }
    Ok(())
}

#[test]
fn service_provider_rejects_an_invalid_entity_before_logout_encryption(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, peer) = descriptors(&sp, &idp)?;
    let encrypt = saml_rs::IdentifierEncryptionPolicy::EncryptIdentifiers;
    let at_limit = format!("urn:{}", "a".repeat(1020));
    let valid = subject_for(entity(&at_limit))?;
    sp.start_slo(&peer, &valid, StartSlo::redirect())?;
    assert!(matches!(
        sp.start_slo(
            &peer,
            &valid,
            StartSlo::soap().identifier_encryption(encrypt)
        ),
        Err(SamlError::MissingMetadata(what)) if what == "encryption certificate"
    ));

    for name_id in [
        entity("partner.example.org"),
        entity(&format!("{at_limit}a")),
        entity(&format!(" {PARTNER}")),
        entity(PARTNER).with_name_qualifier(IDP_ENTITY_ID),
        entity(PARTNER).with_sp_name_qualifier(SP_ENTITY_ID),
        entity(PARTNER).with_sp_provided_id("partner-7"),
        NameId::new(PARTNER)
            .with_format(NameIdFormat::Custom(format!(
                " {} ",
                NameIdFormat::Entity.as_uri()
            )))
            .with_name_qualifier(IDP_ENTITY_ID),
    ] {
        let subject = subject_for(name_id)?;
        for options in [
            StartSlo::redirect(),
            StartSlo::soap().identifier_encryption(encrypt),
        ] {
            let started = sp.start_slo(&peer, &subject, options);
            assert!(matches!(started, Err(SamlError::Invalid(_))), "{subject:?}");
        }
    }
    Ok(())
}
