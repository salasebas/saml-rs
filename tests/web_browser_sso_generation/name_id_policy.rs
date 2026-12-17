use super::*;
use saml_rs::NameIdCreationRequest;
use std::time::SystemTime;

const AFFILIATION: &str = "https://federation.example.com/affiliation?group=research&region=west";

#[test]
fn signed_browser_sso_issues_an_affiliation_qualified_persistent_name_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut sp_validation = signing_sp_validation();
    sp_validation.name_id_creation = NameIdCreationPolicy::AllowCreate;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS)?.with_default(),
        )
        .name_id_format(NameIdFormat::Persistent)
        .credentials(signing_credentials())
        .validation(sp_validation)
        .build()?,
    );
    let idp = idp_with(signed_authn_request_idp_validation(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(
        &idp_descriptor,
        StartSso::post().sp_name_qualifier(EntityId::try_new(AFFILIATION)?),
    )?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let policy = received
        .message()
        .name_id_policy()
        .ok_or("missing NameIDPolicy")?;
    assert_eq!(policy.format(), Some(&NameIdFormat::Persistent));
    assert_eq!(
        policy.creation_request(),
        NameIdCreationRequest::AllowCreate
    );
    assert_eq!(policy.sp_name_qualifier(), Some(AFFILIATION));

    let qualifier = policy
        .sp_name_qualifier()
        .ok_or("missing SPNameQualifier")?;
    let principal = NameId::generate_persistent().with_sp_name_qualifier(qualifier);
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal.clone(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    assert_eq!(session.name_id(), Some(&principal));
    Ok(())
}

#[test]
fn a_name_id_without_a_format_meets_a_policy_for_the_first_configured_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS)?.with_default(),
        )
        .name_id_format(NameIdFormat::Persistent)
        .credentials(signing_credentials())
        .validation(signing_sp_validation())
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .name_id_formats([NameIdFormat::Persistent, NameIdFormat::Transient])
        .credentials(signing_credentials())
        .validation(signed_authn_request_idp_validation())
        .build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;

    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(NameId::new("opaque-7f3a"), SystemTime::now()),
        RespondSso::post(),
    )?;
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    assert_eq!(
        session.name_id(),
        Some(&NameId::new("opaque-7f3a").with_format(NameIdFormat::Persistent))
    );
    Ok(())
}

#[test]
fn start_sso_rejects_a_relative_sp_name_qualifier() -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let qualifier = EntityId::try_new("federation.example.com/research")?;

    let attempt = sp.start_sso(
        &idp_descriptor,
        StartSso::post().sp_name_qualifier(qualifier),
    );

    assert!(matches!(attempt, Err(SamlError::Invalid(_))));
    Ok(())
}

#[test]
fn start_sso_rejects_a_qualifier_with_entity_format() -> Result<(), Box<dyn std::error::Error>> {
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    for format in [
        NameIdFormat::Entity,
        NameIdFormat::Custom(format!(" {} ", NameIdFormat::Entity.as_uri())),
    ] {
        let sp = ServiceProvider::new(
            SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
                .name_id_format(format)
                .build()?,
        );
        let (_, idp_descriptor) = descriptors(&sp, &idp)?;
        sp.start_sso(&idp_descriptor, StartSso::post())?;
        let attempt = sp.start_sso(
            &idp_descriptor,
            StartSso::post().sp_name_qualifier(EntityId::try_new(AFFILIATION)?),
        );
        assert!(
            matches!(attempt, Err(SamlError::Invalid(message)) if message.contains("SPNameQualifier") && message.contains("entity"))
        );
    }
    Ok(())
}

#[test]
fn persistent_authn_request_allows_identifier_creation_unless_disabled(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut not_creating = SpValidationPolicy::default();
    not_creating.name_id_creation = NameIdCreationPolicy::DoNotAllowCreate;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    for (sp_validation, expected) in [
        (
            SpValidationPolicy::default(),
            NameIdCreationRequest::AllowCreate,
        ),
        (not_creating, NameIdCreationRequest::DoNotAllowCreate),
    ] {
        let sp = ServiceProvider::new(
            SpConfig::builder(
                EntityId::try_new(SP_ENTITY_ID)?,
                AcsEndpoint::post(SP_ACS)?.with_default(),
            )
            .name_id_format(NameIdFormat::Persistent)
            .validation(sp_validation)
            .build()?,
        );
        let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
        let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
        let received = idp.receive_sso(
            &sp_descriptor,
            Inbound::post(started.outbound.post_form()?.fields().to_vec()),
            validation(),
        )?;
        let policy = received
            .message()
            .name_id_policy()
            .ok_or("missing NameIDPolicy")?;
        assert_eq!(policy.format(), Some(&NameIdFormat::Persistent));
        assert_eq!(policy.creation_request(), expected);
    }
    Ok(())
}

#[test]
fn signed_login_without_name_id_policy_accepts_an_idp_selected_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS)?.with_default(),
        )
        .name_id_format(NameIdFormat::Persistent)
        .credentials(signing_credentials())
        .validation(signing_sp_validation())
        .build()?,
    );
    let idp = idp_with(signed_authn_request_idp_validation(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post().omit_name_id_policy())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    assert!(received.message().name_id_policy().is_none());
    let principal = NameId::generate_transient();
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal.clone(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    assert_eq!(session.name_id(), Some(&principal));
    Ok(())
}

#[test]
fn omitting_name_id_policy_conflicts_with_a_qualifier_in_either_order(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (_, descriptor) = descriptors(&sp, &idp)?;
    let qualifier = EntityId::try_new(AFFILIATION)?;
    for options in [
        StartSso::redirect()
            .omit_name_id_policy()
            .sp_name_qualifier(qualifier.clone()),
        StartSso::redirect()
            .sp_name_qualifier(qualifier)
            .omit_name_id_policy(),
    ] {
        assert!(
            matches!(sp.start_sso(&descriptor, options), Err(SamlError::Invalid(message)) if message.contains("SPNameQualifier"))
        );
    }
    Ok(())
}

#[test]
fn required_subject_survives_storage_and_rejects_an_account_switch(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let alice = NameId::new("alice&co")
        .with_format(NameIdFormat::Persistent)
        .with_name_qualifier(IDP_ENTITY_ID)
        .with_sp_name_qualifier(AFFILIATION)
        .with_sp_provided_id("local-alice");
    let started = sp.start_sso(
        &idp_descriptor,
        StartSso::post().require_subject(alice.clone()),
    )?;
    let snapshot = started.pending.snapshot();
    #[cfg(feature = "serde")]
    let snapshot = serde_json::from_str(&serde_json::to_string(&snapshot)?)?;
    let pending = saml_rs::PendingAuthnRequest::from_snapshot(snapshot)?;
    let xml = authn_request_xml(&started.outbound)?;
    let login = |request: &str, user: NameId| -> Result<_, SamlError> {
        let received = idp.receive_sso(
            &sp_descriptor,
            Inbound::post(vec![FormField::new(
                "SAMLRequest",
                STANDARD.encode(request),
            )]),
            validation(),
        )?;
        let response = idp.respond_sso(
            &sp_descriptor,
            &received,
            SsoAssertion::new(user, SystemTime::now()),
            RespondSso::post(),
        )?;
        sp.finish_sso(
            &idp_descriptor,
            &pending,
            Inbound::post(response.post_form()?.fields().to_vec()),
            post_validation(&mut Default::default()),
        )
    };
    let switched = xml.replace("alice&amp;co", "bob");
    let bob = NameId::new("bob")
        .with_format(NameIdFormat::Persistent)
        .with_name_qualifier(IDP_ENTITY_ID)
        .with_sp_name_qualifier(AFFILIATION)
        .with_sp_provided_id("local-alice");
    assert!(matches!(
        login(&switched, bob),
        Err(SamlError::ProtocolProfile(reason)) if reason.contains("requested subject")
    ));
    let other_affiliation = xml.replace("group=research", "group=other");
    let other_alice = alice
        .clone()
        .with_sp_name_qualifier(AFFILIATION.replace("group=research", "group=other"));
    assert!(matches!(
        login(&other_affiliation, other_alice),
        Err(SamlError::ProtocolProfile(reason)) if reason.contains("requested subject")
    ));
    assert_eq!(login(&xml, alice.clone())?.name_id(), Some(&alice));
    assert!(xml.contains("<saml:Subject>"));
    assert!(!xml.contains("SubjectConfirmation"));
    assert!(!xml.contains("NameIDPolicy"));
    Ok(())
}

#[test]
fn a_known_account_requires_a_reusable_name_id_format() -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp_with(signing_sp_validation())?;
    let idp = idp_with(signed_authn_request_idp_validation(), false)?;
    let (_, descriptor) = descriptors(&sp, &idp)?;
    for format in [
        NameIdFormat::Transient,
        NameIdFormat::Custom("urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted".into()),
    ] {
        let login = sp
            .identity_provider(&descriptor)
            .login()
            .require_subject(NameId::new("alice").with_format(format));
        assert!(matches!(login.post(), Err(SamlError::Invalid(_))));
    }
    Ok(())
}
