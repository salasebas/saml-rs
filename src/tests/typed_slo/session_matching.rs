use super::{
    descriptors, facades, logout_request_xml, post_fields, receive_crafted_logout_request, subject,
    validation, LocalSloRole, RequestProtection, IDP_ENTITY_ID, SP_ENTITY_ID, SP_SLO_POST,
};
use saml_rs::{
    EntityId, Inbound, LogoutBinding, LogoutSubject, NameId, NameIdFormat, RelayState, ReplayKey,
    RespondSso, SamlError, SessionIndex, SoapChannel, SsoAssertion, StartSlo, Status,
};
use std::time::SystemTime;
use url::Url;

#[test]
fn authenticated_idp_logout_selects_the_sessions_named_by_the_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let principal = |value| {
        NameId::new(value)
            .with_name_qualifier(IDP_ENTITY_ID)
            .with_sp_name_qualifier(SP_ENTITY_ID)
            .with_sp_provided_id("alice-at-sp")
    };
    let name_id = principal("alice@example.com");
    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(name_id.clone(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let session = sp.accept_unsolicited_sso(
        &idp_descriptor,
        Inbound::post(post_fields(&response)?),
        super::validation_with_cache(&mut super::RecordingReplayCache::default()),
    )?;
    let stored_subject = session.logout_subject().ok_or("missing logout subject")?;
    let other_index = SessionIndex::try_new("_another-session")?;
    let foreign_issuer = EntityId::try_new("https://other-idp.example.com/metadata")?;
    let subject_with_indexes = |name_id| {
        LogoutSubject::new(name_id).with_session_indexes(stored_subject.session_indexes().to_vec())
    };

    for (case, request_subject, stored_issuer, expected) in [
        (
            "same session",
            stored_subject.clone(),
            session.issuer(),
            true,
        ),
        (
            "another assertion issuer",
            stored_subject.clone(),
            &foreign_issuer,
            false,
        ),
        (
            "another principal",
            subject_with_indexes(principal("bob@example.com")),
            session.issuer(),
            false,
        ),
        (
            "another NameQualifier",
            subject_with_indexes(
                name_id
                    .clone()
                    .with_name_qualifier("https://other.example.com"),
            ),
            session.issuer(),
            false,
        ),
        (
            "another SPNameQualifier",
            subject_with_indexes(
                name_id
                    .clone()
                    .with_sp_name_qualifier("https://other.example.com"),
            ),
            session.issuer(),
            false,
        ),
        (
            "another SPProvidedID",
            subject_with_indexes(name_id.clone().with_sp_provided_id("another-id")),
            session.issuer(),
            false,
        ),
        (
            "explicit unspecified format",
            subject_with_indexes(name_id.clone().with_format(NameIdFormat::Unspecified)),
            session.issuer(),
            true,
        ),
        (
            "another format",
            subject_with_indexes(name_id.clone().with_format(NameIdFormat::EmailAddress)),
            session.issuer(),
            false,
        ),
        (
            "another session index",
            LogoutSubject::new(name_id.clone()).with_session_index(other_index.clone()),
            session.issuer(),
            false,
        ),
        (
            "one of several indexes matches",
            LogoutSubject::new(name_id.clone())
                .with_session_index(other_index)
                .with_session_indexes(stored_subject.session_indexes().to_vec()),
            session.issuer(),
            true,
        ),
        (
            "no indexes for another qualified principal",
            LogoutSubject::new(name_id.clone().with_sp_provided_id("another-id")),
            session.issuer(),
            false,
        ),
        (
            "the authority omits indexes",
            LogoutSubject::new(name_id),
            session.issuer(),
            true,
        ),
    ] {
        let started = idp.start_slo(&sp_descriptor, &request_subject, StartSlo::post())?;
        let received = sp
            .identity_provider(&idp_descriptor)
            .receive_logout(validation())
            .inbound(Inbound::post(post_fields(&started.outbound)?))?;
        let selected = received.matches_sp_session(stored_issuer, &stored_subject);
        assert_eq!(selected, expected, "{case}");
    }
    Ok(())
}

#[test]
fn a_signed_base_id_cannot_select_a_session_by_index_alone(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = logout_request_xml("_base_id", IDP_ENTITY_ID, Some(SP_SLO_POST)).replace(
        "<saml:NameID>alice@example.com</saml:NameID>",
        r#"<saml:BaseID xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:example="urn:example:identifiers" xsi:type="example:AccountID">alice@example.com</saml:BaseID>"#,
    );
    let xml = xml.replace(
        "Version=",
        r#"NotOnOrAfter="2099-01-01T00:00:00Z" Version="#,
    );
    let received = receive_crafted_logout_request(
        &xml,
        LogoutBinding::Post,
        LocalSloRole::Sp,
        RequestProtection::Signed,
        validation(),
    )?;
    assert_eq!(received.outstanding_logout()?, None);
    assert!(!received.matches_sp_session(&EntityId::try_new(IDP_ENTITY_ID)?, &subject()?));
    Ok(())
}

#[test]
fn provider_logout_sends_the_verified_session_only_to_its_issuer(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(NameId::new("alice@example.com"), SystemTime::now()),
        RespondSso::post(),
    )?;
    let session = sp.accept_unsolicited_sso(
        &idp_descriptor,
        Inbound::post(post_fields(&response)?),
        super::validation_with_cache(&mut super::RecordingReplayCache::default()),
    )?;
    let provider = sp.identity_provider(&idp_descriptor);
    for (binding, started) in [
        (
            LogoutBinding::Redirect,
            provider.logout(&session).redirect()?,
        ),
        (LogoutBinding::Post, provider.logout(&session).post()?),
        (LogoutBinding::Soap, provider.logout(&session).soap()?),
    ] {
        let received = idp.receive_slo(
            &sp_descriptor,
            super::logout_request_input(&started.outbound, binding)?,
            validation(),
        )?;
        assert_eq!(received.message().name_id(), session.name_id());
        assert_eq!(
            received.message().session_indexes(),
            std::slice::from_ref(
                response
                    .session_index()
                    .ok_or("missing issued session index")?
            )
        );
    }

    let other = "https://other-idp.example.com/metadata";
    let other_idp = saml_rs::IdpDescriptor::from_metadata_xml(
        EntityId::try_new(other)?,
        &idp.metadata_xml().replace(IDP_ENTITY_ID, other),
        saml_rs::MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        sp.identity_provider(&other_idp).logout(&session).redirect(),
        Err(saml_rs::SamlError::IssuerMismatch { expected, actual })
            if expected == other && actual.as_deref() == Some(IDP_ENTITY_ID)
    ));
    Ok(())
}

#[test]
fn stored_subject_logout_reuses_the_input_after_relay_state_lookup(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let app = idp.service_provider(&sp_descriptor);
    let provider = sp.identity_provider(&idp_descriptor);
    let stored = super::qualified_subject()?.with_session_index(SessionIndex::try_new("_second")?);
    let state = RelayState::try_new("saved-logout")?;
    let started = provider
        .logout_subject(&stored)
        .relay_state(state.clone())
        .redirect()?;
    let input = super::logout_request_input(&started.outbound, LogoutBinding::Redirect)?;
    let request = app.receive_logout(validation()).inbound(input)?;
    assert_eq!(request.message().name_id(), Some(stored.name_id()));
    assert_eq!(
        request.message().session_indexes(),
        stored.session_indexes()
    );

    let response = app.respond_logout(&request, &Status::success()).post()?;
    let input = Inbound::post(post_fields(&response)?);
    assert_eq!(input.unverified_relay_state()?.as_ref(), Some(&state));
    let completed = provider
        .finish_logout(&started.pending, validation())
        .inbound(input)?;
    assert_eq!(completed.relay_state(), Some(&state));
    assert_eq!(
        completed.response().in_response_to(),
        Some(started.pending.request_id())
    );
    Ok(())
}

#[test]
fn sp_logout_correlates_a_redirect_response_to_the_saved_session_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let app = idp.service_provider(&sp_descriptor);
    let provider = sp.identity_provider(&idp_descriptor);
    let assertion = SsoAssertion::new(NameId::new("alice@example.com"), SystemTime::now());
    let login = app.initiate_login(assertion).post()?;
    let session = provider.accept_unsolicited_login().post(
        post_fields(&login)?,
        &mut super::RecordingReplayCache::default(),
    )?;
    let started = provider.logout(&session).simple_sign()?;
    let request = app
        .receive_logout(validation())
        .simple_sign(post_fields(&started.outbound)?)?;
    let response = app
        .respond_logout(&request, &Status::success())
        .redirect()?;
    let url = Url::parse(response.redirect_url()?)?;
    let query = url.query().ok_or("missing logout query")?;
    let another = provider.logout(&session).simple_sign()?;
    assert!(matches!(
        provider.finish_logout(&another.pending, validation()).redirect(query),
        Err(SamlError::InResponseToMismatch { expected: Some(expected), actual: Some(actual) })
            if expected == another.pending.request_id().as_str()
                && actual == started.pending.request_id().as_str()
    ));
    let completed = provider
        .finish_logout(&started.pending, validation())
        .redirect(query)?;
    assert_eq!(completed.peer_entity_id(), session.issuer());
    Ok(())
}

#[test]
fn idp_logout_accepts_a_signed_reply_on_another_browser_binding_once(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let app = idp.service_provider(&sp_descriptor);
    let provider = sp.identity_provider(&idp_descriptor);
    let state = RelayState::try_new("logout-return")?;
    let reason = "urn:oasis:names:tc:SAML:2.0:logout:global-timeout";
    let started = app
        .logout(&subject()?)
        .reason(reason)
        .relay_state(state.clone())
        .require_https()
        .redirect()?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let request = provider
        .receive_logout(validation())
        .redirect(url.query().ok_or("missing logout query")?)?;
    assert_eq!(request.message().reason(), Some(reason));
    let response = provider
        .respond_logout(&request, &Status::success())
        .require_https()
        .status_message("Session closed")
        .simple_sign()?;
    let mut cache = super::RecordingReplayCache::default();
    let completed = app
        .finish_logout(&started.pending, super::validation_with_cache(&mut cache))
        .simple_sign(post_fields(&response)?)?;
    assert_eq!(completed.relay_state(), Some(&state));
    assert_eq!(
        completed.response().status_message(),
        Some("Session closed")
    );
    assert!(matches!(
        app.finish_logout(&started.pending, super::validation_with_cache(&mut cache))
            .inbound(Inbound::simple_sign(post_fields(&response)?)),
        Err(SamlError::ReplayDetected { key: ReplayKey::LogoutResponse(id) })
            if &id == completed.response().id()
    ));
    Ok(())
}

#[test]
fn peer_soap_logout_requires_a_reply_on_the_same_exchange() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let app = idp.service_provider(&sp_descriptor);
    let provider = sp.identity_provider(&idp_descriptor);
    let started = app.logout(&subject()?).soap()?;
    let request = provider.receive_logout(validation()).soap(
        started.outbound.soap_request()?.envelope(),
        SoapChannel::unattested(),
    )?;
    assert!(matches!(
        provider.respond_logout(&request, &Status::success()).post(),
        Err(SamlError::UnsupportedBinding {
            binding: super::Binding::Post
        })
    ));
    let reply = provider
        .respond_logout(&request, &Status::success())
        .soap()?;
    let completed = app
        .finish_logout(&started.pending, validation())
        .soap(reply.soap_response()?.envelope(), SoapChannel::unattested())?;
    assert_eq!(
        completed.response().in_response_to(),
        Some(started.pending.request_id())
    );
    Ok(())
}

#[test]
fn a_logout_without_a_deadline_cannot_be_recorded() -> Result<(), Box<dyn std::error::Error>> {
    let received = receive_crafted_logout_request(
        &logout_request_xml("_no_deadline", IDP_ENTITY_ID, Some(SP_SLO_POST)),
        LogoutBinding::Post,
        LocalSloRole::Sp,
        RequestProtection::Signed,
        validation(),
    )?;
    assert!(received.message().name_id().is_some());
    assert_eq!(received.outstanding_logout()?, None);
    Ok(())
}
