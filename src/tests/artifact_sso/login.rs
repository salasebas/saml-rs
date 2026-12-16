use saml_rs::{InMemoryReplayCache, ReplayKey, RequestAgePolicy};

use super::*;

const REPLAY_RETENTION: Duration = Duration::from_secs(600);

#[test]
fn login_by_artifact_requires_a_signed_request_over_server_only_tls(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let provider = parties.sp.identity_provider(&parties.idp_metadata);
    let app = parties.idp.service_provider(&parties.sp_metadata);
    let state = RelayState::try_new("login-42")?;
    let started = provider
        .login()
        .response_binding(SsoResponseBinding::Artifact)
        .relay_state(state.clone())
        .redirect()?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let request = app.receive_login(Duration::from_secs(120)).redirect(
        url.query().ok_or("missing query")?,
        &mut InMemoryReplayCache::new(),
    )?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let response = app
        .respond_login(&request, SsoAssertion::new(principal(), SystemTime::now()))
        .artifact(ArtifactDelivery::redirect(0), &mut issued)?;
    let delivered = delivered_by(&response)?;
    let channel = soap_signatures::server_only_tls();
    let mut cache = InMemoryReplayCache::new();
    let resolve = || provider.resolve_artifact(delivered.artifact(), REPLAY_RETENTION);
    assert!(matches!(
        resolve().soap(channel, &mut cache),
        Err(SamlError::SoapChannelProtection)
    ));
    let resolution = resolve().signed_soap(channel, &mut cache)?;
    let answer = parties.idp.answer_artifact_resolve(
        &parties.sp_metadata,
        resolution.request().envelope(),
        &EndpointUrl::try_new(RESOLUTION_URL)?,
        &mut issued,
        channel,
    )?;
    let resolved = resolution.finish(answer.response().envelope())?;
    let mut finish = || {
        provider.finish_login(&started.pending).artifact(
            delivered.clone(),
            resolved.clone(),
            &mut cache,
        )
    };
    let session = finish()?;
    assert_eq!(session.name_id(), Some(&principal()));
    assert_eq!(session.relay_state(), Some(&state));
    assert!(matches!(
        finish(),
        Err(SamlError::ReplayDetected { key: ReplayKey::SsoResponse(id) })
            if &id == session.response_id()
    ));
    Ok(())
}

#[test]
fn unsolicited_login_by_artifact_keeps_the_idp_relay_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = unsolicited_parties()?;
    let state = RelayState::try_new("idp-initiated")?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let response = parties
        .idp
        .service_provider(&parties.sp_metadata)
        .initiate_login(SsoAssertion::new(principal(), SystemTime::now()))
        .relay_state(state.clone())
        .artifact(ArtifactDelivery::post_form(0), &mut issued)?;
    let delivered = DeliveredArtifact::from_form(response.post_form()?.fields())?;
    let resolved = resolve(&parties, &delivered, &mut issued)?;
    let session = parties
        .sp
        .identity_provider(&parties.idp_metadata)
        .accept_unsolicited_login()
        .artifact(delivered, resolved, &mut InMemoryReplayCache::new())?;
    assert_eq!(session.name_id(), Some(&principal()));
    assert_eq!(session.relay_state(), Some(&state));
    Ok(())
}

#[test]
fn a_login_refusal_by_artifact_returns_the_correlated_denial(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let provider = parties.sp.identity_provider(&parties.idp_metadata);
    let started = provider
        .login()
        .response_binding(SsoResponseBinding::Artifact)
        .redirect()?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let later = SamlValidationContext::new(
        SystemTime::now() + Duration::from_secs(600),
        ReplayPolicy::NoCache,
    )
    .with_authn_request_age(RequestAgePolicy::Bounded {
        max_age: Duration::from_secs(60),
    });
    let received = parties.idp.receive_sso(
        &parties.sp_metadata,
        Inbound::redirect(url.query().ok_or("missing query")?),
        later,
    );
    let Err(SamlError::AuthnRequestRefused { refusal, .. }) = received else {
        return Err(format!("expected a refusal for the expired request, got {received:?}").into());
    };
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let response = parties
        .idp
        .service_provider(&parties.sp_metadata)
        .respond_login_refusal(&refusal)
        .require_encrypted_assertion()
        .require_encrypted_id()
        .status_message("Request expired.")
        .artifact(ArtifactDelivery::redirect(0), &mut issued)?;
    let delivered = delivered_by(&response)?;
    let resolved = resolve(&parties, &delivered, &mut issued)?;
    let result = provider.finish_login(&started.pending).artifact(
        delivered,
        resolved,
        &mut InMemoryReplayCache::new(),
    );
    assert!(matches!(
        result,
        Err(SamlError::StatusNotSuccess {
            status,
            status_message: Some(message),
            ..
        }) if message.as_str() == "Request expired."
            && status == Status::requester().with_subordinate(SubordinateStatusCode::request_denied())
    ));
    Ok(())
}
