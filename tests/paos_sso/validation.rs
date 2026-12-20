use super::*;
use saml_rs::AuthnRequestRefusalReason;

#[test]
fn signed_request_replay_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let started = sp
        .identity_provider(&idp_descriptor)
        .start_paos_login(StartPaosSso::new(endpoint.clone()))?;
    let (_, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let mut cache = InMemoryReplayCache::new();
    let mut receive = |envelope: &str| {
        let validation = SamlValidationContext::with_cache(SystemTime::now(), &mut cache)
            .with_replay_retention(Duration::from_secs(300));
        idp.service_provider(&sp_descriptor)
            .receive_paos_login(envelope, &endpoint, validation)
    };
    let relay = relay_state_header("state");
    for header in [relay.replace(r#" SOAP-ENV:mustUnderstand="1""#, ""), relay] {
        let forwarded =
            request.replace("</SOAP-ENV:Header>", &format!("{header}</SOAP-ENV:Header>"));
        assert!(matches!(
            receive(&forwarded),
            Err(SamlError::SoapEnvelope {
                fault: SoapFaultCode::Client,
                ..
            })
        ));
    }
    receive(&request)?;
    assert!(matches!(
        receive(&request),
        Err(SamlError::ReplayDetected { .. })
    ));
    Ok(())
}

#[test]
fn expired_request_can_be_answered_with_a_signed_refusal() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let started = sp
        .identity_provider(&idp_descriptor)
        .start_paos_login(StartPaosSso::new(endpoint.clone()))?;
    let (client, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let expired = SamlValidationContext::new(
        SystemTime::now() + Duration::from_secs(3600),
        ReplayPolicy::NoCache,
    )
    .with_authn_request_age(RequestAgePolicy::Bounded {
        max_age: Duration::from_secs(60),
    });
    let peer = idp.service_provider(&sp_descriptor);
    let Err(SamlError::PaosRequestRefused { refusal, .. }) =
        peer.receive_paos_login(&request, &endpoint, expired)
    else {
        return Err("expected an age refusal".into());
    };
    assert_eq!(
        refusal.reason(),
        AuthnRequestRefusalReason::OutsideAgeWindow
    );
    let answer = peer.respond_paos_login_refusal(&refusal)?;
    check_signed_error(answer.envelope(), &started.pending)?;
    let response = enhanced_client_takes_response(&client, answer.envelope())?;
    let denied = Status::requester().with_subordinate(SubordinateStatusCode::try_new(
        saml_rs::constants::status_code::REQUEST_DENIED,
    )?);
    assert!(matches!(
        sp.identity_provider(&idp_descriptor).finish_paos_login(&started.pending, &response, validation(&mut InMemoryReplayCache::new())),
        Err(SamlError::StatusNotSuccess {status,..}) if status == denied
    ));
    Ok(())
}

#[test]
fn sp_rejects_a_replayed_response() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(Some("state"))?;
    let mut cache = InMemoryReplayCache::new();
    let mut finish = || {
        sp.identity_provider(&idp).finish_paos_login(
            &pending,
            &response,
            SamlValidationContext::with_cache(SystemTime::now(), &mut cache)
                .with_replay_retention(Duration::from_secs(300)),
        )
    };
    finish()?;
    assert!(matches!(finish(), Err(SamlError::ReplayDetected { .. })));
    Ok(())
}

#[test]
fn sp_rejects_an_expired_assertion() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(Some("state"))?;
    let expired = SamlValidationContext::new(
        SystemTime::now() + Duration::from_secs(3600),
        ReplayPolicy::NoCache,
    );
    let result = sp
        .identity_provider(&idp)
        .finish_paos_login(&pending, &response, expired);
    assert!(
        matches!(
            result,
            Err(SamlError::SubjectConfirmationInvalid {
                reason: SubjectConfirmationReason::TimeWindowInvalid,
                ..
            })
        ),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn sp_checks_the_signature_before_disclosing_relay_mismatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(Some("state"))?;
    let tampered = response
        .replace("alice@example.com", "mallory@example.com")
        .replace(">state<", ">other<");
    let result = sp.identity_provider(&idp).finish_paos_login(
        &pending,
        &tampered,
        validation(&mut InMemoryReplayCache::new()),
    );
    assert!(
        matches!(result, Err(SamlError::SignatureVerification { .. })),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn sp_does_not_trust_the_embedded_key_over_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, _, pending, response) = issued_response(Some("state"))?;
    let other = IdentityProvider::new(
        idp_builder()?
            .soap_sso(EndpointUrl::try_new(IDP_SOAP)?)
            .credentials(common::signing_credentials())
            .validation(IdpValidationPolicy::default())
            .build()?,
    );
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        other.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let result = sp.identity_provider(&idp).finish_paos_login(
        &pending,
        &response,
        validation(&mut InMemoryReplayCache::new()),
    );
    assert!(
        matches!(result, Err(SamlError::SignatureVerification { .. })),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn response_is_bound_to_the_original_request() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, _, response) = issued_response(Some("state"))?;
    let other = sp.identity_provider(&idp).start_paos_login(
        StartPaosSso::new(EndpointUrl::try_new(IDP_SOAP)?)
            .relay_state(RelayState::try_new("state")?),
    )?;
    let result = sp.identity_provider(&idp).finish_paos_login(
        &other.pending,
        &response,
        validation(&mut InMemoryReplayCache::new()),
    );
    assert!(
        matches!(result, Err(SamlError::InResponseToMismatch { .. })),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn browser_login_keeps_the_post_consumer() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, _, _, idp) = parties()?;
    let started = sp.identity_provider(&idp).login().post()?;
    assert_eq!(
        started.pending.acs().location(),
        &EndpointUrl::try_new("https://sp.example.com/acs/post")?
    );
    Ok(())
}

#[test]
fn a_browser_acs_does_not_activate_paos() -> Result<(), Box<dyn std::error::Error>> {
    let (_, _, _, idp) = parties()?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS)?.with_default(),
        )
        .credentials(common::signing_credentials())
        .validation(SpValidationPolicy::default())
        .build()?,
    );
    let result = sp
        .identity_provider(&idp)
        .start_paos_login(StartPaosSso::new(EndpointUrl::try_new(IDP_SOAP)?));
    assert!(
        matches!(result, Err(SamlError::MissingMetadata(field)) if field == "PAOS AssertionConsumerService")
    );
    Ok(())
}

#[test]
fn response_on_the_browser_endpoint_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(Some("state"))?;
    let browser = EndpointUrl::try_new("https://sp.example.com/acs/post")?;
    let mut cache = InMemoryReplayCache::new();
    let result = sp.identity_provider(&idp).finish_paos_login(
        &pending,
        &response,
        validation(&mut cache).with_recipient_endpoint(browser),
    );
    assert!(matches!(
        result,
        Err(SamlError::RecipientEndpointNotPublished)
    ));
    Ok(())
}

#[test]
fn sp_requires_a_cache_for_bearer_assertions() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(Some("state"))?;
    let result = sp.identity_provider(&idp).finish_paos_login(
        &pending,
        &response,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    );
    assert!(matches!(result, Err(SamlError::ReplayCacheRequired)));
    Ok(())
}

#[test]
fn a_client_fault_cannot_complete_login() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, _, _, idp) = parties()?;
    let started = sp
        .identity_provider(&idp)
        .start_paos_login(StartPaosSso::new(EndpointUrl::try_new(IDP_SOAP)?))?;
    let fault = saml_rs::SoapFault::new(SoapFaultCode::Client);
    let result = sp.identity_provider(&idp).finish_paos_login(
        &started.pending,
        fault.envelope(),
        validation(&mut InMemoryReplayCache::new()),
    );
    assert!(
        matches!(result, Err(SamlError::ProtocolProfile(_))),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn client_cannot_modify_a_signed_request() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let started = sp
        .identity_provider(&idp_descriptor)
        .start_paos_login(StartPaosSso::new(endpoint.clone()).provider_name("Example SP"))?;
    let (_, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let result = idp.service_provider(&sp_descriptor).receive_paos_login(
        &request.replace("Example SP", "Another SP"),
        &endpoint,
        validation(&mut InMemoryReplayCache::new()),
    );
    assert!(
        matches!(result, Err(SamlError::SignatureVerification { .. })),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn unsigned_request_cannot_select_an_unpublished_or_browser_acs(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let started = sp
        .identity_provider(&idp_descriptor)
        .start_paos_login(StartPaosSso::new(endpoint.clone()).allow_unsigned_authn_request())?;
    let (_, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let receive = |body: &str| {
        idp.service_provider(&sp_descriptor).receive_paos_login(
            body,
            &endpoint,
            validation(&mut InMemoryReplayCache::new()),
        )
    };
    assert_eq!(
        receive(&request)?.authentication(),
        MessageAuthentication::Unauthenticated
    );
    for url in [
        "https://other.example.com/acs",
        "https://sp.example.com/acs/post",
    ] {
        let result = receive(&request.replace(SP_ACS, url));
        assert!(
            matches!(result, Err(SamlError::Invalid(ref message)) if message.contains("unpublished PAOS")),
            "{result:?}"
        );
    }
    let indexed = request.replace(
        &format!(r#"AssertionConsumerServiceURL="{SP_ACS}""#),
        r#"AssertionConsumerServiceIndex="7""#,
    );
    assert!(
        matches!(receive(&indexed), Err(SamlError::PaosRequestRefused { refusal, .. }) if refusal.reason() == AuthnRequestRefusalReason::MalformedRequest)
    );
    let index_only = indexed.replace(
        r#" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:PAOS""#,
        "",
    );
    assert_eq!(receive(&index_only)?.message().acs_index(), Some(7));
    let browser = request.replace(
        "urn:oasis:names:tc:SAML:2.0:bindings:PAOS",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
    );
    assert!(matches!(
        receive(&browser.replace(SP_ACS, "https://sp.example.com/acs/post")),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        receive(&indexed.replace(r#"Index="7""#, r#"Index="0""#)),
        Err(SamlError::MissingMetadata(_))
    ));
    let second = "https://sp.example.com/second";
    let Err(SamlError::PaosRequestRefused { refusal, .. }) =
        receive(&browser.replace(SP_ACS, second))
    else {
        return Err("expected an unsupported binding refusal".into());
    };
    assert_eq!(
        refusal.reason(),
        AuthnRequestRefusalReason::UnsupportedProtocolBinding
    );
    let answer = idp
        .service_provider(&sp_descriptor)
        .respond_paos_login_refusal(&refusal)?;
    let document = Document::parse(answer.envelope())?;
    let envelope = document.root_element();
    let header = child(envelope, "Header")
        .and_then(|node| child(node, "Response"))
        .ok_or("missing ECP response")?;
    let response = child(envelope, "Body")
        .and_then(|node| child(node, "Response"))
        .ok_or("missing SAML response")?;
    assert_eq!(
        header.attribute("AssertionConsumerServiceURL"),
        Some(second)
    );
    assert_eq!(response.attribute("Destination"), Some(second));
    Ok(())
}

#[test]
fn responder_added_state_uses_the_receive_limit() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(None)?;
    let finish = |state: &str| {
        let envelope = response.replace(
            "<SOAP-ENV:Header>",
            &format!("<SOAP-ENV:Header>{}", relay_state_header(state)),
        );
        sp.identity_provider(&idp).finish_paos_login(
            &pending,
            &envelope,
            validation(&mut InMemoryReplayCache::new()),
        )
    };
    let mut state = "é".repeat(2048);
    let session = finish(&state)?;
    assert_eq!(
        session.relay_state().map(RelayState::as_str),
        Some(state.as_str())
    );
    state.push('x');
    assert!(matches!(
        finish(&state),
        Err(SamlError::LimitExceeded {
            limit: saml_rs::ResourceLimit::RelayStateBytes,
            maximum: saml_rs::MAX_RECEIVED_RELAY_STATE_BYTES,
            ..
        })
    ));
    Ok(())
}

#[test]
fn an_empty_relay_state_must_still_be_echoed() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, pending, response) = issued_response(Some(""))?;
    let finish = |body: &str| {
        sp.identity_provider(&idp).finish_paos_login(
            &pending,
            body,
            validation(&mut InMemoryReplayCache::new()),
        )
    };
    assert_eq!(
        finish(&response)?.relay_state().map(RelayState::as_str),
        Some("")
    );
    for replacement in [String::new(), relay_state_header("other")] {
        assert!(matches!(
            finish(&response.replace(&relay_state_header(""), &replacement)),
            Err(SamlError::RelayStateMismatch { .. })
        ));
    }
    Ok(())
}

#[test]
fn paos_signing_is_independent_of_browser_signing() -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = SpValidationPolicy::default();
    policy.authn_request_signing = saml_rs::AuthnRequestSigningPolicy::DoNotSign;
    let (sp, idp, descriptor, peer) = parties_with(idp_builder()?, policy.clone())?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let options = StartPaosSso::new(endpoint.clone());
    let started = sp
        .identity_provider(&peer)
        .start_paos_login(options.clone())?;
    let (_, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let received = idp.service_provider(&descriptor).receive_paos_login(
        &request,
        &endpoint,
        validation(&mut InMemoryReplayCache::new()),
    )?;
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );

    let keyless = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs/post")?,
        )
        .paos_acs(EndpointUrl::try_new(SP_ACS)?, 7)
        .validation(policy)
        .build()?,
    );
    let selected = keyless.identity_provider(&peer);
    assert!(
        matches!(selected.start_paos_login(options.clone()), Err(SamlError::MissingKey(key)) if key == "private_key")
    );
    selected.start_paos_login(options.allow_unsigned_authn_request())?;
    Ok(())
}

#[test]
fn idp_signature_requirement_overrides_opt_out_and_refuses_unsigned_requests(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_, _, _, old_peer) = parties()?;
    let (sp, idp, descriptor, peer) = parties_with(
        idp_builder()?.validation(IdpValidationPolicy::default().require_signed_authn_requests()),
        SpValidationPolicy::default(),
    )?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let options = StartPaosSso::new(endpoint.clone()).allow_unsigned_authn_request();
    let signed = sp
        .identity_provider(&peer)
        .start_paos_login(options.clone())?;
    let (_, request) = enhanced_client_takes_authn_request(signed.http_response.envelope())?;
    let selected = idp.service_provider(&descriptor);
    let received = selected.receive_paos_login(
        &request,
        &endpoint,
        validation(&mut InMemoryReplayCache::new()),
    )?;
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );

    let unsigned = sp.identity_provider(&old_peer).start_paos_login(options)?;
    let (client, request) = enhanced_client_takes_authn_request(unsigned.http_response.envelope())?;
    let Err(SamlError::PaosRequestRefused { refusal, .. }) = selected.receive_paos_login(
        &request,
        &endpoint,
        validation(&mut InMemoryReplayCache::new()),
    ) else {
        return Err("expected an unsigned request refusal".into());
    };
    assert_eq!(refusal.reason(), AuthnRequestRefusalReason::Unsigned);
    let answer = selected.respond_paos_login_refusal(&refusal)?;
    check_signed_error(answer.envelope(), &unsigned.pending)?;
    let response = enhanced_client_takes_response(&client, answer.envelope())?;
    let denied = Status::requester().with_subordinate(SubordinateStatusCode::try_new(
        saml_rs::constants::status_code::REQUEST_DENIED,
    )?);
    assert!(matches!(
        sp.identity_provider(&peer).finish_paos_login(&unsigned.pending, &response, validation(&mut InMemoryReplayCache::new())),
        Err(SamlError::StatusNotSuccess {status,..}) if status == denied
    ));
    Ok(())
}

#[test]
fn advertised_request_signing_overrides_the_unsigned_option(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = SpValidationPolicy::default();
    policy.authn_request_signing = saml_rs::AuthnRequestSigningPolicy::Sign;
    let (sp, idp, descriptor, idp_descriptor) = parties_with(idp_builder()?, policy)?;
    assert!(sp.metadata_xml().contains(r#"AuthnRequestsSigned="true""#));
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let started = sp
        .identity_provider(&idp_descriptor)
        .start_paos_login(StartPaosSso::new(endpoint.clone()).allow_unsigned_authn_request())?;
    let (_, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let received = idp.service_provider(&descriptor).receive_paos_login(
        &request,
        &endpoint,
        validation(&mut InMemoryReplayCache::new()),
    )?;
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );
    Ok(())
}
