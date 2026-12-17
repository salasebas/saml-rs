use super::*;
use saml_rs::{
    ArtifactDelivery, DeliveredArtifact, IssuedRequestArtifacts, MessageAuthentication, RelayState,
    StartSso,
};

#[path = "request/shared.rs"]
mod shared;

fn make_idp(id: &str) -> Result<(IdentityProvider, IdpDescriptor), SamlError> {
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(id)?,
            SsoEndpoint::artifact("https://idp.example.com/art")?,
        )
        .build()?,
    );
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(id)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((idp, descriptor))
}

#[test]
fn only_the_intended_idp_recovers_the_original_request_once(
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = EndpointUrl::try_new("https://sp.example.com/ars")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .validation(sp_validation_without_crypto())
        .artifact_resolution_service(ArtifactResolutionService::new(7, endpoint.clone()))
        .build()?,
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;

    let (idp, descriptor) = make_idp(IDP_ENTITY_ID)?;
    let (other, other_descriptor) = make_idp(OTHER_ENTITY_ID)?;
    let issued = std::sync::Mutex::new(IssuedRequestArtifacts::expire_after(ARTIFACT_LIFETIME));
    let mut store = issued.lock().map_err(|_| "request store poisoned")?;
    let relay = RelayState::try_new("a+b")?;
    assert!(matches!(
        sp.start_sso_artifact(&descriptor, StartSso::artifact(ArtifactDelivery::redirect(8)), &mut store),
        Err(SamlError::MissingMetadata(name)) if name == "ArtifactResolutionService"
    ));
    assert!(
        matches!(sp.start_sso(&descriptor, StartSso::artifact(ArtifactDelivery::redirect(7))), Err(SamlError::Invalid(reason)) if reason.contains("store"))
    );
    assert!(
        matches!(sp.start_sso_artifact(&descriptor, StartSso::post(), &mut store),Err(SamlError::Invalid(reason)) if reason.contains("StartSso::artifact"))
    );
    let started = sp.start_sso_artifact(
        &descriptor,
        StartSso::artifact(ArtifactDelivery::redirect(7)).relay_state(relay.clone()),
        &mut store,
    )?;
    let url = started.outbound.redirect_url()?;
    assert!(!url.contains("SAMLRequest"));
    let delivered = DeliveredArtifact::from_query(
        url.strip_prefix("https://idp.example.com/art?")
            .ok_or("wrong SSO endpoint")?,
    )?;
    let second_role = format!(
        r#"<SPSSODescriptor protocolSupportEnumeration="{PROTOCOL}">
        <ArtifactResolutionService Binding="{SOAP_BINDING}" Location="https://sp.example.com/other" index="7"/>
        <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs2" index="1"/>
    </SPSSODescriptor>"#
    );
    let xml = sp.metadata_xml();
    let end = xml.rfind("</").ok_or("missing entity end")?;
    let ambiguous = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &format!("{}{second_role}{}", &xml[..end], &xml[end..]),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        idp.resolve_request_artifact(&ambiguous,delivered.clone(),confidential(),without_replay_cache()),
        Err(SamlError::Invalid(reason)) if reason.contains("ambiguous SP ArtifactResolutionService index 7")
    ));
    let disabled = parties()?.idp;
    let mut cache = InMemoryReplayCache::new();
    assert!(matches!(
        disabled.resolve_request_artifact(&peer, delivered.clone(), confidential(), single_use(&mut cache)),
        Err(SamlError::MissingMetadata(name)) if name == "SingleSignOnService"
    ));
    let server_only = SoapChannel::new(
        PartyAuthentication::Unattested,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    );
    for channel in [server_only, authenticated_without_confidentiality()] {
        assert!(matches!(
            idp.resolve_request_artifact(&peer, delivered.clone(), channel, single_use(&mut cache)),
            Err(SamlError::SoapChannelProtection)
        ));
    }
    let hostile = other.resolve_request_artifact(
        &peer,
        delivered.clone(),
        confidential(),
        without_replay_cache(),
    )?;
    let answer = sp.answer_artifact_resolve(
        &other_descriptor,
        hostile.request().envelope(),
        &endpoint,
        &mut store,
        confidential(),
    )?;
    assert_eq!(
        answer.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::DifferentPresenter)
    );

    let pending =
        idp.resolve_request_artifact(&peer, delivered, confidential(), single_use(&mut cache))?;
    assert_eq!(pending.request().endpoint(), &endpoint);
    let resolve = pending.request().envelope();
    assert!(matches!(
        sp.answer_artifact_resolve(&descriptor, resolve, &endpoint, &mut store, server_only),
        Err(SamlError::SoapChannelProtection)
    ));
    assert!(matches!(
        sp.answer_artifact_resolve(
            &descriptor,
            resolve,
            &endpoint,
            &mut store,
            authenticated_without_confidentiality()
        ),
        Err(SamlError::SoapChannelProtection)
    ));
    let answer =
        sp.answer_artifact_resolve(&descriptor, resolve, &endpoint, &mut store, confidential())?;
    let replay =
        sp.answer_artifact_resolve(&descriptor, resolve, &endpoint, &mut store, confidential())?;
    assert_eq!(
        replay.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding)
    );
    let envelope = answer.response().envelope();
    let wrong = envelope.replace(
        "https://idp.example.com/art",
        "https://idp.example.com/other",
    );
    assert!(
        matches!(pending.finish(&wrong,single_use(&mut cache)), Err(SamlError::DestinationMismatch { expected, actual, .. }) if expected == "https://idp.example.com/art" && actual.as_deref()==Some("https://idp.example.com/other"))
    );
    let second = sp.start_sso_artifact(
        &descriptor,
        StartSso::artifact(ArtifactDelivery::post_form(7)).relay_state(relay.clone()),
        &mut store,
    )?;
    let delivered = DeliveredArtifact::from_form(second.outbound.post_form()?.fields())?;
    let pending =
        idp.resolve_request_artifact(&peer, delivered, confidential(), single_use(&mut cache))?;
    let answer = sp.answer_artifact_resolve(
        &descriptor,
        pending.request().envelope(),
        &endpoint,
        &mut store,
        confidential(),
    )?;
    let without_destination = remove_attribute(answer.response().envelope(), "Destination")?;
    let received = pending.finish(&without_destination, single_use(&mut cache))?;
    assert_eq!(received.message().id(), second.pending.request_id());
    assert_eq!(received.relay_state(), Some(&relay));
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );
    Ok(())
}

#[cfg(crypto)]
#[test]
fn a_protected_callback_does_not_replace_a_required_request_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, IdpValidationPolicy, Inbound,
        NameId, RespondSso, SpValidationPolicy, SsoAssertion,
    };
    let endpoint = EndpointUrl::try_new("https://sp.example.com/ars")?;
    let mut strict = IdpValidationPolicy::default();
    strict.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::artifact("https://idp.example.com/art")?,
        )
        .credentials(common::signing_credentials())
        .validation(strict)
        .build()?,
    );
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    for signing in [
        AuthnRequestSigningPolicy::DoNotSign,
        AuthnRequestSigningPolicy::SignWhenIdpWants,
    ] {
        let mut policy = SpValidationPolicy::default();
        policy.authn_request_signing = signing;
        let sp = ServiceProvider::new(
            SpConfig::builder(
                EntityId::try_new(SP_ENTITY_ID)?,
                AcsEndpoint::post("https://sp.example.com/acs")?,
            )
            .credentials(common::signing_credentials())
            .validation(policy)
            .artifact_resolution_service(ArtifactResolutionService::new(7, endpoint.clone()))
            .build()?,
        );
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let mut store = IssuedRequestArtifacts::expire_after(ARTIFACT_LIFETIME);
        let started = sp.start_sso_artifact(
            &descriptor,
            StartSso::artifact(ArtifactDelivery::post_form(7)),
            &mut store,
        )?;
        let delivered = DeliveredArtifact::from_form(started.outbound.post_form()?.fields())?;
        let pending =
            idp.resolve_request_artifact(&peer, delivered, confidential(), without_replay_cache())?;
        let answer = sp.answer_artifact_resolve(
            &descriptor,
            pending.request().envelope(),
            &endpoint,
            &mut store,
            confidential(),
        )?;
        let received = pending.finish(answer.response().envelope(), without_replay_cache());
        if signing == AuthnRequestSigningPolicy::DoNotSign {
            assert!(matches!(
                received,
                Err(SamlError::AuthnRequestRefused { refusal, .. }) if refusal.reason() == saml_rs::AuthnRequestRefusalReason::Unsigned
            ));
            continue;
        }
        let response = idp.respond_sso(
            &peer,
            &received?,
            SsoAssertion::new(NameId::new("alice"), SystemTime::now()),
            RespondSso::post(),
        )?;
        let session = sp.finish_sso(
            &descriptor,
            &started.pending,
            Inbound::post(response.post_form()?.fields().to_vec()),
            single_use(&mut InMemoryReplayCache::new()),
        )?;
        assert_eq!(session.name_id().ok_or("missing NameID")?.value(), "alice");
    }
    Ok(())
}

#[cfg(crypto)]
#[test]
fn resolved_requests_still_require_the_right_message_signature_and_browser_endpoint(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{AuthnRequestSigningPolicy, SpValidationPolicy};
    let ars = EndpointUrl::try_new("https://sp.example.com/ars")?;
    let sso = EndpointUrl::try_new("https://idp.example.com/first")?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::artifact(sso.as_str())?,
        )
        .sso_endpoint(SsoEndpoint::artifact("https://idp.example.com/second")?)
        .build()?,
    );
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let mut policy = SpValidationPolicy::default();
    policy.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .credentials(common::signing_credentials())
        .validation(policy)
        .artifact_resolution_service(ArtifactResolutionService::new(1, ars.clone()))
        .build()?,
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let exchange = || -> Result<_, SamlError> {
        let mut store = IssuedRequestArtifacts::expire_after(ARTIFACT_LIFETIME);
        let started = sp.start_sso_artifact(
            &descriptor,
            StartSso::artifact(ArtifactDelivery::post_form(1)),
            &mut store,
        )?;
        let delivered = DeliveredArtifact::from_form(started.outbound.post_form()?.fields())?;
        let pending =
            idp.resolve_request_artifact(&peer, delivered, confidential(), without_replay_cache())?;
        let answer = sp.answer_artifact_resolve(
            &descriptor,
            pending.request().envelope(),
            &ars,
            &mut store,
            confidential(),
        )?;
        Ok((pending, answer.response().envelope().to_owned()))
    };
    let received_at = || without_replay_cache().with_recipient_endpoint(sso.clone());
    let (pending, xml) = exchange()?;
    assert!(
        matches!(pending.finish(&xml.replace("AuthnRequest","LogoutRequest"),received_at()),Err(SamlError::ProtocolProfile(detail)) if detail.contains("AuthnRequest"))
    );
    let (pending, xml) = exchange()?;
    assert!(matches!(
        pending.finish(
            &xml.replace("https://sp.example.com/acs", "https://sp.example.com/other"),
            received_at()
        ),
        Err(SamlError::SignatureVerification {
            reason: saml_rs::SignatureVerificationReason::ReferenceDigest,
            ..
        })
    ));
    let (pending, xml) = exchange()?;
    assert!(matches!(
        pending.finish(&xml, without_replay_cache()),
        Err(SamlError::RecipientEndpointAmbiguous)
    ));
    let (pending, xml) = exchange()?;
    let signature = roxmltree::Document::parse(&xml)?
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature")))
        .ok_or("missing request signature")?
        .range();
    let mut unsigned = xml;
    unsigned.replace_range(signature, "");
    assert!(matches!(
        pending.finish(&unsigned, received_at()),
        Err(SamlError::AuthnRequestRefused { refusal, .. }) if refusal.reason() == saml_rs::AuthnRequestRefusalReason::Unsigned
    ));
    let (pending, xml) = exchange()?;
    let request = pending.finish(&xml, received_at())?;
    assert_eq!(request.message().destination(), Some(&sso));
    Ok(())
}
