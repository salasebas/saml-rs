use super::*;
use saml_rs::AssertionId;

#[test]
fn assertion_uri_releases_only_the_original_to_its_audience_during_validity(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::now();
    let sp = sp_with(signing_sp_validation())?;
    let idp = idp_with(signed_authn_request_idp_validation(), false)?.with_clock(move || now);
    let (peer, issuer) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&issuer, StartSso::post())?;
    let request = idp.receive_sso(
        &peer,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let response = idp
        .service_provider(&peer)
        .respond_login(&request, SsoAssertion::new(principal(), now))
        .post()?;
    let issued = response
        .issued_assertion()?
        .ok_or("missing signed assertion")?;
    let session = sp.finish_sso(
        &issuer,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    let id = AssertionId::from_uri_query(&format!("ID={}", session.assertion_id()))?;
    assert_eq!(issued.id(), &id);
    let app = idp.service_provider(&peer);
    let body = app.resolve_assertion(&id, &issued)?.ok_or("missing body")?;
    let doc = roxmltree::Document::parse(body)?;
    let root = doc.root_element();
    assert!(root.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion")));
    assert_eq!(root.attribute("ID"), Some(id.as_str()));
    let original = response_xml(&response)?;
    let signature = root
        .children()
        .find(|n| n.has_tag_name("Signature"))
        .ok_or("missing signature")?;
    assert!(original.contains(&body[signature.range()]));
    assert_eq!(idp.resolve_assertion(&peer, &id, &issued)?, Some(body));
    assert_eq!(
        issued
            .headers()
            .iter()
            .map(|h| (h.name(), h.value()))
            .collect::<Vec<_>>(),
        [
            ("Content-Type", "application/samlassertion+xml"),
            NO_CACHE_HEADERS[0],
            NO_CACHE_HEADERS[1],
        ]
    );
    let other = ServiceProvider::builder("https://other.example.com")
        .acs_post(SP_ACS)
        .build()?;
    let other_peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://other.example.com")?,
        other.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(
        idp.service_provider(&other_peer)
            .resolve_assertion(&id, &issued)?,
        None
    );
    assert_eq!(
        app.resolve_assertion(&AssertionId::try_new("_other")?, &issued)?,
        None
    );
    let other_idp = IdentityProvider::builder("https://other.example.com")
        .sso_post(IDP_SSO_POST)
        .credentials(signing_credentials())
        .build()?;
    assert_eq!(other_idp.resolve_assertion(&peer, &id, &issued)?, None);
    let expiry = issued.not_on_or_after();
    let deadline = root
        .children()
        .find(|n| n.has_tag_name("Conditions"))
        .and_then(|n| n.attribute("NotOnOrAfter"))
        .ok_or("missing deadline")?;
    assert_eq!(
        SystemTime::from(time::OffsetDateTime::parse(
            deadline,
            &time::format_description::well_known::Rfc3339
        )?),
        expiry
    );
    let early = now - Duration::from_secs(1);
    let idp = idp.with_clock(move || early);
    assert_eq!(idp.resolve_assertion(&peer, &id, &issued)?, None);
    let idp = idp.with_clock(move || expiry);
    assert_eq!(idp.resolve_assertion(&peer, &id, &issued)?, None);
    Ok(())
}

#[test]
fn assertion_uri_requires_one_exact_id() -> Result<(), SamlError> {
    assert_eq!(AssertionId::from_uri_query("ID=%5Fabc")?.as_str(), "_abc");
    for query in ["ID=*", "ID=", "ID=_a&ID=_a", "ID=_a&key=x", "id=_a"] {
        assert!(
            matches!(
                AssertionId::from_uri_query(query),
                Err(SamlError::Invalid(_))
            ),
            "{query}"
        );
    }
    Ok(())
}

#[test]
fn assertion_uri_cannot_export_a_response_only_signature() -> Result<(), SamlError> {
    let sp = sp_with(SpValidationPolicy::default())?;
    let idp = IdentityProvider::builder(IDP_ENTITY_ID)
        .sso_post(IDP_SSO_POST)
        .credentials(signing_credentials())
        .assertion_id_request_service(saml_rs::EndpointUrl::try_new(
            "https://idp.example.com/assertions",
        )?)
        .build()?;
    let (peer, issuer) = descriptors(&sp, &idp)?;
    let response = idp
        .service_provider(&peer)
        .initiate_login(SsoAssertion::new(principal(), SystemTime::now()))
        .post()?;
    assert!(response.issued_assertion()?.is_none());
    let session = sp.accept_unsolicited_sso(
        &issuer,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    assert!(matches!(
        sp.identity_provider(&issuer)
            .start_assertion_retrieval(&session),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn assertion_uri_requires_an_embedded_signature_even_with_simple_sign(
) -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdentityProvider::builder(IDP_ENTITY_ID)
        .sso_post(IDP_SSO_POST)
        .credentials(signing_credentials())
        .assertion_id_request_service(saml_rs::EndpointUrl::try_new(
            "https://idp.example.com/assertions",
        )?)
        .build()?;
    for (policy, available) in [
        (SpValidationPolicy::default(), false),
        (signing_sp_validation(), true),
    ] {
        let sp = ServiceProvider::new(
            SpConfig::builder(
                EntityId::try_new(SP_ENTITY_ID)?,
                AcsEndpoint::simple_sign(SP_ACS)?,
            )
            .credentials(signing_credentials())
            .validation(policy)
            .build()?,
        );
        let (peer, issuer) = descriptors(&sp, &idp)?;
        let response = idp
            .service_provider(&peer)
            .initiate_login(SsoAssertion::new(principal(), SystemTime::now()))
            .simple_sign()?;
        let issued = response.issued_assertion()?;
        assert_eq!(issued.is_some(), available);
        let session = sp.accept_unsolicited_sso(
            &issuer,
            Inbound::simple_sign(response.post_form()?.fields().to_vec()),
            validation(),
        )?;
        let request = sp
            .identity_provider(&issuer)
            .start_assertion_retrieval(&session);
        if let Some(entry) = issued {
            let body = idp
                .resolve_assertion(&peer, session.assertion_id(), &entry)?
                .ok_or("missing SimpleSign assertion")?;
            assert_eq!(request?.finish(body, issuer.entity_id())?, body);
        } else {
            assert!(matches!(request, Err(SamlError::Invalid(_))));
        }
    }
    Ok(())
}

#[test]
fn assertion_uri_refuses_expired_sp_metadata_before_the_assertion_expires(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800);
    let sp = sp_with(signing_sp_validation())?;
    let metadata = sp.metadata_xml().replacen(
        "entityID=",
        r#"validUntil="2040-01-01T00:00:01Z" entityID="#,
        1,
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &metadata,
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = idp_with(IdpValidationPolicy::default(), false)?.with_clock(move || now);
    let entry = idp
        .service_provider(&peer)
        .initiate_login(SsoAssertion::new(principal(), now))
        .post()?
        .issued_assertion()?
        .ok_or("missing assertion")?;
    assert!(idp.resolve_assertion(&peer, entry.id(), &entry)?.is_some());
    let expired = now + Duration::from_secs(1);
    assert!(expired < entry.not_on_or_after());
    let idp = idp.with_clock(move || expired);
    assert!(matches!(
        idp.service_provider(&peer)
            .resolve_assertion(entry.id(), &entry),
        Err(SamlError::TimeWindowInvalid {
            field: saml_rs::TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
    Ok(())
}

#[test]
fn assertion_uri_never_rounds_a_subsecond_deadline() -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800);
    let lifetime = Duration::from_nanos(1);
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .issuance_lifetime(lifetime)
        .credentials(signing_credentials())
        .build()?,
    )
    .with_clock(move || now);
    let (peer, _) = descriptors(&sp_with(signing_sp_validation())?, &idp)?;
    let response = idp
        .service_provider(&peer)
        .initiate_login(SsoAssertion::new(principal(), now))
        .post()?;
    let result = response.issued_assertion();
    if now + lifetime == now {
        assert!(matches!(
            result,
            Err(SamlError::TimeWindowInvalid {
                field: saml_rs::TimeWindowField::Conditions,
                ..
            })
        ));
    } else {
        let entry = result?.ok_or("missing assertion")?;
        assert_eq!(entry.not_on_or_after(), now + lifetime);
        assert!(idp.resolve_assertion(&peer, entry.id(), &entry)?.is_some());
    }
    Ok(())
}

#[test]
fn assertion_uri_requester_verifies_the_original_and_current_peer(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    let now = SystemTime::UNIX_EPOCH
        + Duration::from_secs(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs(),
        );
    let elapsed = std::sync::Arc::new(AtomicU64::new(0));
    let clock = elapsed.clone();
    let sp = sp_with(signing_sp_validation())?
        .with_clock(move || now + Duration::from_secs(clock.load(Ordering::Relaxed)));
    let idp = IdentityProvider::builder(IDP_ENTITY_ID)
        .sso_post(IDP_SSO_POST)
        .validation(signed_authn_request_idp_validation())
        .credentials(signing_credentials())
        .assertion_id_request_service(saml_rs::EndpointUrl::try_new(
            "https://idp.example.com/assertions",
        )?)
        .build()?
        .with_clock(move || now);
    let (peer, issuer) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&issuer, StartSso::post())?;
    let request = idp.receive_sso(
        &peer,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let response = idp
        .service_provider(&peer)
        .respond_login(&request, SsoAssertion::new(principal(), now))
        .post()?;
    let issued = response
        .issued_assertion()?
        .ok_or("missing signed assertion")?;
    let session = sp.finish_sso(
        &issuer,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation(&mut Default::default()),
    )?;
    let id = session.assertion_id();
    let app = idp.service_provider(&peer);
    let body = app.resolve_assertion(id, &issued)?.ok_or("missing body")?;
    let selected = sp.identity_provider(&issuer);
    let request = selected.start_assertion_retrieval(&session)?;
    assert_eq!(
        request.url(),
        format!("https://idp.example.com/assertions?ID={id}")
    );
    assert_eq!(request.finish(body, issuer.entity_id())?, body);
    assert!(matches!(
        selected
            .start_assertion_retrieval(&session)?
            .finish(body, peer.entity_id()),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        selected
            .start_assertion_retrieval(&session)?
            .finish(&format!("{body}\n"), issuer.entity_id()),
        Err(SamlError::Invalid(_))
    ));
    let changed = body.replace("alice@example.com", "mallory@example.com");
    assert!(matches!(
        selected
            .start_assertion_retrieval(&session)?
            .finish(&changed, issuer.entity_id()),
        Err(SamlError::Invalid(_))
    ));
    let second = app
        .initiate_login(SsoAssertion::new(principal(), now))
        .post()?
        .issued_assertion()?
        .ok_or("missing second assertion")?;
    let different = app
        .resolve_assertion(second.id(), &second)?
        .ok_or("missing second body")?;
    assert!(matches!(
        selected
            .start_assertion_retrieval(&session)?
            .finish(different, issuer.entity_id()),
        Err(SamlError::Invalid(_))
    ));
    let other = ServiceProvider::builder("https://other.example.com")
        .acs_post(SP_ACS)
        .build()?;
    assert!(matches!(
        other
            .identity_provider(&issuer)
            .start_assertion_retrieval(&session),
        Err(SamlError::Invalid(_))
    ));

    let without_key = IdentityProvider::builder(IDP_ENTITY_ID)
        .sso_post(IDP_SSO_POST)
        .assertion_id_request_service(saml_rs::EndpointUrl::try_new(
            "https://idp.example.com/assertions",
        )?)
        .build()?;
    let (_, keyless) = descriptors(&sp, &without_key)?;
    assert!(matches!(
        sp.identity_provider(&keyless)
            .start_assertion_retrieval(&session)?
            .finish(body, issuer.entity_id()),
        Err(SamlError::NoTrustedCertificate)
    ));
    let deadline = now + Duration::from_secs(1);
    assert!(deadline < issued.not_on_or_after());
    let expiring_idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .credentials(signing_credentials())
        .assertion_id_request_service(saml_rs::EndpointUrl::try_new(
            "https://idp.example.com/assertions",
        )?)
        .metadata_lifetime(saml_rs::MetadataLifetime::ValidUntil(deadline))
        .build()?,
    );
    let (_, expiring) = descriptors(&sp, &expiring_idp)?;
    let peer = sp.identity_provider(&expiring);
    let pending = peer.start_assertion_retrieval(&session)?;
    elapsed.store(1, Ordering::Relaxed);
    assert!(matches!(
        pending.finish(body, issuer.entity_id()),
        Err(SamlError::TimeWindowInvalid {
            field: saml_rs::TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
    assert!(matches!(
        peer.start_assertion_retrieval(&session),
        Err(SamlError::TimeWindowInvalid {
            field: saml_rs::TimeWindowField::MetadataValidUntil,
            ..
        })
    ));
    let pending = selected.start_assertion_retrieval(&session)?;
    elapsed.store(3600, Ordering::Relaxed);
    assert!(matches!(
        pending.finish(body, issuer.entity_id()),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        selected.start_assertion_retrieval(&session),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn assertion_uri_rejects_unsafe_publication() -> Result<(), SamlError> {
    assert!(!idp_with(IdpValidationPolicy::default(), false)?
        .metadata_xml()
        .contains("AssertionIDRequestService"));
    for url in [
        "http://idp/get",
        "https://idp/get?",
        "https://idp/get#fragment",
        "https://user@idp/get",
    ] {
        let builder = IdentityProvider::builder(IDP_ENTITY_ID)
            .sso_post(IDP_SSO_POST)
            .credentials(signing_credentials())
            .assertion_id_request_service(saml_rs::EndpointUrl::try_new(url)?);
        assert!(
            matches!(builder.build(), Err(SamlError::Invalid(_))),
            "{url}"
        );
    }
    Ok(())
}
