#[cfg(not(crypto))]
#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use saml_rs::{
    AcsEndpoint, EndpointUrl, EntityId, RequestInitiation, SamlError, ServiceProvider, SpConfig,
};

#[test]
fn publishes_request_initiator_in_the_sp_role() -> Result<(), Box<dyn std::error::Error>> {
    let location = "https://sp.example.org/login?a=1&b=2";
    let builder = SpConfig::builder(
        EntityId::try_new("https://sp.example.org")?,
        AcsEndpoint::post("https://sp.example.org/acs")?,
    );
    #[cfg(not(crypto))]
    let builder = builder.validation(policies_without_crypto::sp_validation_without_crypto());
    let plain = ServiceProvider::new(builder.clone().build()?);
    assert!(!plain.metadata_xml().contains("RequestInitiator"));
    let sp = ServiceProvider::new(
        builder
            .request_initiator(EndpointUrl::try_new(location)?)
            .build()?,
    );
    let doc = roxmltree::Document::parse(sp.metadata_xml())?;
    let md = "urn:oasis:names:tc:SAML:2.0:metadata";
    let init = "urn:oasis:names:tc:SAML:profiles:SSO:request-init";
    let role = doc
        .descendants()
        .find(|n| n.has_tag_name((md, "SPSSODescriptor")))
        .ok_or("missing role")?;
    let extensions = role.first_element_child().ok_or("missing extensions")?;
    assert!(extensions.has_tag_name((md, "Extensions")));
    let endpoint = extensions.first_element_child().ok_or("missing endpoint")?;
    assert!(endpoint.has_tag_name((init, "RequestInitiator")));
    assert_eq!(endpoint.attribute("Binding"), Some(init));
    assert_eq!(endpoint.attribute("Location"), Some(location));
    Ok(())
}

#[test]
fn ambiguous_or_invalid_selection_is_never_absence() {
    assert!(matches!(
        RequestInitiation::from_query("entityID=x&entity%49D=y"),
        Err(SamlError::DuplicateBindingParameter {
            name: "entityID",
            ..
        })
    ));
    for query in ["entityID=", "entityID=%FF", "forceAuthn=yes", "isPassive=1"] {
        assert!(
            matches!(
                RequestInitiation::from_query(query),
                Err(SamlError::Invalid(_))
            ),
            "{query}"
        );
    }
}

#[cfg(crypto)]
#[test]
fn direct_links_only_start_login_at_the_selected_institution(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        ForceAuthn, IdentityProvider, IdpConfig, IdpDescriptor, Inbound, IsPassive,
        MetadataTrustPolicy, ReplayPolicy, SamlValidationContext, SpDescriptor, SsoEndpoint,
        StartSso,
    };
    let sp_id = EntityId::try_new("https://sp.example.org")?;
    let idp_id = EntityId::try_new("https://idp.example.org")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            sp_id.clone(),
            AcsEndpoint::post("https://sp.example.org/acs")?,
        )
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            idp_id.clone(),
            SsoEndpoint::post("https://idp.example.org/sso")?,
        )
        .build()?,
    );
    let peer = IdpDescriptor::from_metadata_xml(
        idp_id.clone(),
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let local =
        SpDescriptor::from_metadata_xml(sp_id, sp.metadata_xml(), MetadataTrustPolicy::Unverified)?;
    let unknown = RequestInitiation::from_query("entityID=https://other.example.org")?;
    let provider = sp.identity_provider(&peer);
    assert!(matches!(
        provider
            .login()
            .request_initiation(&unknown)
            .provider_name("Library")
            .post(),
        Err(SamlError::RequestInitiationIdpMismatch)
    ));
    assert!(matches!(
        unknown.start_sso(&sp, &peer, StartSso::post()),
        Err(SamlError::RequestInitiationIdpMismatch)
    ));
    let absent = RequestInitiation::from_query("entityId=ignored&unknown=x")?;
    assert_eq!(absent.entity_id(), None);
    absent.start_sso(&sp, &peer, StartSso::post())?;
    let request = RequestInitiation::from_query("entityID=https%3A%2F%2Fidp.example.org&target=%2Fbook%3Fid%3D9&forceAuthn=true&isPassive=false")?;
    assert_eq!(request.entity_id(), Some(&idp_id));
    assert_eq!(request.target(), Some("/book?id=9"));
    let started = request.start_sso(&sp, &peer, StartSso::post())?;
    let form = started.outbound.post_form()?;
    assert!(!form.fields().iter().any(|f| f.name() == "RelayState"));
    let received = idp.receive_sso(
        &local,
        Inbound::post(form.fields().to_vec()),
        SamlValidationContext::new(std::time::SystemTime::now(), ReplayPolicy::NoCache),
    )?;
    assert_eq!(received.message().force_authn(), Some(ForceAuthn::Required));
    assert_eq!(received.message().passive(), Some(IsPassive::NotRequired));
    let request = RequestInitiation::from_query("forceAuthn=false&isPassive=true")?;
    for started in [
        request.start_sso(
            &sp,
            &peer,
            StartSso::post()
                .force_authn(ForceAuthn::Required)
                .provider_name("Library"),
        )?,
        provider
            .login()
            .force_authentication()
            .request_initiation(&request)
            .provider_name("Library")
            .post()?,
    ] {
        let received = idp.receive_sso(
            &local,
            Inbound::post(started.outbound.post_form()?.fields().to_vec()),
            SamlValidationContext::new(std::time::SystemTime::now(), ReplayPolicy::NoCache),
        )?;
        assert_eq!(received.message().force_authn(), Some(ForceAuthn::Required));
        assert_eq!(received.message().passive(), Some(IsPassive::Required));
        assert_eq!(received.message().provider_name(), Some("Library"));
    }
    Ok(())
}

#[test]
fn question_marks_in_the_raw_query_are_part_of_the_parameter_name(
) -> Result<(), Box<dyn std::error::Error>> {
    let request = RequestInitiation::from_query("??entityID=x&entityID=y")?;
    assert_eq!(request.entity_id().map(EntityId::as_str), Some("y"));
    Ok(())
}
