use super::*;

#[test]
fn configured_userinfo_is_invalid_even_when_the_signed_destination_matches() -> ResultOf<()> {
    let sp = LoginOptions::default().provider(SP, sp_credentials())?;
    let sso = "https:///user@idp.example/sso";
    let issuer = format!("{IDP}/metadata");
    let mut idp = TestIdp::new(
        &issuer,
        sso,
        EntityId::try_new(format!("{SP}/metadata"))?,
        sp.metadata_xml(),
    )?;
    let provider = IdentityProvider::builder(&issuer)
        .sso_redirect(sso)
        .credentials(idp_config(IDP)?.credentials().clone())
        .validation(IdpValidationPolicy::default().require_signed_authn_requests())
        .build()?;
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(issuer)?,
        provider.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let started = sp.identity_provider(&peer).login().redirect()?;
    let location = started.outbound.redirect_url()?;
    assert!(matches!(
        idp.respond_to_redirect(location, SsoOutcome::request_denied()),
        Err(saml_rs::SamlError::Invalid(_))
    ));
    idp.respond(
        location.split_once('?').ok_or("missing query")?.1,
        SsoOutcome::request_denied(),
    )?;
    Ok(())
}

pub(super) fn check_redirect(sp: &ServiceProvider, location: &str, relay: &str) -> ResultOf<()> {
    let sso = format!("{IDP}/sso?tenant=a");
    let mut idp = TestIdp::new(
        &format!("{IDP}/metadata"),
        &sso,
        EntityId::try_new(format!("{SP}/metadata"))?,
        sp.metadata_xml(),
    )?;
    assert!(location.contains("&Signature="));
    for invalid in [
        location.replacen("idp.example", "other.test", 1),
        location.replacen("https:", "http:", 1),
        location.replacen("idp.example", "idp.example:8443", 1),
        location.replacen("/sso", "/other", 1),
        location.replacen("tenant=a", "tenant=b", 1),
        location.replacen("https://", "https://user@", 1),
        format!("{location}#fragment"),
        format!("{location}&tenant=b"),
        sso.clone(),
    ] {
        assert!(matches!(
            idp.respond_to_redirect(&invalid, SsoOutcome::request_denied()),
            Err(saml_rs::SamlError::Invalid(_))
        ));
    }
    let form = idp.respond_to_redirect(location, SsoOutcome::request_denied())?;
    assert!(form
        .fields()
        .iter()
        .any(|field| field.name() == "RelayState" && field.value() == relay));
    assert!(matches!(
        idp.respond_to_redirect(location, SsoOutcome::request_denied()),
        Err(saml_rs::SamlError::ReplayDetected { .. })
    ));
    let query = location.split_once('?').ok_or("missing query")?.1;
    assert!(matches!(
        idp.respond(query, SsoOutcome::request_denied()),
        Err(saml_rs::SamlError::ReplayDetected { .. })
    ));
    Ok(())
}
