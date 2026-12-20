use super::*;

#[test]
fn an_expired_browser_request_is_answered_with_its_relay_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let relay_state = RelayState::try_new("logout-return")?;
    let xml = logout_request_with_expiration(
        LocalSloRole::Idp.endpoint(LogoutBinding::Post),
        "2000-01-01T00:00:00Z",
    );
    let key = read_private_key(PRIVKEY, None)?;
    let signed = sign_saml_xml(&xml, true, &key, CERT, RSA_SHA256, &[], None)?;
    let inbound = Inbound::post(vec![
        FormField::new("SAMLRequest", STANDARD.encode(signed.as_bytes())),
        FormField::new("RelayState", relay_state.as_str()),
    ]);
    let Err(SamlError::LogoutRequestRefused { refusal }) =
        idp.receive_slo(&sp_descriptor, inbound, validation())
    else {
        return Err("an expired request must carry a refusal".into());
    };
    assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
    assert!(refusal.error().is_none());
    let response = idp.respond_slo_refusal(&sp_descriptor, &refusal, RespondSlo::post())?;
    assert_eq!(response.relay_state(), Some(&relay_state));
    Ok(())
}
