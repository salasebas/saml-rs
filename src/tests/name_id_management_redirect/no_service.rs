use super::*;

#[test]
fn a_provider_without_its_own_endpoint_neither_sends_nor_accepts() -> TestResult {
    let lite_sp = sp_with(&[])?;
    assert!(!lite_sp.metadata_xml().contains("ManageNameIDService"));
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);

    let started = lite_sp.start_name_id_management_redirect(
        &idp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    );
    assert!(
        matches!(started, Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService")
    );

    let from_idp = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = lite_sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&from_idp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    );
    assert!(
        matches!(received, Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService")
    );
    Ok(())
}

#[test]
fn an_idp_without_a_service_omits_metadata_and_rejects_redirect_management() -> TestResult {
    let lite_idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect(IDP_SSO)?,
        )
        .credentials(signing_credentials())
        .build()?,
    );
    assert!(!lite_idp.metadata_xml().contains("ManageNameIDService"));
    let sp = sp()?;
    let sp_peer = sp_descriptor(&sp)?;
    let started = lite_idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    );
    assert!(
        matches!(started, Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService")
    );

    let from_sp = sp.start_name_id_management_redirect(
        &idp_descriptor(&idp()?)?,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = lite_idp.receive_name_id_management_redirect(
        &sp_peer,
        request_input(&from_sp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    );
    assert!(
        matches!(received, Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService")
    );
    Ok(())
}
