use super::*;

#[test]
fn redirect_management_uses_each_providers_published_response_url() -> TestResult {
    let sp_reply = "https://sp.example.com/reply";
    let idp_reply = "https://idp.example.com/reply";
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
            .manage_name_id_redirect_service_with_response_location(
                EndpointUrl::try_new(SP_MANAGE)?,
                EndpointUrl::try_new(sp_reply)?,
            )
            .credentials(signing_credentials())
            .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect(IDP_SSO)?,
        )
        .manage_name_id_service(ManageNameIdService::redirect_with_response_location(
            EndpointUrl::try_new(IDP_MANAGE)?,
            EndpointUrl::try_new(idp_reply)?,
        ))
        .credentials(signing_credentials())
        .build()?,
    );
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let at_sp = sp.identity_provider(&idp_peer);
    let at_idp = idp.service_provider(&sp_peer);

    let started = at_sp.terminate_name_id(&alice()).redirect()?;
    assert!(started
        .outbound
        .redirect_url()?
        .starts_with(&format!("{IDP_MANAGE}?")));
    let received = request(
        at_idp
            .receive_name_id_management(validation())
            .redirect(request_input(&started.outbound)?)?,
    )?;
    let response = at_idp
        .respond_name_id_management(&received, &Status::success())
        .redirect()?;
    assert!(response
        .redirect_url()?
        .starts_with(&format!("{sp_reply}?")));
    at_sp
        .finish_name_id_management(&started.pending, validation())
        .redirect(response_input(&response)?)?;

    let started = at_idp.terminate_name_id(&alice()).redirect()?;
    assert!(started
        .outbound
        .redirect_url()?
        .starts_with(&format!("{SP_MANAGE}?")));
    let received = request(
        at_sp
            .receive_name_id_management(validation())
            .redirect(request_input(&started.outbound)?)?,
    )?;
    let response = at_sp
        .respond_name_id_management(&received, &Status::success())
        .redirect()?;
    assert!(response
        .redirect_url()?
        .starts_with(&format!("{idp_reply}?")));
    at_idp
        .finish_name_id_management(&started.pending, validation())
        .redirect(response_input(&response)?)?;
    Ok(())
}
