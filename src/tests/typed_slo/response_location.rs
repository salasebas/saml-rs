use super::*;

#[test]
fn browser_logout_returns_to_the_initiators_response_location(
) -> Result<(), Box<dyn std::error::Error>> {
    const SP_REPLY: &str = "https://sp.example.com/reply?a=1&b=2";
    const IDP_REPLY: &str = "https://idp.example.com/reply";

    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(SP_SLO_POST)?.with_response_location(SP_REPLY)?)
        .credentials(signing_credentials())
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?.with_response_location(IDP_REPLY)?)
        .credentials(signing_credentials())
        .build()?,
    );
    let (sp_peer, idp_peer) = descriptors(&sp, &idp)?;

    let start = sp.start_slo(&idp_peer, &subject()?, StartSlo::post())?;
    assert_eq!(start.outbound.post_form()?.action().as_str(), IDP_SLO_POST);
    let request = idp.receive_slo(
        &sp_peer,
        Inbound::post(post_fields(&start.outbound)?),
        validation(),
    )?;
    let reply = idp.respond_slo(&sp_peer, &request, &Status::success(), RespondSlo::post())?;
    assert_eq!(reply.post_form()?.action().as_str(), SP_REPLY);
    sp.finish_slo(
        &idp_peer,
        &start.pending,
        Inbound::post(post_fields(&reply)?),
        validation(),
    )?;

    let start = idp.start_slo(&sp_peer, &subject()?, StartSlo::post())?;
    assert_eq!(start.outbound.post_form()?.action().as_str(), SP_SLO_POST);
    let request = sp.receive_slo(
        &idp_peer,
        Inbound::post(post_fields(&start.outbound)?),
        validation(),
    )?;
    let reply = sp.respond_slo(&idp_peer, &request, &Status::success(), RespondSlo::post())?;
    assert_eq!(reply.post_form()?.action().as_str(), IDP_REPLY);
    idp.finish_slo(
        &sp_peer,
        &start.pending,
        Inbound::post(post_fields(&reply)?),
        validation(),
    )?;
    Ok(())
}
