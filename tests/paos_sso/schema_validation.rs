use super::*;
use saml_rs::XmlPolicy;

const REJECTED: &str = "schema rejected PAOS envelope";

fn reject_envelope() -> XmlPolicy {
    let mut policy = XmlPolicy::default();
    policy.schema_validator = Some(|xml| {
        let document = Document::parse(xml).map_err(|error| error.to_string())?;
        if document.root_element().has_tag_name((SOAP_NS, "Envelope")) {
            return Err(REJECTED.into());
        }
        Ok(())
    });
    policy
}

#[test]
fn idp_checks_the_envelope_before_recording_the_request() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp, sp_descriptor, idp_descriptor) = parties()?;
    let (_, rejecting, _, _) = parties_with(
        idp_builder()?.xml(reject_envelope()),
        SpValidationPolicy::default(),
    )?;
    let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
    let started = sp
        .identity_provider(&idp_descriptor)
        .start_paos_login(StartPaosSso::new(endpoint.clone()))?;
    let (_, request) = enhanced_client_takes_authn_request(started.http_response.envelope())?;
    let mut cache = InMemoryReplayCache::new();
    let mut receive = |provider: &IdentityProvider| {
        provider
            .service_provider(&sp_descriptor)
            .receive_paos_login(&request, &endpoint, validation(&mut cache))
    };
    assert!(matches!(receive(&rejecting), Err(SamlError::Invalid(reason)) if reason == REJECTED));
    receive(&idp)?;
    Ok(())
}

#[test]
fn sp_checks_the_envelope_before_recording_the_assertion() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp, pending, response) = issued_response(None)?;
    let rejecting = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs/post")?,
        )
        .paos_acs(EndpointUrl::try_new(SP_ACS)?, 7)
        .credentials(common::signing_credentials())
        .validation(SpValidationPolicy::default())
        .xml(reject_envelope())
        .build()?,
    );
    let mut cache = InMemoryReplayCache::new();
    let mut finish = |provider: &ServiceProvider| {
        provider.identity_provider(&idp).finish_paos_login(
            &pending,
            &response,
            validation(&mut cache),
        )
    };
    assert!(matches!(finish(&rejecting), Err(SamlError::Invalid(reason)) if reason == REJECTED));
    finish(&sp)?;
    Ok(())
}
