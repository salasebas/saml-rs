//! `ServiceProvider::with_clock` and `IdentityProvider::with_clock`.
#![cfg(crypto)]

mod common;

use common::signing_credentials;
use std::time::{Duration, SystemTime};

use saml_rs::{
    AcsEndpoint, ArtifactResolutionService, EndpointUrl, EntityId, IdentifierEncryptionPolicy,
    IdentityProvider, IdpConfig, IdpDescriptor, InMemoryReplayCache, Inbound, IssuedArtifacts,
    LogoutSubject, ManageNameIdService, MetadataTrustPolicy, NameId, NameIdChange, NameIdFormat,
    NameIdManagementReceipt, ReplayPolicy, RequestAgePolicy, RespondSlo, RespondSso, SamlError,
    SamlValidationContext, ServiceProvider, SessionIndex, SloEndpoint, SoapChannel, SoapRequest,
    SpConfig, SpDescriptor, SsoAssertion, SsoEndpoint, StartSlo, StartSso, Status,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const IDP_ARTIFACT_URL: &str = "https://idp.example.com/artifact";
const IDP_NIM_URL: &str = "https://idp.example.com/nameid";
const Y2040: u64 = 2_208_988_800;
const PINNED_ISSUE_INSTANT: &str = r#"IssueInstant="2040-01-01T00:00:00Z""#;

fn pinned() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(Y2040)
}

fn providers() -> Result<(ServiceProvider, IdentityProvider), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs")?.with_default(),
        )
        .slo_endpoint(SloEndpoint::post("https://sp.example.com/slo")?)
        .slo_endpoint(SloEndpoint::soap("https://sp.example.com/slo/soap")?)
        .credentials(signing_credentials())
        .build()?,
    )
    .with_clock(pinned);
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .slo_endpoint(SloEndpoint::post("https://idp.example.com/slo")?)
        .slo_endpoint(SloEndpoint::soap("https://idp.example.com/slo/soap")?)
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new(IDP_ARTIFACT_URL)?,
        ))
        .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(
            IDP_NIM_URL,
        )?))
        .name_id_format(NameIdFormat::Persistent)
        .credentials(signing_credentials())
        .build()?,
    )
    .with_clock(pinned);
    Ok((sp, idp))
}

fn descriptors(
    sp: &ServiceProvider,
    idp: &IdentityProvider,
) -> Result<(SpDescriptor, IdpDescriptor), Box<dyn std::error::Error>> {
    let sp_metadata = sp.metadata_xml().replacen(
        "<AssertionConsumerService",
        r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.example.com/nameid"/><AssertionConsumerService"#,
        1,
    );
    Ok((
        SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            &sp_metadata,
            MetadataTrustPolicy::Unverified,
        )?,
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?,
    ))
}

fn principal() -> NameId {
    NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress)
}

#[test]
fn sso_completes_when_both_providers_and_every_context_read_one_pinned_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(pinned(), ReplayPolicy::NoCache).with_authn_request_age(
            RequestAgePolicy::Bounded {
                max_age: Duration::from_secs(60),
            },
        ),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), pinned()),
        RespondSso::post(),
    )?;
    let mut cache = InMemoryReplayCache::with_clock(pinned);
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        SamlValidationContext::new(pinned(), ReplayPolicy::RequireCache(&mut cache)),
    )?;

    assert_eq!(session.name_id(), Some(&principal()));
    Ok(())
}

#[test]
fn identity_provider_logout_request_expires_from_its_pinned_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(
        &sp_descriptor,
        &LogoutSubject::new(principal()),
        StartSlo::post(),
    )?;

    sp.receive_slo(
        &idp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(pinned(), ReplayPolicy::NoCache),
    )?;
    Ok(())
}

fn context() -> SamlValidationContext<'static> {
    SamlValidationContext::new(pinned(), ReplayPolicy::NoCache)
}

fn sp_terminate_request() -> Result<String, SamlError> {
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_sp_manage_request" Version="2.0" {PINNED_ISSUE_INSTANT} Destination="{IDP_NIM_URL}"><saml:Issuer>{SP_ENTITY_ID}</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="{IDP_ENTITY_ID}" SPNameQualifier="{SP_ENTITY_ID}">current-value</saml:NameID><samlp:Terminate/></samlp:ManageNameIDRequest>"#
    );
    Ok(
        SoapRequest::try_new(EndpointUrl::try_new(IDP_NIM_URL)?, &xml)?
            .envelope()
            .to_string(),
    )
}

#[test]
fn logout_name_id_management_and_artifact_messages_carry_the_provider_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let channel = SoapChannel::mutually_authenticated_confidential();

    let logout_request = sp
        .start_slo(
            &idp_descriptor,
            &LogoutSubject::new(principal()).with_session_index(SessionIndex::try_new("_session")?),
            StartSlo::soap(),
        )?
        .outbound
        .soap_request()?
        .envelope()
        .to_string();
    let received_logout = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(logout_request.as_str(), channel),
        context(),
    )?;
    let logout_response = idp
        .respond_slo(
            &sp_descriptor,
            &received_logout,
            &Status::success(),
            RespondSlo::soap(),
        )?
        .soap_response()?
        .envelope()
        .to_string();
    let manage_request = idp
        .start_name_id_management(
            &sp_descriptor,
            &NameId::new("current-value").with_format(NameIdFormat::Persistent),
            &NameIdChange::Terminate,
            IdentifierEncryptionPolicy::PlaintextIdentifiers,
            channel,
        )?
        .request()
        .envelope()
        .to_string();
    let NameIdManagementReceipt::Request(received_manage) = idp.receive_name_id_management(
        &sp_descriptor,
        &sp_terminate_request()?,
        channel,
        context(),
    )?
    else {
        return Err("the name identifier management request was refused".into());
    };
    let manage_response = idp
        .respond_name_id_management(&sp_descriptor, &received_manage, &Status::success())?
        .envelope()
        .to_string();
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60)).with_clock(pinned);
    let artifact = idp.issue_artifact(
        &sp_descriptor,
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"/>"#,
        0,
        &mut issued,
    )?;
    let artifact_resolve = sp
        .resolve_artifact(&idp_descriptor, &artifact, channel, context())?
        .request()
        .envelope()
        .to_string();
    let artifact_response = idp
        .answer_artifact_resolve(
            &sp_descriptor,
            &artifact_resolve,
            &EndpointUrl::try_new(IDP_ARTIFACT_URL)?,
            &mut issued,
            channel,
        )?
        .response()
        .envelope()
        .to_string();

    for (message, envelope) in [
        ("SP LogoutRequest", &logout_request),
        ("IdP LogoutResponse", &logout_response),
        ("IdP ManageNameIDRequest", &manage_request),
        ("IdP ManageNameIDResponse", &manage_response),
        ("SP ArtifactResolve", &artifact_resolve),
        ("IdP ArtifactResponse", &artifact_response),
    ] {
        assert!(
            envelope.contains(PINNED_ISSUE_INSTANT),
            "{message}: {envelope}"
        );
    }
    Ok(())
}

#[test]
fn a_provider_clock_before_year_one_fails_the_operation() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = providers()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let before_year_one = SystemTime::UNIX_EPOCH - Duration::from_secs(62_200_000_000);

    let started = sp
        .with_clock(move || before_year_one)
        .start_sso(&idp_descriptor, StartSso::post());

    assert!(
        matches!(&started, Err(SamlError::Invalid(message)) if message.contains("provider clock")),
        "{started:?}"
    );
    Ok(())
}
