//! `ServiceProvider::with_clock` and `IdentityProvider::with_clock`.
#![cfg(crypto)]

mod common;

use common::signing_credentials;
use std::time::{Duration, SystemTime};

use saml_rs::{
    AcsEndpoint, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, InMemoryReplayCache,
    Inbound, LogoutSubject, MetadataTrustPolicy, NameId, NameIdFormat, ReplayPolicy,
    RequestAgePolicy, RespondSso, SamlValidationContext, ServiceProvider, SloEndpoint, SpConfig,
    SpDescriptor, SsoAssertion, SsoEndpoint, StartSlo, StartSso,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const Y2040: u64 = 2_208_988_800;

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
    Ok((
        SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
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
        LogoutSubject::new(principal()),
        StartSlo::post(),
    )?;

    sp.receive_slo(
        &idp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(pinned(), ReplayPolicy::NoCache),
    )?;
    Ok(())
}
