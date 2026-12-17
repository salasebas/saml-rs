#![cfg(crypto)]

mod common;

use saml_rs::{
    EntityId, IdentityProvider, IdpConfig, Inbound, MessageAuthentication, MetadataTrustPolicy,
    ReplayPolicy, SamlError, SamlValidationContext, SignatureVerificationReason, SpDescriptor,
    SsoEndpoint, SsoResponseBinding,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[test]
fn broker_key_id_cannot_replace_the_sp_signing_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    let metadata = include_str!("fixtures/interop/keycloak-26.8.3/broker-sp.xml");
    let query = include_str!("fixtures/interop/keycloak-26.8.3/broker.query").trim_end();
    let issuer = "http://127.0.0.1:18548/realms/broker";
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.org")?,
            SsoEndpoint::redirect("https://idp.example.org/sso")?,
        )
        .credentials(common::signing_credentials())
        .build()?,
    );
    let now = OffsetDateTime::parse("2026-12-17T00:44:23Z", &Rfc3339)?.into();
    let receive = |xml: &str| {
        let sp = SpDescriptor::from_metadata_xml(
            EntityId::try_new(issuer)?,
            xml,
            MetadataTrustPolicy::Unverified,
        )?;
        idp.receive_sso(
            &sp,
            Inbound::redirect(query),
            SamlValidationContext::new(now, ReplayPolicy::NoCache),
        )
    };
    let received = receive(metadata)?;
    assert_eq!(
        received.authentication(),
        MessageAuthentication::Authenticated
    );
    let request = received.message();
    assert_eq!(
        request.id().as_str(),
        "ID_1e810d97-32cf-42f0-896f-5930692a1ade"
    );
    assert_eq!(request.issuer().as_str(), issuer);
    assert_eq!(
        request.acs_url().ok_or("missing ACS")?.as_str(),
        "http://127.0.0.1:18548/realms/broker/broker/rust/endpoint"
    );
    assert_eq!(request.protocol_binding(), Some(SsoResponseBinding::Post));

    let document = roxmltree::Document::parse(metadata)?;
    let cert = document
        .descendants()
        .find(|node| node.has_tag_name("X509Certificate"))
        .and_then(|node| node.text())
        .ok_or("missing broker certificate")?;
    let other: String = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer")
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(matches!(
        receive(&metadata.replace(cert, &other)),
        Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::BindingSignature,
            ..
        })
    ));
    Ok(())
}
