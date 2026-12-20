#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use saml_rs::constants::Binding;
use saml_rs::metadata::{IdpMetadata, SpMetadata};
use saml_rs::{
    AcsEndpoint, EndpointUrl, EntityId, IdentityProvider, IdpConfig, SamlError, ServiceProvider,
    SpConfig, SsoEndpoint,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const POST: &str = "https://sp.example.org/acs";
const PAOS: &str = "https://sp.example.org/ecp?a=1&b=2";

#[test]
fn paos_acs_reserves_its_index_and_leaves_post_as_the_browser_default() -> TestResult {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example.org")?,
            AcsEndpoint::post(POST)?,
        )
        .validation(policies_without_crypto::sp_validation_without_crypto())
        .paos_acs(EndpointUrl::try_new(PAOS)?, 0)
        .build()?,
    );
    let xml = sp.metadata_xml();
    let document = roxmltree::Document::parse(xml)?;
    let services: Vec<_> = document
        .descendants()
        .filter(|node| {
            node.has_tag_name((
                "urn:oasis:names:tc:SAML:2.0:metadata",
                "AssertionConsumerService",
            ))
        })
        .map(|node| {
            (
                node.attribute("index"),
                node.attribute("Binding"),
                node.attribute("Location"),
            )
        })
        .collect();
    assert_eq!(
        services,
        [
            (
                Some("1"),
                Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"),
                Some(POST)
            ),
            (
                Some("0"),
                Some("urn:oasis:names:tc:SAML:2.0:bindings:PAOS"),
                Some(PAOS)
            ),
        ]
    );
    let metadata = SpMetadata::from_xml(xml)?;
    assert_eq!(
        metadata
            .assertion_consumer_location(Binding::Post)
            .as_deref(),
        Some(POST)
    );
    assert_eq!(metadata.assertion_consumer_location(Binding::Soap), None);
    Ok(())
}

#[test]
fn explicit_acs_indexes_cannot_overlap_across_bindings() -> TestResult {
    let result = SpConfig::builder(
        EntityId::try_new("https://sp.example.org")?,
        AcsEndpoint::post(POST)?.with_index(2),
    )
    .validation(policies_without_crypto::sp_validation_without_crypto())
    .paos_acs(EndpointUrl::try_new(PAOS)?, 2)
    .build();
    assert!(
        matches!(result, Err(SamlError::Invalid(message)) if message.contains("duplicate AssertionConsumerService index 2"))
    );
    Ok(())
}

#[test]
fn soap_sso_is_published_alongside_post() -> TestResult {
    let soap = "https://idp.example.org/ecp";
    let post = "https://idp.example.org/post";
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.org")?,
            SsoEndpoint::post(post)?,
        )
        .soap_sso(EndpointUrl::try_new(soap)?)
        .build()?,
    );
    let metadata = IdpMetadata::from_xml(idp.metadata_xml())?;
    assert_eq!(
        metadata.single_sign_on_location(Binding::Soap).as_deref(),
        Some(soap)
    );
    assert_eq!(
        metadata.single_sign_on_location(Binding::Post).as_deref(),
        Some(post)
    );
    Ok(())
}
