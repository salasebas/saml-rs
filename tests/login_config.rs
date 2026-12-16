#[cfg(crypto)]
mod common;

use saml_rs::{SamlError, ServiceProvider};

const SP: &str = "https://sp.example.com/metadata";

#[test]
fn service_provider_requires_an_assertion_consumer() {
    assert!(matches!(
        ServiceProvider::builder(SP).build(),
        Err(SamlError::Invalid(_))
    ));
}

#[cfg(crypto)]
#[test]
fn service_provider_publishes_post_acs_redirect_logout_and_signing_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::{Binding, CertUse};
    use saml_rs::metadata::SpMetadata;

    let acs = "https://sp.example.com/acs";
    let slo = "https://sp.example.com/logout";
    let sp = ServiceProvider::builder(SP)
        .acs(acs)
        .slo(slo)
        .credentials(common::signing_credentials())
        .build()?;
    let metadata = SpMetadata::from_xml(sp.metadata_xml())?;
    assert_eq!(
        metadata
            .assertion_consumer_location(Binding::Post)
            .as_deref(),
        Some(acs)
    );
    let role = metadata.as_metadata();
    assert_eq!(
        role.single_logout_location(Binding::Redirect).as_deref(),
        Some(slo)
    );
    assert_eq!(role.x509_certificates(CertUse::Signing).len(), 1);
    Ok(())
}
