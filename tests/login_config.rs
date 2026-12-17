#[cfg(crypto)]
mod common;

use saml_rs::{IdentityProvider, SamlError, ServiceProvider};

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";

#[test]
fn service_provider_requires_an_assertion_consumer() {
    assert!(matches!(
        ServiceProvider::builder(SP).build(),
        Err(SamlError::Invalid(_))
    ));
}

#[cfg(not(crypto))]
#[test]
fn service_provider_requires_crypto_for_its_default_response_policy() {
    assert!(matches!(
        ServiceProvider::builder(SP).acs_post("https://sp.example.com/acs").build(),
        Err(SamlError::Unsupported(message)) if message.contains("crypto provider")
    ));
}

#[test]
fn identity_provider_requires_a_single_sign_on_endpoint() {
    assert!(matches!(
        IdentityProvider::builder(IDP).build(),
        Err(SamlError::Invalid(_))
    ));
}

#[test]
fn identity_provider_keeps_the_first_post_endpoint_without_credentials(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::Binding;
    use saml_rs::metadata::IdpMetadata;

    let first = "https://idp.example.com/sso";
    let idp = IdentityProvider::builder(IDP)
        .sso_post(first)
        .sso_post("https://idp.example.com/other")
        .build()?;
    let metadata = IdpMetadata::from_xml(idp.metadata_xml())?;
    assert_eq!(
        metadata.single_sign_on_location(Binding::Post).as_deref(),
        Some(first)
    );
    Ok(())
}

#[cfg(crypto)]
#[test]
fn identity_provider_publishes_both_bindings_logout_and_signing_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::{Binding, CertUse};
    use saml_rs::metadata::IdpMetadata;
    use saml_rs::SloEndpoint;

    let post = "https://idp.example.com/post";
    let redirect = "https://idp.example.com/redirect";
    let slo = "https://idp.example.com/logout";
    let post_logout = "https://idp.example.com/logout/post";
    let config = IdentityProvider::builder(IDP)
        .sso_redirect(redirect)
        .sso_post(post)
        .slo_redirect(slo)
        .credentials(common::signing_credentials())
        .into_config_builder()?
        .slo_endpoint(SloEndpoint::post(post_logout)?)
        .build()?;
    let idp = IdentityProvider::new(config);
    let metadata = IdpMetadata::from_xml(idp.metadata_xml())?;
    assert_eq!(
        metadata
            .single_sign_on_location(Binding::Redirect)
            .as_deref(),
        Some(redirect)
    );
    assert_eq!(
        metadata.single_sign_on_location(Binding::Post).as_deref(),
        Some(post)
    );
    let role = metadata.as_metadata();
    assert_eq!(
        role.single_logout_location(Binding::Post).as_deref(),
        Some(post_logout)
    );
    assert_eq!(
        role.single_logout_location(Binding::Redirect).as_deref(),
        Some(slo)
    );
    assert_eq!(role.x509_certificates(CertUse::Signing).len(), 1);
    Ok(())
}

#[cfg(crypto)]
#[test]
fn signed_sp_import_rejects_unsigned_metadata() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{CertificatePem, SpDescriptor};

    let cert = CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer"));
    let sp = ServiceProvider::builder(SP)
        .acs_post("https://sp.example.com/acs")
        .build()?;
    assert!(matches!(
        SpDescriptor::from_signed_metadata(SP, sp.metadata_xml(), &[cert]),
        Err(SamlError::SignatureMissing)
    ));
    Ok(())
}

#[cfg(crypto)]
#[test]
fn service_provider_publishes_post_acs_redirect_logout_and_signing_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::{Binding, CertUse};
    use saml_rs::metadata::SpMetadata;
    use saml_rs::SloEndpoint;

    let acs = "https://sp.example.com/acs";
    let slo = "https://sp.example.com/logout";
    let post_logout = "https://sp.example.com/logout/post";
    let config = ServiceProvider::builder(SP)
        .acs_post(acs)
        .slo_redirect(slo)
        .credentials(common::signing_credentials())
        .into_config_builder()?
        .slo_endpoint(SloEndpoint::post(post_logout)?)
        .build()?;
    let sp = ServiceProvider::new(config);
    let metadata = SpMetadata::from_xml(sp.metadata_xml())?;
    assert_eq!(
        metadata
            .assertion_consumer_location(Binding::Post)
            .as_deref(),
        Some(acs)
    );
    let role = metadata.as_metadata();
    assert_eq!(
        role.single_logout_location(Binding::Post).as_deref(),
        Some(post_logout)
    );
    assert_eq!(
        role.single_logout_location(Binding::Redirect).as_deref(),
        Some(slo)
    );
    assert_eq!(role.x509_certificates(CertUse::Signing).len(), 1);
    Ok(())
}

#[cfg(crypto)]
#[test]
fn publisher_signature_authenticates_both_roles_endpoints() -> Result<(), Box<dyn std::error::Error>>
{
    use saml_rs::{
        CertificatePem, EndpointUrl, IdpDescriptor, PrivateKeyPem, SpDescriptor, SsoRequestBinding,
        SsoResponseBinding, X509Credential,
    };

    let pins = [CertificatePem::new(include_str!(
        "fixtures/key/idp/cert.cer"
    ))];
    let publisher = X509Credential::new(
        pins[0].clone(),
        PrivateKeyPem::new(include_str!(
            "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let acs = "https://sp.example.com/acs";
    let sso = "https://idp.example.com/sso";
    let sp = ServiceProvider::builder(SP)
        .acs_post(acs)
        .credentials(common::signing_credentials())
        .build()?;
    let idp = IdentityProvider::builder(IDP).sso_post(sso).build()?;
    let sp_xml = sp.signed_metadata_xml(&publisher)?;
    let idp_xml = idp.signed_metadata_xml(&publisher)?;
    let peer = SpDescriptor::from_signed_metadata(SP, &sp_xml, &pins)?;
    assert_eq!(
        peer.assertion_consumer_location(SsoResponseBinding::Post)?,
        Some(EndpointUrl::try_new(acs)?)
    );
    let peer = IdpDescriptor::from_signed_metadata(IDP, &idp_xml, &pins)?;
    assert_eq!(
        peer.single_sign_on_location(SsoRequestBinding::Post)?,
        Some(EndpointUrl::try_new(sso)?)
    );
    assert!(matches!(
        IdpDescriptor::from_signed_metadata(
            IDP,
            &idp_xml.replace(sso, "https://other.example.com/sso"),
            &pins
        ),
        Err(SamlError::SignatureVerification { .. })
    ));
    assert!(matches!(
        SpDescriptor::from_signed_metadata(SP, sp.metadata_xml(), &pins),
        Err(SamlError::SignatureMissing)
    ));
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn metadata_signing_rejects_short_rsa_keys_even_with_legacy_algorithms(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{CertificatePem, PrivateKeyPem, X509Credential};
    let publisher = X509Credential::new(
        CertificatePem::new(include_str!("fixtures/key/rsa1024/cert.pem")),
        PrivateKeyPem::new(include_str!("fixtures/key/rsa1024/privkey.pkcs8.pem")),
    );
    let idp = IdentityProvider::builder(IDP)
        .sso_post("https://idp.example.com/sso")
        .build()?;
    assert!(matches!(idp.signed_metadata_xml(&publisher),
        Err(SamlError::Crypto { message, .. }) if message.contains("1024-bit RSA key")));
    Ok(())
}
