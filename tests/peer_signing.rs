#![cfg(crypto)]

mod common;
#[path = "common/external_signer.rs"]
mod external_signer;

use base64::Engine;
use saml_rs::{
    AcsEndpoint, AuthnRequestSigningPolicy, DigestAlgorithm, EntityId, IdpConfig, IdpDescriptor,
    MetadataTrustPolicy, SamlError, ServiceProvider, SignatureAlgorithm, SpConfig, SpDescriptor,
    SpValidationPolicy, SsoEndpoint, StartSso,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const ID: &str = "https://idp.example.org";
const RSA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

fn peer(entity: &str, role: &str) -> Result<IdpDescriptor, SamlError> {
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:a="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="{ID}">
    <Extensions>{entity}</Extensions>
    <IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <Extensions>{role}</Extensions>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{ID}/sso"/>
    </IDPSSODescriptor></EntityDescriptor>"#
    );
    IdpDescriptor::from_metadata_xml(
        EntityId::try_new(ID)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )
}

fn config() -> Result<SpConfig, SamlError> {
    config_with_credentials(common::signing_credentials())
}

fn config_with_credentials(credentials: saml_rs::Credentials) -> Result<SpConfig, SamlError> {
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    SpConfig::builder(
        EntityId::try_new("https://sp.example.org")?,
        AcsEndpoint::post("https://sp.example.org/acs")?,
    )
    .credentials(credentials)
    .validation(validation)
    .build()
}

#[test]
fn signs_with_role_method_and_independent_entity_digest() -> TestResult {
    let idp = peer(
        &format!(
            r#"<a:SigningMethod Algorithm="{RSA256}"/><a:DigestMethod Algorithm="{SHA384}"/><a:DigestMethod Algorithm="{SHA256}"/>"#
        ),
        &format!(
            r#"<a:SigningMethod Algorithm="{RSA256}" MinKeySize="2057"/>
        <a:SigningMethod Algorithm="{RSA256}" MaxKeySize="2055"/>
        <a:SigningMethod Algorithm="{RSA512}" MinKeySize="2056" MaxKeySize="2056"/>
        <a:SigningMethod Algorithm="{RSA256}"/>"#
        ),
    )?;
    let external = saml_rs::Credentials::default().with_rsa_sha256_signer(
        saml_rs::CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer")),
        external_signer::sign,
    );
    for (config, signature) in [
        (config()?, RSA512),
        (config_with_credentials(external)?, RSA256),
    ] {
        let sp = ServiceProvider::new(config.with_peer_signing(
            &idp,
            0,
            &[SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512],
            &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha384],
        )?);
        let request = sp.start_sso(&idp, StartSso::post())?;
        let encoded = request
            .outbound
            .post_form()?
            .value("SAMLRequest")
            .ok_or("missing request")?;
        let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded)?)?;
        let doc = roxmltree::Document::parse(&xml)?;
        for (name, expected) in [("SignatureMethod", signature), ("DigestMethod", SHA384)] {
            let method = doc
                .descendants()
                .find(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", name)))
                .ok_or("missing method")?;
            assert_eq!(method.attribute("Algorithm"), Some(expected));
        }
    }
    Ok(())
}

#[test]
fn absent_methods_use_local_order_for_idp_signing() -> TestResult {
    let sp = ServiceProvider::new(config()?);
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.org")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdpConfig::builder(
        EntityId::try_new(ID)?,
        SsoEndpoint::post("https://idp.example.org/sso")?,
    )
    .credentials(common::signing_credentials())
    .build()?
    .with_peer_signing(
        &peer,
        0,
        &[SignatureAlgorithm::RsaSha384, SignatureAlgorithm::RsaSha256],
        &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha384],
    )?;
    assert_eq!(idp.algorithms().signature, SignatureAlgorithm::RsaSha384);
    let response = saml_rs::IdentityProvider::new(idp).initiate_sso(
        &peer,
        saml_rs::SsoAssertion::new(saml_rs::NameId::new("alice"), std::time::SystemTime::now()),
        saml_rs::RespondSso::post(),
    )?;
    let encoded = response
        .post_form()?
        .value("SAMLResponse")
        .ok_or("missing response")?;
    let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded)?)?;
    let doc = roxmltree::Document::parse(&xml)?;
    let digest = doc
        .descendants()
        .find(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestMethod")))
        .ok_or("missing digest")?;
    assert_eq!(digest.attribute("Algorithm"), Some(SHA256));
    Ok(())
}

#[test]
fn incompatible_role_methods_never_fall_back_to_entity_or_local_defaults() -> TestResult {
    let entity =
        format!(r#"<a:SigningMethod Algorithm="{RSA256}"/><a:DigestMethod Algorithm="{SHA256}"/>"#);
    let sp = config()?;
    for role in [
        format!(r#"<a:SigningMethod Algorithm="{RSA512}"/>"#),
        format!(r#"<a:SigningMethod Algorithm="{RSA256}" MinKeySize="3072"/>"#),
        format!(r#"<a:DigestMethod Algorithm="{SHA384}"/>"#),
    ] {
        let idp = peer(&entity, &role)?;
        assert!(
            matches!(
                sp.clone().with_peer_signing(
                    &idp,
                    0,
                    &[SignatureAlgorithm::RsaSha256],
                    &[DigestAlgorithm::Sha256]
                ),
                Err(SamlError::Unsupported(_))
            ),
            "{role}"
        );
    }
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn omitted_peer_limits_cannot_authorize_a_short_rsa_key() -> TestResult {
    use saml_rs::{CertificatePem, Credentials, PrivateKeyPem, X509Credential};
    let key = X509Credential::new(
        CertificatePem::new(include_str!("fixtures/key/rsa1024/cert.pem")),
        PrivateKeyPem::new(include_str!("fixtures/key/rsa1024/privkey.pkcs8.pem")),
    );
    let sp = SpConfig::builder(
        EntityId::try_new("https://sp.example.org")?,
        AcsEndpoint::post("https://sp.example.org/acs")?,
    )
    .credentials(Credentials::default().with_signing_credential(key))
    .build()?;
    let idp = peer(
        &format!(r#"<a:DigestMethod Algorithm="{SHA256}"/>"#),
        &format!(r#"<a:SigningMethod Algorithm="{RSA256}"/>"#),
    )?;
    assert!(
        matches!(sp.with_peer_signing(&idp,0,&[SignatureAlgorithm::RsaSha256], &[DigestAlgorithm::Sha256]), Err(SamlError::Crypto { message, .. }) if message.contains("1024-bit RSA key"))
    );
    Ok(())
}

#[test]
fn conditional_signing_uses_the_selected_rsa_key_instead_of_a_missing_hmac_secret() -> TestResult {
    let idp = peer(
        &format!(r#"<a:DigestMethod Algorithm="{SHA256}"/>"#),
        &format!(r#"<a:SigningMethod Algorithm="{RSA256}"/>"#),
    )?;
    let mut policy = saml_rs::AlgorithmPolicy::default();
    policy.signature = SignatureAlgorithm::HmacSha1;
    let sp = SpConfig::builder(
        EntityId::try_new("https://sp.example.org")?,
        AcsEndpoint::post("https://sp.example.org/acs")?,
    )
    .credentials(common::signing_credentials())
    .algorithms(policy)
    .build()?
    .with_peer_signing(
        &idp,
        0,
        &[SignatureAlgorithm::RsaSha256],
        &[DigestAlgorithm::Sha256],
    )?;
    let request = ServiceProvider::new(sp).start_sso(&idp, StartSso::post())?;
    let encoded = request
        .outbound
        .post_form()?
        .value("SAMLRequest")
        .ok_or("missing request")?;
    let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded)?)?;
    let doc = roxmltree::Document::parse(&xml)?;
    assert!(doc.descendants().any(|n| n
        .has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignatureMethod"))
        && n.attribute("Algorithm") == Some(RSA256)));
    Ok(())
}
