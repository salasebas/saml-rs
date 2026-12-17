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

fn login_methods(
    form: &saml_rs::PostForm,
    field: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let encoded = form.value(field).ok_or("missing message")?;
    let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded)?)?;
    let doc = roxmltree::Document::parse(&xml)?;
    let algorithm = |name: &str| {
        doc.descendants()
            .find(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", name)))
            .and_then(|n| n.attribute("Algorithm"))
            .map(str::to_owned)
            .ok_or("missing algorithm")
    };
    Ok((algorithm("SignatureMethod")?, algorithm("DigestMethod")?))
}

#[test]
fn login_signing_stays_with_the_selected_peer_and_https_role() -> TestResult {
    let second_id = "https://another-idp.example.org";
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:a="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="{second_id}">
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://idp.example.org/first"/>
        </IDPSSODescriptor>
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><a:SigningMethod Algorithm="{RSA512}"/><a:DigestMethod Algorithm="{SHA384}"/></Extensions>
          <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{second_id}/second"/>
        </IDPSSODescriptor></EntityDescriptor>"#
    );
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(second_id)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let other = peer("", "")?;
    let sp = ServiceProvider::new(config()?);
    let signatures = &[SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512];
    let digests = &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha384];
    let selected = sp
        .identity_provider(&idp)
        .signing_for_role(1, signatures, digests)?;
    let first = sp
        .identity_provider(&idp)
        .signing_for_role(0, signatures, digests)?;
    let ordinary = sp.identity_provider(&other);
    let other_signing = ordinary.signing_for_role(0, signatures, &[DigestAlgorithm::Sha384])?;
    assert!(
        matches!(first.login().post(), Err(SamlError::Invalid(message)) if message.contains("signing role"))
    );
    let request = selected.login().post()?;
    let form = request.outbound.post_form()?;
    assert_eq!(form.action().as_str(), format!("{second_id}/second"));
    assert_eq!(request.pending.idp_entity_id().as_str(), second_id);
    assert_eq!(
        login_methods(form, "SAMLRequest")?,
        (RSA512.into(), SHA384.into())
    );
    for (login, digest) in [(ordinary.login(), SHA256), (other_signing.login(), SHA384)] {
        let request = login.post()?;
        assert_eq!(request.pending.idp_entity_id().as_str(), ID);
        let form = request.outbound.post_form()?;
        assert_eq!(form.action().as_str(), format!("{ID}/sso"));
        assert_eq!(
            login_methods(form, "SAMLRequest")?,
            (RSA256.into(), digest.into())
        );
    }
    Ok(())
}

#[test]
fn selecting_algorithms_does_not_enable_request_signing() -> TestResult {
    let idp = peer("", "")?;
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::DoNotSign;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example.org")?,
            AcsEndpoint::post("https://sp.example.org/acs")?,
        )
        .credentials(common::signing_credentials())
        .validation(validation)
        .build()?,
    );
    let request = sp
        .identity_provider(&idp)
        .signing_for_role(
            0,
            &[SignatureAlgorithm::RsaSha512],
            &[DigestAlgorithm::Sha384],
        )?
        .login()
        .post()?;
    let encoded = request
        .outbound
        .post_form()?
        .value("SAMLRequest")
        .ok_or("missing request")?;
    let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded)?)?;
    let doc = roxmltree::Document::parse(&xml)?;
    assert!(!doc
        .descendants()
        .any(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature"))));
    Ok(())
}

#[test]
fn response_signing_checks_the_receiving_acs_role() -> TestResult {
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:a="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="https://sp.example.org">
        <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><a:SigningMethod Algorithm="{RSA256}"/><a:DigestMethod Algorithm="{SHA256}"/></Extensions>
          <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="https://sp.example.org/artifact" index="5"/>
        </SPSSODescriptor>
        <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <Extensions><a:SigningMethod Algorithm="{RSA512}"/><a:DigestMethod Algorithm="{SHA384}"/></Extensions>
          <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.org/post" index="7"/>
        </SPSSODescriptor></EntityDescriptor>"#
    );
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.org")?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = saml_rs::IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(ID)?,
            SsoEndpoint::post("https://idp.example.org/sso")?,
        )
        .credentials(common::signing_credentials())
        .build()?,
    );
    let app = idp.service_provider(&sp);
    let bind = |role| {
        app.signing_for_role(
            role,
            &[SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512],
            &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha384],
        )
    };
    let assertion =
        || saml_rs::SsoAssertion::new(saml_rs::NameId::new("alice"), std::time::SystemTime::now());
    assert!(
        matches!(bind(0)?.initiate_login(assertion()).post(), Err(SamlError::Invalid(message)) if message.contains("signing role"))
    );
    let response = bind(1)?.initiate_login(assertion()).post()?;
    assert_eq!(
        login_methods(response.post_form()?, "SAMLResponse")?,
        (RSA512.into(), SHA384.into())
    );
    let ordinary = app.initiate_login(assertion()).post()?;
    assert_eq!(
        login_methods(ordinary.post_form()?, "SAMLResponse")?,
        (RSA256.into(), SHA256.into())
    );
    Ok(())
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
    let external = saml_rs::Credentials::rsa_sha256_signer(
        saml_rs::CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer")),
        external_signer::sign,
    );
    for (config, signature) in [
        (config()?, RSA512),
        (config_with_credentials(external)?, RSA256),
    ] {
        let signatures = &[SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512];
        let digests = &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha384];
        let provider = ServiceProvider::new(config.clone());
        let selected = provider
            .identity_provider(&idp)
            .signing_for_role(0, signatures, digests)?;
        let sp = ServiceProvider::new(config.with_peer_signing(&idp, 0, signatures, digests)?);
        for request in [
            sp.start_sso(&idp, StartSso::post())?,
            selected.login().post()?,
        ] {
            assert_eq!(
                login_methods(request.outbound.post_form()?, "SAMLRequest")?,
                (signature.into(), SHA384.into())
            );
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
