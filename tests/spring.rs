#![cfg(all(crypto, not(feature = "crypto-fips")))]

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::namespace;
use saml_rs::{
    Attribute, AttributeValue, Attributes, CertificatePem, Credentials, EntityId, IdentityProvider,
    MetadataTrustPolicy, NameId, PrivateKeyPem, ServiceProvider, SpDescriptor, SsoAssertion,
    X509Credential,
};

#[test]
#[ignore = "build the Spring Security image as described in interop/spring/README.md"]
fn spring_authenticates_signed_response_with_encrypted_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_post("https://sp.example.com/acs")
        .credentials(
            Credentials::default().with_decryption_credential(X509Credential::new(
                CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer")),
                PrivateKeyPem::new(include_str!(
                    "fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
                )),
            )),
        )
        .build()?;
    let descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdentityProvider::builder("https://idp.example.com/metadata")
        .sso_post("https://idp.example.com/sso")
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?;
    let assertion =
        SsoAssertion::new(NameId::new("alice"), SystemTime::now()).attributes(Attributes::new([
            Attribute::new("mail", [AttributeValue::new("alice@example.com")]),
            Attribute::new(
                "role",
                [AttributeValue::new("reader"), AttributeValue::new("editor")],
            ),
        ]));
    let response = idp
        .service_provider(&descriptor)
        .initiate_login(assertion)
        .require_encrypted_assertion()
        .post()?;
    let field = response
        .post_form()?
        .fields()
        .iter()
        .find(|field| field.name() == "SAMLResponse")
        .ok_or("missing SAMLResponse")?;
    let xml = String::from_utf8(STANDARD.decode(field.value())?)?;
    let document = roxmltree::Document::parse(&xml)?;
    let root = document.root_element();
    assert!(root
        .children()
        .any(|node| node.has_tag_name((namespace::DSIG, "Signature"))));
    assert!(root
        .children()
        .any(|node| node.has_tag_name((namespace::ASSERTION, "EncryptedAssertion"))));
    assert!(!root
        .children()
        .any(|node| node.has_tag_name((namespace::ASSERTION, "Assertion"))));

    let keys = std::env::current_dir()?.join("tests/fixtures/key");
    let mut peer = Command::new("docker")
        .args(["run", "--rm", "-i", "--network=none", "-v"])
        .arg(format!("{}/sp:/keys/sp:ro", keys.display()))
        .arg("-v")
        .arg(format!(
            "{}/idp/cert.cer:/keys/idp/cert.cer:ro",
            keys.display()
        ))
        .arg("saml-rs-spring:7.2.0")
        .stdin(Stdio::piped())
        .spawn()?;
    peer.stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(xml.as_bytes())?;
    assert!(peer.wait()?.success());
    Ok(())
}
