#![cfg(all(crypto, not(feature = "crypto-fips")))]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::namespace;
use saml_rs::{
    Attribute, AttributeValue, Attributes, CertificatePem, Credentials, EntityId, IdentityProvider,
    Inbound, MetadataTrustPolicy, NameId, PrivateKeyPem, ReplayPolicy, RespondSlo,
    SamlValidationContext, ServiceProvider, SpDescriptor, SsoAssertion, Status, X509Credential,
};

#[test]
#[ignore = "build the Spring Security image as described in interop/spring/README.md"]
fn spring_authenticates_encrypted_assertion_and_completes_redirect_logout(
) -> Result<(), Box<dyn std::error::Error>> {
    let key = X509Credential::new(
        CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer")),
        PrivateKeyPem::new(include_str!(
            "fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
        )),
    );
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_post("https://sp.example.com/acs")
        .slo_redirect("https://sp.example.com/logout/saml2/slo")
        .credentials(
            Credentials::default()
                .with_signing_credential(key.clone())
                .with_decryption_credential(key),
        )
        .build()?;
    let descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdentityProvider::builder("https://idp.example.com/metadata")
        .sso_post("https://idp.example.com/sso")
        .slo_redirect("https://idp.example.com/slo")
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
        .arg("saml-rs-spring:7.2.0-slo")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = peer.stdin.take().ok_or("missing stdin")?;
    writeln!(input, "{}", field.value())?;
    let mut output = BufReader::new(peer.stdout.take().ok_or("missing stdout")?);
    let mut query = String::new();
    output.read_line(&mut query)?;
    let received = idp.receive_slo(
        &descriptor,
        Inbound::redirect(query.trim_end()),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    )?;
    assert_eq!(received.message().name_id(), Some(&NameId::new("alice")));
    assert_eq!(
        received.message().session_indexes(),
        &[response
            .session_index()
            .ok_or("missing session index")?
            .clone()]
    );
    let reply = idp.respond_slo(
        &descriptor,
        &received,
        &Status::success(),
        RespondSlo::redirect(),
    )?;
    writeln!(input, "{}", reply.redirect_url()?)?;
    drop(input);
    assert!(peer.wait()?.success());
    Ok(())
}
