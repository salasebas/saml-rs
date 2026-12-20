#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        AttributeNameFormat, Attributes, CertificatePem, Credentials, EntityId, IdentityProvider,
        MetadataTrustPolicy, NameId, PrivateKeyPem, ServiceProvider, SpDescriptor, SsoAssertion,
    };
    use std::time::SystemTime;

    let credentials = Credentials::signing(
        CertificatePem::new(include_str!(
            "../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
        )),
        PrivateKeyPem::new(include_str!(
            "../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
        )),
    );
    let idp = IdentityProvider::builder("https://idp.example.com/metadata")
        .sso_post("https://idp.example.com/sso")
        .credentials(credentials)
        .build()?;
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_post("https://sp.example.com/acs")
        .build()?;
    let descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let assertion =
        SsoAssertion::new(NameId::new("alice"), SystemTime::now()).attributes(Attributes::new([
            AttributeNameFormat::Basic.text("role", ["auditor"]),
            AttributeNameFormat::Unspecified.text("role", ["viewer"]),
        ]));
    let response = idp
        .service_provider(&descriptor)
        .initiate_login(assertion)
        .post()?;
    let encoded = response
        .post_form()?
        .value("SAMLResponse")
        .ok_or("missing SAMLResponse")?;
    println!("{encoded}");
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature to sign the response.");
}
