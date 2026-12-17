#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        Attribute, AttributeNameFormat, AttributeValue, Attributes, CertificatePem, Credentials,
        EntityId, IdentityProvider, MetadataTrustPolicy, NameId, PrivateKeyPem, RespondSso,
        ServiceProvider, SpDescriptor, SsoAssertion,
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
            Attribute::new("role", [AttributeValue::new("auditor")])
                .with_name_format(AttributeNameFormat::Basic),
            Attribute::new("role", [AttributeValue::new("viewer")])
                .with_name_format(AttributeNameFormat::Unspecified),
        ]));
    let response = idp.initiate_sso(&descriptor, assertion, RespondSso::post())?;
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
