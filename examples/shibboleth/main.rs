#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        Attribute, AttributeNameFormat, AttributeValue, Attributes, CertificatePem, Credentials,
        EntityId, IdentityProvider, MetadataTrustPolicy, NameId, PrivateKeyPem, ServiceProvider,
        SpDescriptor, SsoAssertion,
    };
    use std::time::SystemTime;

    let output = std::path::PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("provide a new output directory")?,
    );
    std::fs::create_dir(&output)?;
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
    std::fs::write(output.join("idp.xml"), idp.metadata_xml())?;
    for (site, stored) in [("a", "Xq7Ac92p"), ("b", "Yt4Bj83s")] {
        let entity = format!("https://{site}.example.org/shibboleth");
        let sp = ServiceProvider::builder(entity.clone())
            .acs_post("http://localhost/Shibboleth.sso/SAML2/POST")
            .build()?;
        let descriptor = SpDescriptor::from_metadata_xml(
            EntityId::try_new(entity.clone())?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let subject = NameId::persistent(stored)?
            .with_name_qualifier("https://idp.example.com/metadata")
            .with_sp_name_qualifier(entity.clone());
        let mut cases = vec![("subject", SsoAssertion::new(subject, SystemTime::now()))];
        if site == "a" {
            let previous_creator = NameId::persistent(stored)?
                .with_name_qualifier("https://original.example.org/idp")
                .with_sp_name_qualifier(entity.clone());
            cases.push((
                "previous-creator",
                SsoAssertion::new(previous_creator, SystemTime::now()),
            ));
            let targeted = NameId::persistent("Vn9Kp62m")?
                .with_name_qualifier("https://idp.example.com/metadata")
                .with_sp_name_qualifier(entity);
            let attribute = Attribute::new(
                "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
                [AttributeValue::from(targeted)],
            )
            .with_name_format(AttributeNameFormat::Uri);
            cases.push((
                "attribute",
                SsoAssertion::new(NameId::new("alice"), SystemTime::now())
                    .attributes(Attributes::new([attribute])),
            ));
        }
        for (source, assertion) in cases {
            let response = idp
                .service_provider(&descriptor)
                .initiate_login(assertion)
                .post()?;
            let encoded = response
                .post_form()?
                .value("SAMLResponse")
                .ok_or("missing SAMLResponse")?;
            std::fs::write(output.join(format!("{site}-{source}")), encoded)?;
        }
    }
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature to sign the response.");
}
