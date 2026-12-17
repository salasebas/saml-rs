#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use saml_rs::{
        AcsEndpoint, ArtifactDelivery, ArtifactRelease, ArtifactResolutionService, CertificatePem,
        Credentials, EndpointUrl, EntityId, IdentityProvider, IdpConfig, IssuedArtifacts,
        MessageConfidentiality, MessageIntegrity, MetadataTrustPolicy, NameId, PartyAuthentication,
        PrivateKeyPem, RelayState, ServiceProvider, SoapChannel, SpConfig, SpDescriptor,
        SsoAssertion, SsoEndpoint,
    };
    use std::{
        io,
        time::{Duration, SystemTime},
    };

    let endpoint = EndpointUrl::try_new("http://127.0.0.1:8080/resolve")?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.org")?,
            SsoEndpoint::redirect("https://idp.example.org/sso")?,
        )
        .artifact_resolution_service(ArtifactResolutionService::new(0, endpoint.clone()))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let entity = EntityId::try_new("https://sp.example.org")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            entity.clone(),
            AcsEndpoint::artifact("https://sp.example.org/acs")?,
        )
        .credentials(Credentials::default().with_additional_signing_certificate(
            CertificatePem::new(include_str!(
                "../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
            )),
        ))
        .build()?,
    );
    let descriptor = SpDescriptor::from_metadata_xml(
        entity,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
    let login = idp
        .service_provider(&descriptor)
        .initiate_login(SsoAssertion::new(NameId::new("alice"), SystemTime::now()))
        .relay_state(RelayState::try_new(
            "https://sp.example.org/return?a=+&b=%25",
        )?)
        .artifact(ArtifactDelivery::redirect(0), &mut issued)?;
    println!("{}", login.redirect_url()?);

    let mut request = String::new();
    io::stdin().read_line(&mut request)?;
    let channel = SoapChannel::new(
        PartyAuthentication::Unattested,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    );
    let answer = idp.answer_artifact_resolve(
        &descriptor,
        &String::from_utf8(STANDARD.decode(request.trim())?)?,
        &endpoint,
        &mut issued,
        channel,
    )?;
    assert_eq!(answer.release(), ArtifactRelease::Returned);
    println!("{}", STANDARD.encode(answer.response().envelope()));
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature to sign the response.");
}
