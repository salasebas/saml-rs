#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        CertificatePem, Credentials, EntityId, IdentityProvider, IdpConfig, IdpDescriptor,
        MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem, RelayState, ServiceProvider,
        SpDescriptor, SsoAssertion, SsoEndpoint, X509Credential,
    };
    use std::time::{Duration, SystemTime};

    let privkey = include_str!("../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    let cert = include_str!("../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    let credentials = || {
        Credentials::default().with_signing_credential(X509Credential::new(
            CertificatePem::new(cert),
            PrivateKeyPem::new(privkey),
        ))
    };
    let mut replay_cache = saml_rs::InMemoryReplayCache::new();
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs("https://sp.example.com/acs")
        .credentials(credentials())
        .build()?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.com/metadata")?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .credentials(credentials())
        .build()?,
    );

    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;

    let relay_state = RelayState::try_new("demo-state")?;
    let provider = sp.provider(&idp_descriptor);
    let app = idp.service_provider(&sp_descriptor);
    let started = provider.login().relay_state(relay_state).post()?;
    println!(
        "SP  -> AuthnRequest id = {}",
        started.pending.request_id().as_str()
    );

    let request = app.receive_login(Duration::from_secs(300)).post(
        started.outbound.post_form()?.fields().to_vec(),
        &mut replay_cache,
    )?;
    println!(
        "IdP <- request issuer  = {}",
        request.message().issuer().as_str()
    );

    let assertion = SsoAssertion::new(
        NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
        SystemTime::now(),
    );
    let response = app.respond_login(&request, assertion).post()?;

    let session = provider
        .finish_login(&started.pending)
        .post(response.post_form()?.fields().to_vec(), &mut replay_cache)?;
    println!(
        "SP  <- authenticated   = {}",
        session.name_id().ok_or("missing NameID")?.value()
    );
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature (`crypto-bergshamra` is on by default).");
}
