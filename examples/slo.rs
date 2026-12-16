#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        AcsEndpoint, CertificatePem, Credentials, EntityId, IdentityProvider, IdpConfig,
        IdpDescriptor, Inbound, MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem,
        ReplayPolicy, SamlValidationContext, ServiceProvider, SloEndpoint, SpConfig, SpDescriptor,
        SsoAssertion, SsoEndpoint, Status, X509Credential,
    };
    use std::time::SystemTime;

    let privkey = include_str!("../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    let cert = include_str!("../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    let credentials = || {
        Credentials::default().with_signing_credential(X509Credential::new(
            CertificatePem::new(cert),
            PrivateKeyPem::new(privkey),
        ))
    };
    let mut replay_cache = saml_rs::InMemoryReplayCache::new();
    let validation = || SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache);

    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .slo_endpoint(SloEndpoint::post("https://sp.example.com/slo")?)
        .credentials(credentials())
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.com/metadata")?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .slo_endpoint(SloEndpoint::post("https://idp.example.com/slo")?)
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

    let login_provider = sp.provider(&idp_descriptor);
    let service_provider = idp.service_provider(&sp_descriptor);
    let sso = login_provider.login().post()?;
    let request = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(sso.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let assertion = SsoAssertion::new(
        NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
        SystemTime::now(),
    );
    let response = service_provider.respond_login(&request, assertion).post()?;
    let session = login_provider
        .finish_login(&sso.pending)
        .post(response.post_form()?.fields().to_vec(), &mut replay_cache)?;

    let logout = login_provider.logout(&session).post()?;
    println!(
        "SP  -> LogoutRequest id = {}",
        logout.pending.request_id().as_str()
    );

    let logout_request = service_provider
        .receive_logout(validation())
        .post(logout.outbound.post_form()?.fields().to_vec())?;
    let logout_response = service_provider
        .respond_logout(&logout_request, &Status::success())
        .post()?;
    let completed = login_provider
        .finish_logout(&logout.pending, validation())
        .post(logout_response.post_form()?.fields().to_vec())?;
    println!(
        "SP  <- LogoutResponse status = {}",
        completed.response().status().top_level().as_uri()
    );
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature (`crypto-bergshamra` is on by default).");
}
