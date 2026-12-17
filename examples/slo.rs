#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor,
        InMemoryReplayCache, MetadataTrustPolicy, NameId, PrivateKeyPem, ServiceProvider,
        SloEndpoint, SpDescriptor, SsoAssertion, Status,
    };
    use std::time::{Duration, SystemTime};

    let privkey = include_str!("../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    let cert = include_str!("../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    let credentials =
        || Credentials::signing(CertificatePem::new(cert), PrivateKeyPem::new(privkey));
    let mut sp_cache = InMemoryReplayCache::new();
    let mut idp_cache = InMemoryReplayCache::new();

    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_post("https://sp.example.com/acs")
        .slo_endpoint(SloEndpoint::post("https://sp.example.com/slo")?)
        .credentials(credentials())
        .build()?;
    let idp = IdentityProvider::builder("https://idp.example.com/metadata")
        .sso_post("https://idp.example.com/sso")
        .slo_endpoint(SloEndpoint::post("https://idp.example.com/slo")?)
        .credentials(credentials())
        .build()?;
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

    let identity_provider = sp.identity_provider(&idp_descriptor);
    let service_provider = idp.service_provider(&sp_descriptor);
    let sso = identity_provider.login().post()?;
    let request = service_provider
        .receive_login(Duration::from_secs(300))
        .post(sso.outbound.post_form()?.fields().to_vec(), &mut idp_cache)?;
    let name_id = NameId::email_address("alice@example.com");
    let assertion = SsoAssertion::new(name_id.clone(), SystemTime::now());
    let response = service_provider.respond_login(&request, assertion).post()?;
    let session = identity_provider
        .finish_login(&sso.pending)
        .post(response.post_form()?.fields().to_vec(), &mut sp_cache)?;

    let stored_issuer = session.issuer().clone();
    let stored_subject = session.logout_subject().ok_or("missing NameID")?;
    println!(
        "SP  <- session indexes = {}",
        session.session_indexes().count()
    );

    if &stored_issuer != idp_descriptor.entity_id() {
        return Err("unknown session issuer".into());
    }
    let logout = identity_provider.logout_subject(&stored_subject).post()?;
    println!(
        "SP  -> LogoutRequest id = {}",
        logout.pending.request_id().as_str()
    );

    let logout_request = service_provider
        .receive_logout(
            idp.validation_with_cache(&mut idp_cache)
                .with_logout_request_fallback_max_age(Duration::from_secs(300)),
        )
        .post(logout.outbound.post_form()?.fields().to_vec())?;
    let issued_index = response.session_index().ok_or("missing session index")?;
    let message = logout_request.message();
    if message.name_id() != Some(&name_id)
        || message.session_indexes() != std::slice::from_ref(issued_index)
    {
        return Err("logout does not match the issued session".into());
    }
    let logout_response = service_provider
        .respond_logout(&logout_request, &Status::success())
        .post()?;
    let completed = identity_provider
        .finish_logout(
            &logout.pending,
            sp.validation_with_cache(&mut sp_cache)
                .with_replay_retention(Duration::from_secs(600)),
        )
        .post(logout_response.post_form()?.fields().to_vec())?;
    println!(
        "SP  <- LogoutResponse status = {}",
        completed.status().top_level().as_uri()
    );
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature (`crypto-bergshamra` is on by default).");
}
