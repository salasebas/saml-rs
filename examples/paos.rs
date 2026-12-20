//! Run with `cargo run --example paos` or use requests-ecp via `uv run interop/paos.py`.
//! Both runs use local metadata, test keys and a simulated user login.

#[cfg(crypto)]
#[path = "paos/client.rs"]
mod client;

#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        AcsEndpoint, CertificatePem, Credentials, EndpointUrl, EntityId, IdentityProvider,
        IdpConfig, IdpDescriptor, InMemoryReplayCache, MetadataTrustPolicy, NameId, PrivateKeyPem,
        RelayState, RequestAgePolicy, SamlValidationContext, ServiceProvider, SpConfig,
        SpDescriptor, SsoAssertion, SsoEndpoint, StartPaosSso,
    };
    use std::time::{Duration, SystemTime};

    let sp_id = EntityId::try_new("https://sp.example.com/metadata")?;
    let idp_id = EntityId::try_new("https://idp.example.com/metadata")?;
    let port = client::negotiate()?;
    let (soap, consumer) = match port {
        Some(port) => (
            format!("http://127.0.0.1:{port}/soap"),
            format!("http://127.0.0.1:{port}/paos"),
        ),
        None => (
            "https://idp.example.com/soap".into(),
            "https://sp.example.com/paos".into(),
        ),
    };
    let soap = EndpointUrl::try_new(soap)?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            sp_id.clone(),
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .paos_acs(EndpointUrl::try_new(consumer)?, 1)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
            )),
            PrivateKeyPem::new(include_str!(
                "../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            idp_id.clone(),
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .soap_sso(soap.clone())
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?,
    );
    let sp_descriptor =
        SpDescriptor::from_metadata_xml(sp_id, sp.metadata_xml(), MetadataTrustPolicy::Unverified)?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        idp_id,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let provider = sp.identity_provider(&idp_descriptor);
    let app = idp.service_provider(&sp_descriptor);
    let started = provider.start_paos_login(
        StartPaosSso::new(soap.clone()).relay_state(RelayState::try_new("demo&state")?),
    )?;
    let (client, forwarded) = client::begin(&started.http_response, port.is_some())?;

    let mut idp_cache = InMemoryReplayCache::new();
    let request = app.receive_paos_login(
        &forwarded,
        &soap,
        SamlValidationContext::with_cache(SystemTime::now(), &mut idp_cache)
            .with_authn_request_age(RequestAgePolicy::Bounded {
                max_age: Duration::from_secs(5 * 60),
            })
            .with_replay_retention(Duration::from_secs(16 * 60)),
    )?;
    let assertion = SsoAssertion::new(
        NameId::email_address("alice@example.com"),
        SystemTime::now(),
    );
    let response = app.respond_paos_login(&request, assertion)?;
    let returned = client.finish(&response)?;

    let mut sp_cache = InMemoryReplayCache::new();
    let session = provider.finish_paos_login(
        &started.pending,
        &returned,
        SamlValidationContext::with_cache(SystemTime::now(), &mut sp_cache),
    )?;
    println!(
        "Authenticated {}",
        session.name_id_value().ok_or("missing NameID")?
    );
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature (`crypto-bergshamra` is on by default).");
}
