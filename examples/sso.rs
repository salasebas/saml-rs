#[cfg(crypto)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        AcsEndpoint, EndpointUrl, IdpDescriptor, RelayState, ServiceProvider, SsoResponseBinding,
    };
    use saml_rs::{CertificatePem, Credentials, EntityId, MetadataTrustPolicy, PrivateKeyPem};
    use saml_rs::{IdentityProvider, SpDescriptor, SsoOutcome};
    use std::time::{Duration, SystemTime};

    let deny = match std::env::args().nth(1).as_deref() {
        None => false,
        Some("--deny") => true,
        Some(_) => return Err("usage: sso [--deny]".into()),
    };
    let acs = EndpointUrl::try_new("https://sp.example.com/acs")?;
    let credentials = || {
        let cert = CertificatePem::new(include_str!(
            "../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
        ));
        let key = PrivateKeyPem::new(include_str!(
            "../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
        ));
        Credentials::signing(cert, key)
    };
    let mut replay_cache = saml_rs::InMemoryReplayCache::new();
    let sp = ServiceProvider::builder("https://sp.example.com/metadata")
        .acs_endpoint(AcsEndpoint::new(SsoResponseBinding::Post, acs.clone()))
        .credentials(credentials())
        .build()?;
    let idp = IdentityProvider::builder("https://idp.example.com/metadata")
        .sso_post("https://idp.example.com/sso")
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

    let relay_state = RelayState::try_new("demo-state")?;
    let provider = sp.identity_provider(&idp_descriptor);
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

    let response = if deny {
        app.respond_login(&request, SsoOutcome::request_denied())
            .post()?
    } else {
        use saml_rs::{Attributes, NameId, SsoAssertion};
        let basic = AttributeNameFormat::Basic;
        let assertion = SsoAssertion::new(
            NameId::email_address("alice@example.com"),
            SystemTime::now(),
        )
        .attributes(Attributes::new([
            basic.text("mail", ["alice.work@example.com"]),
            basic.text("role", ["reader", "editor"]),
        ]));
        app.respond_login(&request, assertion).post()?
    };

    let result = provider
        .finish_login(&started.pending)
        .recipient_endpoint(acs)
        .post(response.post_form()?.fields().to_vec(), &mut replay_cache);
    let session = match result {
        Ok(session) => session,
        Err(error) => {
            use saml_rs::Status;
            let denied = Status::responder().with_request_denied();
            if error.status() == Some(&denied) {
                println!("SP  <- login denied    = RequestDenied");
                return Ok(());
            }
            return Err(error.into());
        }
    };
    use saml_rs::AttributeNameFormat;
    let fields = session.attributes().in_format(&AttributeNameFormat::Basic);
    let mail = fields.require_text("mail")?;
    if mail.is_empty() {
        return Err("empty mail attribute".into());
    }
    println!(
        "SP  <- authenticated   = {}",
        session.name_id_value().ok_or("missing NameID")?
    );
    println!("SP  <- mail            = {mail}");
    if let Some(roles) = fields.text_values("role")? {
        println!("SP  <- roles           = {}", roles.join(", "));
    }
    Ok(())
}

#[cfg(not(crypto))]
fn main() {
    eprintln!("Enable a crypto provider feature (`crypto-bergshamra` is on by default).");
}
