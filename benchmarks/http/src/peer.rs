use super::Result;
use saml_rs::{
    AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId, IdentityProvider,
    IdpValidationPolicy, InMemoryReplayCache, MetadataTrustPolicy, NameId, PrivateKeyPem,
    SpDescriptor, SsoAssertion, Status,
};
use std::{
    io::{self, BufRead},
    time::{Duration, SystemTime},
};
use url::{form_urlencoded, Url};

pub const ISSUER: &str = "http://127.0.0.1:14981/metadata";

pub fn keys() -> Credentials {
    Credentials::signing(
        CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
        PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
    )
}

pub fn run() -> Result {
    let mut policy = IdpValidationPolicy::default();
    policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let idp = IdentityProvider::builder(ISSUER)
        .sso_redirect("http://127.0.0.1:14981/sso")
        .slo_redirect("http://127.0.0.1:14981/slo")
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
            )),
            PrivateKeyPem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-key.pem"
            )),
        ))
        .validation(policy)
        .build()?;
    println!("{}", idp.metadata_xml().replace('\n', ""));
    let mut peers = std::collections::HashMap::new();
    for mount in ["saml", "alpha", "beta"] {
        let base = format!("http://localhost:14980/{mount}");
        let sp = saml_rs_web::LoginOptions::default().provider(&base, keys())?;
        peers.insert(
            mount,
            SpDescriptor::from_metadata_xml(
                EntityId::try_new(format!("{base}/metadata"))?,
                sp.metadata_xml(),
                MetadataTrustPolicy::Unverified,
            )?,
        );
    }
    let mut replay = InMemoryReplayCache::new();
    let age = Duration::from_secs(300);
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (mount, location) = line.split_once(' ').ok_or("missing mount")?;
        let peer = idp.service_provider(&peers[mount]);
        let url = Url::parse(location)?;
        let query = url.query().ok_or("missing redirect query")?;
        match url.path() {
            "/sso" => {
                let request = peer.receive_login(age).redirect(query, &mut replay)?;
                let assertion = SsoAssertion::new(
                    NameId::email_address("alice@example.com"),
                    SystemTime::now(),
                );
                let response = peer.respond_login(&request, assertion).post()?;
                println!(
                    "{}",
                    form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(
                            response
                                .post_form()?
                                .fields()
                                .iter()
                                .map(|f| (f.name(), f.value()))
                        )
                        .finish()
                );
            }
            "/slo" => {
                let request = peer
                    .receive_logout(
                        idp.validation_with_cache(&mut replay)
                            .with_logout_request_fallback_max_age(age),
                    )
                    .redirect(query)?;
                let reply = peer
                    .respond_logout(&request, &Status::success())
                    .redirect()?;
                println!("{}", reply.redirect_url()?);
            }
            _ => return Err("unexpected destination".into()),
        }
    }
    Ok(())
}
