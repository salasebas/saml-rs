//! Exercise the public mount with local fixture keys and a fixed clock.
use saml_rs::{
    AcsEndpoint, CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor,
    InMemoryReplayCache, MetadataTrustPolicy, PrivateKeyPem, ServiceProvider, SpDescriptor,
    X509Credential,
};
use saml_rs_web::{LoginOptions, SpSetup};
use std::time::{Duration, SystemTime};
use url::Url;

pub(super) type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
pub(super) const BASE: &str = "https://app.example.org/auth";
const ENTITY: &str = "urn:example:registered";
const IDP: &str = "https://idp.example.org/metadata";

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

pub(super) async fn run(
    routes: impl AsyncFn(IdpDescriptor, Credentials, Option<SpSetup>) -> Result<(String, String)>,
) -> Result {
    let publisher = X509Credential::new(
        CertificatePem::new(include_str!("../../../../tests/fixtures/key/idp/cert.cer")),
        PrivateKeyPem::new(include_str!(
            "../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let keys = Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../../examples/axum-sp/keys/sp-cert.pem"
        )),
        PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
    );
    let config = ServiceProvider::builder(ENTITY)
        .acs_endpoint(AcsEndpoint::post(format!("{BASE}/acs"))?.with_index(17))
        .credentials(keys.clone())
        .build_config()?;
    let setup = SpSetup::from(config)
        .login_options(LoginOptions::default().without_single_logout_service())
        .sign_metadata(publisher.clone())
        .clock(now);
    for setup in [None, Some(setup)] {
        let custom = setup.is_some();
        let mut idp = IdentityProvider::builder(IDP)
            .sso_redirect("https://idp.example.org/login")
            .credentials(Credentials::default().with_signing_credential(publisher.clone()))
            .build()?;
        if custom {
            idp = idp.with_clock(now);
        }
        let trusted = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let (xml, location) = routes(trusted, keys.clone(), setup).await?;
        let peer = if custom {
            SpDescriptor::from_signed_metadata(
                ENTITY,
                &xml,
                std::slice::from_ref(publisher.certificate()),
            )?
        } else {
            assert!(!xml.contains("SignatureValue"));
            SpDescriptor::from_metadata_xml(
                EntityId::try_new(format!("{BASE}/metadata"))?,
                &xml,
                MetadataTrustPolicy::Unverified,
            )?
        };
        let url = Url::parse(&location)?;
        idp.service_provider(&peer)
            .receive_login(Duration::from_secs(60))
            .redirect(
                url.query().ok_or("missing login query")?,
                &mut InMemoryReplayCache::new(),
            )?;
    }
    Ok(())
}
