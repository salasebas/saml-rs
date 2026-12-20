use std::{
    env::{self, VarError},
    error::Error,
    fs,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

#[cfg(feature = "adapter")]
use axum_sp::adapter_router as router;
#[cfg(not(feature = "adapter"))]
use axum_sp::router;
use axum_sp::Config;
use saml_rs::{CertificatePem, InMemoryReplayCache, PrivateKeyPem, X509Credential};
use url::Url;

const EXAMPLE_DIR: &str = env!("CARGO_MANIFEST_DIR");

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().init();

    let key = read_file("SP_PRIVATE_KEY_FILE", "keys/sp-key.pem")?;
    let config = Config {
        public_base_url: Url::parse(&setting("SP_PUBLIC_BASE_URL", "http://localhost:3000/")?)?,
        idp_entity_id: setting("IDP_ENTITY_ID", "http://127.0.0.1:8080/realms/saml-rs")?,
        idp_metadata_xml: read_file("IDP_METADATA_FILE", "keycloak/idp-metadata.xml")?,
        sp_signing_credential: X509Credential::new(
            CertificatePem::new(read_file("SP_CERTIFICATE_FILE", "keys/sp-cert.pem")?),
            PrivateKeyPem::new(key.clone()),
        ),
        max_session_lifetime: Duration::from_secs(
            setting("SESSION_MAX_LIFETIME_SECONDS", "28800")?.parse()?,
        ),
    };
    let listen_address = setting("LISTEN_ADDRESS", "127.0.0.1:3000")?;

    let replay_cache = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let clock: axum_sp::Clock = Arc::new(SystemTime::now);
    if env::var_os("PRELINKED_NAME_ID").is_some()
        && (!cfg!(feature = "adapter") || env::var_os("SPID_LEVEL").is_some())
    {
        return Err("PRELINKED_NAME_ID requires the adapter without SPID_LEVEL".into());
    }
    let app = match env::var("SPID_LEVEL") {
        Ok(level) => {
            let router = match setting("SPID_ACS", "generic")?.as_str() {
                "generic" => axum_sp::spid_router,
                "strict" => axum_sp::strict_spid_router,
                _ => return Err("SPID_ACS must be generic or strict".into()),
            };
            router(config, clock, replay_cache, &level, &key)?
        }
        #[cfg(feature = "adapter")]
        Err(VarError::NotPresent) if env::var_os("PRELINKED_NAME_ID").is_some() => {
            use axum_sp::{
                accounts::{Accounts, LinkedAccount},
                Tenant,
            };
            let tenant = Tenant("alpha");
            let accounts = Accounts::in_memory([LinkedAccount {
                id: 42,
                tenant,
                issuer: saml_rs::EntityId::try_new(config.idp_entity_id.clone())?,
                name_id: saml_rs::NameId::persistent(env::var("PRELINKED_NAME_ID")?)?,
                active: true,
            }]);
            axum_sp::prelinked_router(config, clock, replay_cache, tenant, accounts)?
        }
        Err(VarError::NotPresent) => router(config, clock, replay_cache)?,
        Err(error) => return Err(error.into()),
    };
    drop(key);
    let listener = tokio::net::TcpListener::bind(&listen_address).await?;
    tracing::info!(listen_address, "serving");
    axum::serve(listener, app).await?;
    Ok(())
}

fn setting(name: &str, default: &str) -> Result<String, Box<dyn Error>> {
    match env::var(name) {
        Ok(value) => Ok(value),
        Err(VarError::NotPresent) => Ok(default.to_owned()),
        Err(error @ VarError::NotUnicode(_)) => Err(format!("{name}: {error}").into()),
    }
}

fn read_file(name: &str, default_in_example: &str) -> Result<String, Box<dyn Error>> {
    let path = setting(name, &format!("{EXAMPLE_DIR}/{default_in_example}"))?;
    fs::read_to_string(&path).map_err(|error| format!("{name} ({path}): {error}").into())
}
