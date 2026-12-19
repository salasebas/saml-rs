use std::{
    error::Error,
    fs, io,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use axum::{
    extract::Request,
    http::{header::HOST, StatusCode},
    middleware::{from_fn, Next},
    Extension, Router,
};
use axum_sp::{Config, Tenant};
use saml_rs::{CertificatePem, PrivateKeyPem, X509Credential};
use saml_rs_axum::TenantRegistry;
use tokio::net::TcpListener;

fn config(host: &str, name: &str) -> Result<Config, Box<dyn Error>> {
    Ok(Config {
        public_base_url: format!("http://{host}/").parse()?,
        idp_entity_id: format!("http://localhost:8080/realms/{name}"),
        idp_metadata_xml: fs::read_to_string(format!("{name}.xml"))?,
        sp_signing_credential: X509Credential::new(
            CertificatePem::new(include_str!("../keys/sp-cert.pem").to_owned()),
            PrivateKeyPem::new(include_str!("../keys/sp-key.pem").to_owned()),
        ),
        max_session_lifetime: Duration::from_secs(28800),
    })
}

fn listener(host: &'static str, name: &'static str, registry: &TenantRegistry<Tenant>) -> Router {
    registry
        .routes()
        .layer(Extension(Tenant(name)))
        .layer(from_fn(move |request: Request, next: Next| async move {
            if request
                .headers()
                .get(HOST)
                .is_none_or(|value| value != host)
            {
                return Err(StatusCode::MISDIRECTED_REQUEST);
            }
            Ok(next.run(request).await)
        }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().init();
    const ALPHA: &str = "127.0.0.1:3000";
    const BETA: &str = "[::1]:3000";
    let alpha = TcpListener::bind(ALPHA).await?;
    let beta = TcpListener::bind(BETA).await?;
    let alpha_routes = axum_sp::adapter_router(
        config(ALPHA, "alpha")?,
        Arc::new(SystemTime::now),
        Arc::default(),
    )?;
    let registry = TenantRegistry::new();
    registry.insert(Tenant("alpha"), alpha_routes)?;
    let first = listener(ALPHA, "alpha", &registry);
    let second = listener(BETA, "beta", &registry);
    let beta_config = config(BETA, "beta")?;
    let replay = Arc::new(Mutex::new(saml_rs::InMemoryReplayCache::default()));
    std::thread::spawn(move || {
        for command in io::stdin().lines().map_while(Result::ok) {
            let result = match command.as_str() {
                "enable" => {
                    let Ok(routes) = axum_sp::adapter_router(
                        beta_config.clone(),
                        Arc::new(SystemTime::now),
                        replay.clone(),
                    ) else {
                        eprintln!("Cannot configure Beta");
                        continue;
                    };
                    registry.insert(Tenant("beta"), routes)
                }
                "disable" => registry.remove(&Tenant("beta")),
                _ => {
                    eprintln!("Use enable or disable for Beta");
                    continue;
                }
            };
            if let Err(error) = result {
                eprintln!("Cannot update Beta: {error}");
            }
        }
    });
    println!("Beta control: {}/beta", std::env::current_dir()?.display());
    println!("Open http://{ALPHA}/ and http://{BETA}/");
    tokio::try_join!(async { axum::serve(alpha, first).await }, async {
        axum::serve(beta, second).await
    })?;
    Ok(())
}
