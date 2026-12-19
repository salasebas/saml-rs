use std::{
    error::Error,
    fs,
    sync::Arc,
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
use tokio::net::TcpListener;

fn tenant(host: &'static str, name: &'static str) -> Result<Router, Box<dyn Error>> {
    let config = Config {
        public_base_url: format!("http://{host}/").parse()?,
        idp_entity_id: format!("http://localhost:8080/realms/{name}"),
        idp_metadata_xml: fs::read_to_string(format!("{name}.xml"))?,
        sp_signing_credential: X509Credential::new(
            CertificatePem::new(include_str!("../keys/sp-cert.pem").to_owned()),
            PrivateKeyPem::new(include_str!("../keys/sp-key.pem").to_owned()),
        ),
        max_session_lifetime: Duration::from_secs(28800),
    };
    Ok(
        axum_sp::adapter_router(config, Arc::new(SystemTime::now), Arc::default())?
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
            .layer(Extension(Tenant(name))),
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().init();
    const ALPHA: &str = "127.0.0.1:3000";
    const BETA: &str = "[::1]:3000";
    let alpha = TcpListener::bind(ALPHA).await?;
    let beta = TcpListener::bind(BETA).await?;
    let first = tenant(ALPHA, "alpha")?;
    let second = tenant(BETA, "beta")?;
    println!("Open http://{ALPHA}/ and http://{BETA}/");
    tokio::try_join!(async { axum::serve(alpha, first).await }, async {
        axum::serve(beta, second).await
    })?;
    Ok(())
}
