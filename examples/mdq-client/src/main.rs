use std::{
    env,
    error::Error,
    fs,
    time::{Duration, SystemTime},
};

use reqwest::{header::ACCEPT, redirect, retry, Client, ClientBuilder, StatusCode};
use saml_rs::{CertificatePem, EntityId, MdqResolver};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_BYTES: usize = 1024 * 1024;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [base, entity, cert] = args.as_slice() else {
        return Err("usage: mdq-client HTTPS_BASE ENTITY_ID SIGNING_CERT.pem".into());
    };
    let pins = [CertificatePem::new(fs::read_to_string(cert)?)];
    let mut resolver = MdqResolver::new(
        base,
        EntityId::try_new(entity.as_str())?,
        &pins,
        Duration::from_secs(14 * 86400),
    )?;
    let client = client_builder().https_only(true).build()?;
    for _ in 0..2 {
        lookup(&client, &mut resolver, SystemTime::now).await?;
    }
    Ok(())
}

fn client_builder() -> ClientBuilder {
    Client::builder()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
}

async fn lookup(
    client: &Client,
    resolver: &mut MdqResolver<'_>,
    now: impl Fn() -> SystemTime,
) -> Result<()> {
    if let Some(idp) = resolver.cached_idp(now()) {
        println!("Cached IdP: {}", idp.entity_id().as_str());
        return Ok(());
    }

    let body = fetch(client, resolver.request_url()).await?;
    let idp = resolver.import_idp(std::str::from_utf8(&body)?, now())?;
    println!("Fetched IdP: {}", idp.entity_id().as_str());
    Ok(())
}

async fn fetch(client: &Client, url: &str) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .header(ACCEPT, "application/samlmetadata+xml")
        .send()
        .await?;
    if response.status() != StatusCode::OK {
        return Err(format!("MDQ returned {}", response.status()).into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_BYTES - body.len() {
            return Err("MDQ response exceeds 1 MiB".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
