use super::*;
use axum::{routing::get, Router};

const ENTITY: &str = "https://connect.eduid.se/sunet";
const CERT: &str = include_str!("../../../tests/fixtures/key/idp/cert.cer");

async fn serve(app: Router) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(base)
}

#[cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
#[tokio::test]
async fn reuses_only_cacheable_signed_responses() -> Result<()> {
    use axum::http::{HeaderMap, Uri};
    use saml_rs::{
        IdentityProvider, IdpConfig, MetadataLifetime, PrivateKeyPem, SsoEndpoint, X509Credential,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let client = client_builder().build()?;
    let pins = [CertificatePem::new(CERT)];
    let signer = X509Credential::new(
        pins[0].clone(),
        PrivateKeyPem::new(include_str!(
            "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    for seconds in [60, 0] {
        let config = IdpConfig::builder(
            EntityId::try_new(ENTITY)?,
            SsoEndpoint::post("https://idp.example/sso")?,
        )
        .metadata_lifetime(MetadataLifetime::ValidUntilAndCacheDuration {
            valid_until: now + Duration::from_secs(600),
            cache_duration: Duration::from_secs(seconds),
        })
        .build()?;
        let xml = IdentityProvider::new(config).signed_metadata_xml(&signer)?;
        let requests = std::sync::Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let base = serve(
            Router::new().fallback(get(move |uri: Uri, headers: HeaderMap| {
                count.fetch_add(1, Ordering::SeqCst);
                let body = xml.clone();
                async move {
                    assert_eq!(
                        uri.path(),
                        "/entities/https%3A%2F%2Fconnect.eduid.se%2Fsunet"
                    );
                    assert_eq!(headers[ACCEPT], "application/samlmetadata+xml");
                    body
                }
            })),
        )
        .await?;
        let mut resolver = MdqResolver::new(
            &base,
            EntityId::try_new(ENTITY)?,
            &pins,
            Duration::from_secs(900),
        )?;
        lookup(&client, &mut resolver, || now).await?;
        lookup(&client, &mut resolver, || now).await?;
        assert_eq!(
            requests.load(Ordering::SeqCst),
            if seconds == 0 { 2 } else { 1 }
        );
        lookup(&client, &mut resolver, || now + Duration::from_secs(60)).await?;
        assert_eq!(
            requests.load(Ordering::SeqCst),
            if seconds == 0 { 3 } else { 2 }
        );
    }
    Ok(())
}

#[tokio::test]
async fn rejects_redirects_errors_and_oversized_bodies_before_import() -> Result<()> {
    let client = client_builder().build()?;
    let pins = [CertificatePem::new(CERT)];
    for (status, body, expected) in [
        (StatusCode::FOUND, String::new(), "MDQ returned 302"),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            String::new(),
            "MDQ returned 503",
        ),
        (
            StatusCode::OK,
            "x".repeat(MAX_BYTES + 1),
            "MDQ response exceeds",
        ),
    ] {
        let base = serve(Router::new().fallback(get(move || async move {
            (status, [("location", "/elsewhere")], body)
        })))
        .await?;
        let mut resolver = MdqResolver::new(
            &base,
            EntityId::try_new(ENTITY)?,
            &pins,
            Duration::from_secs(900),
        )?;
        let error = lookup(&client, &mut resolver, SystemTime::now)
            .await
            .err()
            .ok_or("expected MDQ rejection")?;
        assert!(error.to_string().starts_with(expected), "{error}");
    }
    Ok(())
}
#[cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
mod rotation;
