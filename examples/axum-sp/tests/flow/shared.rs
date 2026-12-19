use std::process::Command;

use axum_sp::{shared::router, Tenant};
use saml_rs::SamlError;
use saml_rs_axum::RedisStore;
use tokio_postgres::{Client, NoTls};

use super::*;

fn compose(args: &[&str]) -> TestResult<String> {
    let project = std::env::var("COMPOSE_PROJECT_NAME")?;
    if !project.starts_with("axum-shared-") {
        return Err("run ./check-shared".into());
    }
    let result = Command::new("docker")
        .args(["compose", "-f", "compose.shared.yaml", "-p", &project])
        .args(args)
        .output()?;
    if !result.status.success() {
        return Err(String::from_utf8(result.stderr)?.into());
    }
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn redis_url() -> TestResult<String> {
    Ok(format!("redis://{}/", compose(&["port", "redis", "6379"])?))
}

async fn database() -> TestResult<Client> {
    let addr = compose(&["port", "postgres", "5432"])?;
    let (client, connection) = tokio_postgres::connect(
        &format!("postgres://postgres:local-test@{addr}/postgres"),
        NoTls,
    )
    .await?;
    tokio::spawn(connection);
    Ok(client)
}

async fn instance(name: &'static str) -> TestResult<Harness> {
    let mut app = Harness::new().await?;
    app.router = router(
        database().await?,
        &redis_url()?,
        Tenant(name),
        X509Credential::new(
            CertificatePem::new(SP_CERTIFICATE),
            PrivateKeyPem::new(SP_PRIVATE_KEY),
        ),
    )
    .await?;
    let metadata = app.get(paths::METADATA, None).await?;
    app.sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &body_text(metadata).await?,
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(app)
}

fn claim(
    mut store: RedisStore,
    key: ReplayKey,
    lifetime: Duration,
) -> tokio::task::JoinHandle<Result<(), SamlError>> {
    tokio::task::spawn_blocking(move || store.check_and_store(key, SystemTime::now() + lifetime))
}

async fn replay_claims(url: &str) -> TestResult {
    let a = RedisStore::new(url, "alpha", 4096)?;
    let b = RedisStore::new(url, "alpha", 4096)?;
    let key = ReplayKey::Assertion(AssertionId::try_new("_race")?);
    let ttl = Duration::from_secs(1);
    let (first, second) = tokio::join!(
        claim(a.clone(), key.clone(), ttl),
        claim(b.clone(), key.clone(), ttl)
    );
    assert!(matches!(
        (first?, second?),
        (Ok(()), Err(SamlError::ReplayDetected { .. }))
            | (Err(SamlError::ReplayDetected { .. }), Ok(()))
    ));
    tokio::time::sleep(ttl + Duration::from_millis(50)).await;
    claim(b, key, ttl).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run ./check-shared with Docker Compose"]
async fn two_instances() -> TestResult {
    let db = database().await?;
    db.batch_execute(include_str!("../../shared.sql")).await?;
    let fixture = Harness::new().await?;
    for name in ["alpha", "beta"] {
        db.execute(
            "INSERT INTO tenants VALUES ($1, $2, $3, $4)",
            &[
                &name,
                &SP_BASE_URL,
                &IDP_ENTITY_ID,
                &fixture.idp.metadata_xml(),
            ],
        )
        .await?;
    }
    replay_claims(&redis_url()?).await?;
    let a = instance("alpha").await?;
    let b = instance("alpha").await?;
    let beta = instance("beta").await?;
    let login = a.start_login(None).await?;
    let fields = a.respond(&login, alice(a.start))?;
    let browser = Some(login.pending_cookie.as_str());
    let crossed = beta.post(paths::ACS, &fields, browser).await?;
    assert_eq!(crossed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&crossed, "sp_session"), None);
    let response = b.post(paths::ACS, &fields, browser).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = set_cookie(&response, "sp_session").ok_or("missing session")?;
    assert_eq!(
        a.protected_page(&cookie).await?,
        Some(format!("alpha {IDP_ENTITY_ID} {NAME_ID}"))
    );
    assert_eq!(beta.protected_page(&cookie).await?, None);

    assert_eq!(
        beta.logout(&cookie, Some(SP_ORIGIN)).await?.status(),
        StatusCode::OK
    );
    assert!(a.protected_page(&cookie).await?.is_some());
    let race = b.start_login(None).await?;
    let duplicate = b.respond(&race, alice(b.start))?;
    let browser = Some(race.pending_cookie.as_str());
    let (left, right) = tokio::try_join!(
        a.post(paths::ACS, &duplicate, browser),
        b.post(paths::ACS, &duplicate, browser)
    )?;
    let (winner, loser) = if left.status() == StatusCode::SEE_OTHER {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(winner.status(), StatusCode::SEE_OTHER);
    assert_eq!(loser.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&loser, "sp_session"), None);
    let expired = set_cookie(&winner, "sp_session").ok_or("missing race session")?;
    assert!(b.protected_page(&expired).await?.is_some());
    db.execute(
        "UPDATE sessions SET expires = now() WHERE id = $1",
        &[&expired.strip_prefix("sp_session=").ok_or("bad cookie")?],
    )
    .await?;
    assert_eq!(a.protected_page(&expired).await?, None);

    let pending = a.start_login(None).await?;
    let answer = a.respond(&pending, alice(a.start))?;
    let failed = a.start_login(None).await?;
    let rejected = a.respond(&failed, alice(a.start))?;
    compose(&["stop", "postgres"])?;
    assert_eq!(
        b.get("/", Some(&cookie)).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let failure = b
        .post(paths::ACS, &rejected, Some(&failed.pending_cookie))
        .await?;
    assert_eq!(failure.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(set_cookie(&failure, "sp_session"), None);
    let cache = RedisStore::new(&redis_url()?, "alpha", 4096)?;
    compose(&["stop", "redis"])?;
    assert_eq!(
        a.get(paths::LOGIN, None).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let key = assertion_key(&fields)?;
    assert!(matches!(
        claim(cache, key.clone(), IDP_ISSUANCE_LIFETIME).await?,
        Err(SamlError::ReplayCacheUnavailable { .. })
    ));
    drop((a, b, beta, db));
    compose(&["up", "-d", "--wait"])?;
    let a = instance("alpha").await?;
    let b = instance("alpha").await?;
    let cache = RedisStore::new(&redis_url()?, "alpha", 4096)?;
    assert!(matches!(
        claim(cache, key.clone(), IDP_ISSUANCE_LIFETIME).await?,
        Err(SamlError::ReplayDetected { .. })
    ));
    claim(
        RedisStore::new(&redis_url()?, "beta", 4096)?,
        key,
        IDP_ISSUANCE_LIFETIME,
    )
    .await??;
    let retry = a
        .post(paths::ACS, &rejected, Some(&failed.pending_cookie))
        .await?;
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&retry, "sp_session"), None);
    let resumed = b
        .post(paths::ACS, &answer, Some(&pending.pending_cookie))
        .await?;
    assert_eq!(resumed.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&resumed, "sp_session").is_some());
    assert_eq!(
        a.logout(&cookie, Some("https://other.test"))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(b.protected_page(&cookie).await?.is_some());
    let signed_out = b.logout(&cookie, Some(SP_ORIGIN)).await?;
    assert_eq!(signed_out.status(), StatusCode::OK);
    let clear = signed_out.headers()[header::SET_COOKIE].to_str()?;
    assert!(clear.starts_with("sp_session=;"));
    assert!(clear.contains("Max-Age=0"));
    assert!(body_text(signed_out).await?.contains("Signed out."));
    assert_eq!(a.protected_page(&cookie).await?, None);
    Ok(())
}
