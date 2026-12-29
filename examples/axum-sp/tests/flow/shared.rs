use std::process::Command;

use axum_sp::{shared::live_router, Tenant};
use saml_axum::{RedisStore, Saml, TenantRegistry};
use saml_rs::SamlError;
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

async fn instance(
    registry: &TenantRegistry<Tenant>,
    name: &'static str,
) -> TestResult<(Harness, Saml)> {
    let mut app = Harness::new().await?;
    let seconds = app.clock_seconds.clone();
    let (routes, saml) = live_router(
        database().await?,
        &redis_url()?,
        Tenant(name),
        X509Credential::new(
            CertificatePem::new(SP_CERTIFICATE),
            PrivateKeyPem::new(SP_PRIVATE_KEY),
        ),
        move || UNIX_EPOCH + Duration::from_secs(seconds.load(Ordering::SeqCst)),
    )
    .await?;
    assert!(registry.insert(Tenant(name), routes)?);
    app.router = registry.routes().layer(axum::Extension(Tenant(name)));
    let metadata = app.get(paths::METADATA, None).await?;
    app.sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &body_text(metadata).await?,
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((app, saml))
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
    let first = TenantRegistry::new();
    let second = TenantRegistry::new();
    let (a, _) = instance(&first, "alpha").await?;
    let (b, _) = instance(&second, "alpha").await?;
    let (beta, _) = instance(&second, "beta").await?;
    let short = a.start_login(None).await?;
    let deadline = SystemTime::now() + Duration::from_millis(500);
    let fields = a.respond(&short, alice(a.start).session_not_on_or_after(deadline))?;
    let refused = b
        .post(paths::ACS, &fields, Some(&short.pending_cookie))
        .await?;
    let rows: i64 = db
        .query_one("SELECT count(*) FROM sessions", &[])
        .await?
        .try_get(0)?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(!refused.headers().contains_key(header::LOCATION));
    assert!(!refused
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|value| value.as_bytes().starts_with(b"__Host-sp_session=")));
    assert_eq!(rows, 0);

    let login = a.start_login(None).await?;
    let fields = a.respond(&login, alice(a.start))?;
    let browser = Some(login.pending_cookie.as_str());
    let crossed = beta.post(paths::ACS, &fields, browser).await?;
    assert_eq!(crossed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&crossed, "__Host-sp_session"), None);
    let response = b.post(paths::ACS, &fields, browser).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = set_cookie(&response, "__Host-sp_session").ok_or("missing session")?;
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
    assert_eq!(set_cookie(&loser, "__Host-sp_session"), None);
    let expired = set_cookie(&winner, "__Host-sp_session").ok_or("missing race session")?;
    assert!(b.protected_page(&expired).await?.is_some());
    db.execute(
        "UPDATE sessions SET expires = now() WHERE id = $1",
        &[&expired
            .strip_prefix("__Host-sp_session=")
            .ok_or("bad cookie")?],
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
    assert_eq!(set_cookie(&failure, "__Host-sp_session"), None);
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
    drop((a, b, beta, first, second, db));
    compose(&["up", "-d", "--wait"])?;
    let first = TenantRegistry::new();
    let second = TenantRegistry::new();
    let (mut a, alpha_a) = instance(&first, "alpha").await?;
    let (b, alpha_b) = instance(&second, "alpha").await?;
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
    assert_eq!(set_cookie(&retry, "__Host-sp_session"), None);
    let resumed = b
        .post(paths::ACS, &answer, Some(&pending.pending_cookie))
        .await?;
    assert_eq!(resumed.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&resumed, "__Host-sp_session").is_some());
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
    assert!(clear.starts_with("__Host-sp_session=;"));
    assert!(clear.contains("Max-Age=0"));
    assert!(body_text(signed_out).await?.contains("Signed out."));
    assert_eq!(a.protected_page(&cookie).await?, None);
    let (beta_a, _) = instance(&first, "beta").await?;
    let (beta_b, _) = instance(&second, "beta").await?;
    let beta_login = beta_a.start_login(None).await?;
    let (session, signer) = rotate(&a, &alpha_a, &b, &alpha_b).await?;
    a.idp = signer;
    let pending = a.start_login(None).await?;
    let fields = a.respond(&pending, alice(a.start))?;
    assert!(second.remove(&Tenant("alpha"))?);
    assert_eq!(
        b.get("/", Some(&session)).await?.status(),
        StatusCode::NOT_FOUND
    );
    assert!(a.protected_page(&session).await?.is_some());
    let blocked = b
        .post(paths::ACS, &fields, Some(&pending.pending_cookie))
        .await?;
    assert_eq!(blocked.status(), StatusCode::NOT_FOUND);
    assert_eq!(set_cookie(&blocked, "__Host-sp_session"), None);
    let resumed = a
        .post(paths::ACS, &fields, Some(&pending.pending_cookie))
        .await?;
    assert_eq!(resumed.status(), StatusCode::SEE_OTHER);
    assert!(first.remove(&Tenant("alpha"))?);
    for app in [&a, &b] {
        assert_eq!(
            app.get(paths::LOGIN, None).await?.status(),
            StatusCode::NOT_FOUND
        );
    }
    let beta_cookie = finish(
        &beta_a,
        &beta_b,
        &beta_login,
        &beta_a.idp,
        StatusCode::SEE_OTHER,
    )
    .await?
    .ok_or("missing Beta session")?;
    assert_eq!(
        beta_a.protected_page(&beta_cookie).await?,
        Some(format!("beta {IDP_ENTITY_ID} {NAME_ID}"))
    );
    assert_eq!(beta_b.protected_page(&session).await?, None);
    Ok(())
}

fn descriptor(idp: &IdentityProvider) -> TestResult<IdpDescriptor> {
    Ok(IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?)
}

async fn finish(
    origin: &Harness,
    receiver: &Harness,
    login: &StartedLogin,
    signer: &IdentityProvider,
    expected: StatusCode,
) -> TestResult<Option<String>> {
    let response = signer.respond_sso(
        &origin.sp_descriptor,
        &login.request,
        alice(origin.start),
        RespondSso::post(),
    )?;
    let fields = form_pairs(response.post_form()?.fields());
    let result = receiver
        .post(paths::ACS, &fields, Some(&login.pending_cookie))
        .await?;
    assert_eq!(result.status(), expected);
    let cookie = set_cookie(&result, "__Host-sp_session");
    assert_eq!(cookie.is_some(), expected == StatusCode::SEE_OTHER);
    Ok(cookie)
}

async fn rotate(
    a: &Harness,
    first: &Saml,
    b: &Harness,
    second: &Saml,
) -> TestResult<(String, IdentityProvider)> {
    use saml_rs::MetadataLifetime;
    let keys = credentials(
        include_str!("../../../../tests/fixtures/key/idp/cert.cer"),
        include_str!("../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"),
    );
    let expiry = Duration::from_secs(120);
    let provider = |issuer: &str, keys| -> TestResult<IdentityProvider> {
        Ok(IdentityProvider::new(
            IdpConfig::builder(
                EntityId::try_new(issuer)?,
                SsoEndpoint::redirect("https://idp.example.test/sso")?,
            )
            .credentials(keys)
            .metadata_lifetime(MetadataLifetime::ValidUntil(b.start + expiry))
            .build()?,
        ))
    };
    let overlap = provider(
        IDP_ENTITY_ID,
        keys.clone()
            .with_additional_signing_certificate(CertificatePem::new(IDP_CERTIFICATE)),
    )?;
    let current = provider(IDP_ENTITY_ID, keys.clone())?;
    let accepted = StatusCode::SEE_OTHER;
    let refused = StatusCode::OK;
    let old = a.start_login(None).await?;
    let new = a.start_login(None).await?;
    let retired = a.start_login(None).await?;
    assert!(first.replace_identity_provider(1, descriptor(&overlap)?)?);
    finish(a, b, &a.start_login(None).await?, &current, refused).await?;
    assert!(second.replace_identity_provider(1, descriptor(&overlap)?)?);
    finish(a, b, &old, &a.idp, accepted).await?;
    finish(a, b, &new, &current, accepted).await?;

    assert!(first.replace_identity_provider(2, descriptor(&current)?)?);
    finish(a, b, &a.start_login(None).await?, &a.idp, accepted).await?;
    assert!(second.replace_identity_provider(2, descriptor(&current)?)?);
    assert!(!second.replace_identity_provider(1, descriptor(&overlap)?)?);
    finish(a, b, &retired, &a.idp, refused).await?;

    let wrong = provider("https://other.example.test/metadata", keys.clone())?;
    let foreign = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://other.example.test/metadata")?,
        wrong.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        second.replace_identity_provider(3, foreign),
        Err(saml_axum::Error::Configuration(_))
    ));
    let last = a.start_login(None).await?;
    let expired = a.start_login(None).await?;
    b.set_clock(expiry - Duration::from_secs(1))?;
    let session = finish(a, b, &last, &current, accepted)
        .await?
        .ok_or("missing rotated session")?;
    b.set_clock(expiry)?;
    finish(a, b, &expired, &current, refused).await?;
    assert_eq!(b.get(paths::LOGIN, None).await?.status(), refused);
    let renewed = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect("https://idp.example.test/sso")?,
        )
        .credentials(keys)
        .build()?,
    );
    assert!(second.replace_identity_provider(3, descriptor(&renewed)?)?);
    finish(a, b, &a.start_login(None).await?, &renewed, accepted).await?;
    Ok((session, renewed))
}
