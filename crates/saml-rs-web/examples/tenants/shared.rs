use super::*;
use saml_rs_web::RedisStore;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) async fn run(
    registries: &[TenantRegistry<Sp>; 2],
    send: impl AsyncFn(usize, &str, &str, &str) -> Result<Reply>,
    sessions: &[Sessions; 2],
    credentials: Credentials,
    signers: [IdentityProvider; 3],
    peer: SpDescriptor,
) -> Result {
    let [old, overlap, new] = signers;
    let db = sessions[0].0.as_ref().ok_or("missing A")?;
    let other = sessions[1].0.as_ref().ok_or("missing B")?;
    let redis = std::env::var("SAML_RS_REDIS_URL")?;
    let epoch = SystemTime::UNIX_EPOCH;
    let now = epoch + Duration::from_secs(SystemTime::now().duration_since(epoch)?.as_secs());
    let elapsed = Arc::new(AtomicU64::new(0));

    for tenant in ["alpha", "beta"] {
        let base = format!("https://sp.example.org/{tenant}");
        db.execute(
            "INSERT INTO tenants VALUES ($1,$2,$3,$4)",
            &[&tenant, &base, &ISSUER, &old.metadata_xml()],
        )
        .await?;
        for (i, registry) in registries.iter().enumerate() {
            let store =
                RedisStore::new(&redis, &format!("{}-{tenant}", env!("CARGO_PKG_NAME")), 32)?;
            let ticks = elapsed.clone();
            let mut setup = SpSetup::new(credentials.clone())
                .login_options(LoginOptions::default().allow_unsolicited_login());
            if i == 1 && tenant == "alpha" {
                setup =
                    setup.clock(move || now + Duration::from_secs(ticks.load(Ordering::Relaxed)));
            }
            let sp = Arc::new(
                crate::provider(&base, trusted(&old)?, setup)?
                    .with_connection(tenant)?
                    .with_stores(store.clone(), store),
            );
            registry.insert(&format!("/{tenant}"), sp.clone())?;
        }
    }
    let [a, b] = registries.each_ref().map(|r| r.get("/alpha"));
    let alpha = [
        a?.ok_or("missing Alpha on A")?,
        b?.ok_or("missing Alpha on B")?,
    ];
    let start = async || send(0, "/alpha/login", "", "").await;
    let finish =
        async |attempt: &Reply, signer: &IdentityProvider, status: u16| -> Result<String> {
            let reply = send(
                1,
                "/alpha/acs",
                &attempt.cookie,
                &response(signer, &peer, attempt)?,
            )
            .await?;
            assert_eq!(reply.status, status);
            assert_eq!(reply.cookie.starts_with("host="), status == 303);
            Ok(reply.cookie)
        };
    let first = start().await?;
    let second = start().await?;
    let retired = start().await?;
    assert!(alpha[0].replace_identity_provider(1, trusted(&overlap)?)?);
    finish(&start().await?, &new, 400).await?;
    assert!(alpha[1].replace_identity_provider(1, trusted(&overlap)?)?);
    let body = response(&old, &peer, &first)?;
    assert_eq!(
        send(1, "/beta/acs", &first.cookie, &body).await?.status,
        400
    );
    let accepted = send(1, "/alpha/acs", &first.cookie, &body).await?;
    assert_eq!(accepted.status, 303);
    let cookie = accepted.cookie;
    finish(&second, &new, 303).await?;
    let id = cookie.strip_prefix("host=").ok_or("missing host cookie")?;
    let active = async |client: &tokio_postgres::Client, tenant: &str| -> Result<bool> {
        Ok(client
            .query_opt(
                "SELECT 1 FROM sessions WHERE tenant=$1 AND id=$2
             AND issuer=$3 AND subject=$4 AND expires > now()",
                &[&tenant, &id, &ISSUER, &USER],
            )
            .await?
            .is_some())
    };
    assert!(active(db, "alpha").await?);
    assert!(!active(db, "beta").await?);
    assert_eq!(send(0, "/beta/sign-out", &cookie, "").await?.status, 204);
    assert!(active(other, "alpha").await?);
    assert_eq!(send(0, "/alpha/sign-out", &cookie, "").await?.status, 204);
    assert!(!active(other, "alpha").await?);

    let expiring = || expiring_descriptor(&new, now + Duration::from_secs(120));
    assert!(alpha[0].replace_identity_provider(2, expiring()?)?);
    finish(&start().await?, &old, 303).await?;
    assert!(alpha[1].replace_identity_provider(2, expiring()?)?);
    assert!(!alpha[1].replace_identity_provider(1, trusted(&overlap)?)?);
    finish(&retired, &old, 400).await?;
    let wrong = "https://other.example.org/metadata";
    let foreign = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(wrong)?,
        &new.metadata_xml().replace(ISSUER, wrong),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        alpha[1].replace_identity_provider(3, foreign),
        Err(saml_rs::SamlError::Invalid(_))
    ));
    let last = start().await?;
    let expired = start().await?;
    elapsed.store(119, Ordering::Relaxed);
    finish(&last, &new, 303).await?;
    elapsed.store(120, Ordering::Relaxed);
    finish(&expired, &new, 400).await?;
    assert_eq!(
        send(1, "/alpha/login", "", "").await?.status,
        crate::EXPIRED_LOGIN
    );
    assert!(alpha[1].replace_identity_provider(3, trusted(&new)?)?);
    finish(&start().await?, &new, 303).await?;

    let pending = start().await?;
    registries[1].remove("/alpha")?;
    let body = response(&new, &peer, &pending)?;
    assert_eq!(
        send(1, "/alpha/acs", &pending.cookie, &body).await?.status,
        404
    );
    assert_eq!(send(1, "/alpha/login", "", "").await?.status, 404);
    assert_eq!(
        send(0, "/alpha/acs", &pending.cookie, &body).await?.status,
        303
    );
    registries[0].remove("/alpha")?;
    assert_eq!(start().await?.status, 404);
    let base = "https://sp.example.org/beta";
    let beta = LoginOptions::default()
        .allow_unsolicited_login()
        .provider(base, credentials)?;
    let beta_peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{base}/metadata"))?,
        beta.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let attempt = send(0, "/beta/login", "", "").await?;
    let body = response(&old, &beta_peer, &attempt)?;
    let (left, right) = join!(
        send(0, "/beta/acs", &attempt.cookie, &body),
        send(1, "/beta/acs", &attempt.cookie, &body)
    );
    let mut replies = [left?, right?];
    replies.sort_by_key(|r| r.status);
    assert_eq!(replies.each_ref().map(|r| r.status), [303, 400]);
    assert!(replies[0].cookie.starts_with("host="));
    assert!(!replies[1].cookie.starts_with("host="));
    let count: i64 = db
        .query_one("SELECT count(*) FROM sessions WHERE tenant='beta'", &[])
        .await?
        .get(0);
    assert_eq!(count, 1);
    Ok(())
}
