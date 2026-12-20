//! Offline demonstration with synthetic identities and local test keys only.
use super::{join, Sp};
use saml_rs::OutstandingLogout;
use saml_rs::{
    CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor, InMemoryReplayCache,
    LogoutSubject, MetadataTrustPolicy, NameId, PrivateKeyPem, ReplayCache, ReplayKey,
    ServiceProvider, SpDescriptor, SsoAssertion, Status,
};
use saml_rs_web::{
    LoginOptions, LogoutHooks, LogoutSessions, MemoryStore, SpSetup, StoreError, TenantRegistry,
    TenantResolver, Unavailable, VerifiedLogout,
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use url::{form_urlencoded, Url};

pub(super) type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const ISSUER: &str = "https://idp.example.org/metadata";
const OLD: &str = include_str!("../../../../examples/axum-sp/keys/keycloak-realm-cert.pem");
const USER: &str = "alice@example.org";

pub(super) struct Reply {
    pub status: u16,
    pub location: String,
    pub cookie: String,
}

pub(super) fn cookie<'a>(headers: impl Iterator<Item = &'a str>) -> String {
    headers
        .filter_map(|value| value.split(';').next())
        .max_by_key(|value| value.starts_with("host="))
        .unwrap_or_default()
        .to_owned()
}

pub(super) fn resolver(registry: &TenantRegistry<Sp>) -> TenantResolver<Sp> {
    let routes = Arc::new(registry.resolver());
    TenantResolver::new(move |path| {
        let routes = routes.clone();
        async move {
            super::yield_now().await;
            if path.starts_with("/offline/") {
                Err(Unavailable)
            } else {
                routes.resolve(&path).await
            }
        }
    })
}

#[derive(Clone, Default)]
struct Logouts(Arc<Mutex<Vec<OutstandingLogout>>>);

impl LogoutSessions for Logouts {
    fn revoke(&self, logout: VerifiedLogout<'_>) -> std::result::Result<(), StoreError> {
        if let Some(record) = logout
            .outstanding_logout()
            .map_err(|e| StoreError::Unavailable(e.into()))?
        {
            self.0
                .lock()
                .map_err(|_| StoreError::Conflict)?
                .push(record);
        }
        Ok(())
    }

    fn outstanding(&self) -> std::result::Result<Vec<OutstandingLogout>, StoreError> {
        Ok(self.0.lock().map_err(|_| StoreError::Conflict)?.clone())
    }
}

fn issuer(keys: Credentials) -> Result<IdentityProvider> {
    Ok(IdentityProvider::builder(ISSUER)
        .sso_redirect("https://idp.example.org/sso")
        .slo_redirect("https://idp.example.org/slo")
        .credentials(keys)
        .build()?)
}

fn trusted(idp: &IdentityProvider) -> Result<IdpDescriptor> {
    Ok(IdpDescriptor::from_metadata_xml(
        EntityId::try_new(ISSUER)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?)
}

fn expiring_descriptor(idp: &IdentityProvider, until: SystemTime) -> Result<IdpDescriptor> {
    let deadline = time::OffsetDateTime::from(until);
    let valid_until = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        deadline.year(),
        u8::from(deadline.month()),
        deadline.day(),
        deadline.hour(),
        deadline.minute(),
        deadline.second()
    );
    Ok(IdpDescriptor::from_metadata_xml(
        EntityId::try_new(ISSUER)?,
        &idp.metadata_xml().replacen(
            "entityID=",
            &format!("validUntil=\"{valid_until}\" entityID="),
            1,
        ),
        MetadataTrustPolicy::Unverified,
    )?)
}

pub(super) fn subject() -> Result<LogoutSubject> {
    Ok(LogoutSubject::new(NameId::email_address(USER))
        .with_session_index(saml_rs::SessionIndex::try_new("session")?))
}

fn assertion() -> SsoAssertion {
    SsoAssertion::new(NameId::email_address(USER), SystemTime::now())
}

fn encode(form: &saml_rs::PostForm) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.fields().iter().map(|f| (f.name(), f.value())))
        .finish()
}

fn query(start: &Reply) -> Result<String> {
    assert_eq!(start.status, 303);
    assert!(!start.cookie.is_empty());
    Ok(Url::parse(&start.location)?
        .query()
        .ok_or("missing query")?
        .to_owned())
}

fn response(idp: &IdentityProvider, sp: &SpDescriptor, start: &Reply) -> Result<String> {
    let peer = idp.service_provider(sp);
    let request = peer
        .receive_login(Duration::from_secs(300))
        .redirect(&query(start)?, &mut InMemoryReplayCache::new())?;
    Ok(encode(
        peer.respond_login(&request, assertion())
            .post()?
            .post_form()?,
    ))
}

#[cfg(all(test, feature = "redis"))]
#[path = "shared.rs"]
mod shared;

#[derive(Clone, Default)]
pub(super) struct Sessions(Option<Arc<tokio_postgres::Client>>);

impl Sessions {
    #[cfg(all(test, feature = "redis"))]
    pub(super) async fn connect() -> Result<Self> {
        let (db, connection) = tokio_postgres::connect(
            &std::env::var("SAML_RS_TEST_DATABASE")?,
            tokio_postgres::NoTls,
        )
        .await?;
        super::spawn(connection);
        Ok(Self(Some(Arc::new(db))))
    }

    pub(super) async fn issue(
        &self,
        tenant: &str,
        session: &saml_rs::SsoSession,
    ) -> Result<Option<String>> {
        let Some(db) = &self.0 else { return Ok(None) };
        let id = saml_rs_web::token().map_err(|_| "session token generation failed")?;
        let subject = session.name_id_value().ok_or("missing subject")?;
        db.execute(
            "INSERT INTO sessions VALUES ($1, $2, $3, $4, now() + interval '5 minutes')",
            &[&tenant, &id, &session.issuer().as_str(), &subject],
        )
        .await?;
        Ok(Some(id))
    }

    pub(super) async fn logout(&self, tenant: &str, id: &str) -> Result {
        let db = self.0.as_ref().ok_or("missing database")?;
        db.execute(
            "DELETE FROM sessions WHERE tenant = $1 AND id = $2",
            &[&tenant, &id],
        )
        .await?;
        Ok(())
    }
}

pub(super) async fn run(
    _sessions: &[Sessions; 2],
    registries: &[TenantRegistry<Sp>; 2],
    send: impl AsyncFn(usize, &str, &str, &str) -> Result<Reply>,
) -> Result {
    let old = issuer(Credentials::signing(
        CertificatePem::new(OLD),
        PrivateKeyPem::new(include_str!(
            "../../../../examples/axum-sp/keys/keycloak-realm-key.pem"
        )),
    ))?;
    let keys = Credentials::signing(
        CertificatePem::new(include_str!("../../../../tests/fixtures/key/idp/cert.cer")),
        PrivateKeyPem::new(include_str!(
            "../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let overlap = issuer(
        keys.clone()
            .with_additional_signing_certificate(CertificatePem::new(OLD)),
    )?;
    let new = issuer(keys)?;
    let pending = MemoryStore::new(16);
    let options = LoginOptions::default().allow_unsolicited_login();
    let credentials = Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../../examples/axum-sp/keys/sp-cert.pem"
        )),
        PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
    );
    let base = "https://sp.example.org/alpha";
    let register = |base: &str, provider: ServiceProvider| -> Result<SpDescriptor> {
        Ok(SpDescriptor::from_metadata_xml(
            EntityId::try_new(format!("{base}/metadata"))?,
            provider.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?)
    };
    let peer = register(base, options.provider(base, credentials.clone())?)?;
    #[cfg(all(test, feature = "redis"))]
    if _sessions[0].0.is_some() {
        return shared::run(
            registries,
            send,
            _sessions,
            credentials,
            [old, overlap, new],
            peer,
        )
        .await;
    }
    let pair = |mount: &str, id: &str| -> Result<_> {
        let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
        let logouts = Logouts::default();
        let replica = || -> Result<_> {
            Ok(Arc::new(
                super::provider(
                    &format!("https://sp.example.org/{mount}"),
                    trusted(&old)?,
                    SpSetup::new(credentials.clone()).login_options(options),
                )?
                .with_connection(id)?
                .with_logout_hooks(LogoutHooks::new(logouts.clone()))
                .with_stores(pending.clone(), replay.clone()),
            ))
        };
        Ok(([replica()?, replica()?], replay, logouts))
    };
    let (alpha, mut alpha_cache, alpha_logouts) = pair("alpha", "first")?;
    let (beta, mut beta_cache, beta_logouts) = pair("beta", "second")?;
    let (replacement, mut replacement_cache, _) = pair("alpha", "successor")?;
    for (i, registry) in registries.iter().enumerate() {
        registry.insert("/alpha", alpha[i].clone())?;
        registry.insert("/beta", beta[i].clone())?;
    }
    let start = async |i, path: &str| send(i, path, "", "").await;
    assert_eq!(start(0, "/offline/login").await?.status, 503);
    registries[1].remove("/alpha")?;
    assert_eq!(start(1, "/alpha/login").await?.status, 404);
    registries[1].insert("/alpha", alpha[1].clone())?;
    let (first, other) = join!(start(0, "/alpha/login"), start(1, "/beta/login"));
    let (first, other) = (first?, other?);
    query(&other)?;
    assert_ne!(first.cookie, other.cookie);
    let body = response(&old, &peer, &first)?;
    let post = async |i, path: &str, cookie: &str, body: &str| {
        Ok::<_, Box<dyn std::error::Error>>(send(i, path, cookie, body).await?.status)
    };
    let acs = "/alpha/acs";
    assert_eq!(post(1, acs, &other.cookie, &body).await?, 403);
    assert_eq!(post(1, "/beta/acs", &first.cookie, &body).await?, 400);
    registries[1].insert("/alpha", replacement[1].clone())?;
    assert_eq!(post(1, acs, &first.cookie, &body).await?, 400);
    let registered = ServiceProvider::builder("urn:example:other")
        .acs_post(format!("{base}/acs"))
        .acs_endpoint(saml_rs::AcsEndpoint::post(format!("{base}/unsolicited"))?)
        .slo_redirect(format!("{base}/slo"))
        .credentials(credentials.clone())
        .build_config()?;
    let other_entity = super::provider(
        base,
        trusted(&old)?,
        SpSetup::from(registered).login_options(options),
    )?
    .with_connection("first")?
    .with_stores(
        pending.clone(),
        Arc::new(Mutex::new(InMemoryReplayCache::new())),
    );
    registries[1].insert("/alpha", Arc::new(other_entity))?;
    assert_eq!(post(1, acs, &first.cookie, &body).await?, 400);
    registries[1].insert("/alpha", alpha[1].clone())?;
    assert!(alpha[1].replace_identity_provider(1, trusted(&overlap)?)?);
    assert_eq!(post(1, acs, &first.cookie, &body).await?, 303);
    let now = SystemTime::now();
    let elapsed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seconds = elapsed.clone();
    struct SlowLookup(Arc<std::sync::atomic::AtomicU64>);
    impl LogoutSessions for SlowLookup {
        fn revoke(&self, _: VerifiedLogout<'_>) -> std::result::Result<(), StoreError> {
            Err(StoreError::Conflict)
        }

        fn outstanding(&self) -> std::result::Result<Vec<OutstandingLogout>, StoreError> {
            self.0.store(60, std::sync::atomic::Ordering::Relaxed);
            Ok(Vec::new())
        }
    }
    let expiring = expiring_descriptor(&old, now + Duration::from_secs(60))?;
    let (events, received) = std::sync::mpsc::channel();
    let timed = super::provider(
        base,
        expiring,
        SpSetup::new(credentials.clone())
            .login_options(options)
            .clock(move || {
                now + Duration::from_secs(seconds.load(std::sync::atomic::Ordering::Relaxed))
            }),
    )?
    .with_logout_hooks(LogoutHooks::new(SlowLookup(elapsed.clone())))
    .on_event(move |event| {
        if event.stage == saml_rs_web::Stage::Acs {
            let _ = events.send(event.outcome);
        }
    });
    let timed = Arc::new(timed);
    registries[0].insert("/alpha", timed.clone())?;
    let attempt = start(0, "/alpha/login").await?;
    let signed = response(&old, &peer, &attempt)?;
    assert_eq!(post(0, acs, &attempt.cookie, &signed).await?, 400);
    assert_eq!(received.try_recv()?, saml_rs_web::Outcome::Failed);
    elapsed.store(0, std::sync::atomic::Ordering::Relaxed);
    let attempt = start(0, "/alpha/login").await?;
    let signed = response(&old, &peer, &attempt)?;
    elapsed.store(300, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        post(0, acs, &attempt.cookie, &signed).await?,
        400 | 403
    ));
    assert_eq!(
        received.try_recv()?,
        saml_rs_web::Outcome::CorrelationFailed
    );
    registries[0].insert("/alpha", alpha[0].clone())?;
    let during = start(0, "/alpha/login").await?;
    let signed = response(&new, &peer, &during)?;
    assert_eq!(post(1, acs, &during.cookie, &signed).await?, 303);
    let wrong = "https://other.example.org/metadata";
    let foreign = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(wrong)?,
        &old.metadata_xml().replace(ISSUER, wrong),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        alpha[1].replace_identity_provider(2, foreign),
        Err(saml_rs::SamlError::Invalid(_))
    ));
    let expired = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(ISSUER)?,
        &old.metadata_xml().replacen(
            "entityID=",
            "validUntil=\"2000-01-01T00:00:00Z\" entityID=",
            1,
        ),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        alpha[1].replace_identity_provider(2, expired),
        Err(saml_rs::SamlError::Invalid(_))
    ));
    let retired = start(0, "/alpha/login").await?;
    let next = start(0, "/alpha/login").await?;
    assert!(alpha[1].replace_identity_provider(2, trusted(&new)?)?);
    assert!(!alpha[1].replace_identity_provider(1, trusted(&old)?)?);
    assert_eq!(
        post(1, acs, &retired.cookie, &response(&old, &peer, &retired)?).await?,
        400
    );
    assert_eq!(
        post(1, acs, &next.cookie, &response(&new, &peer, &next)?).await?,
        303
    );

    let beta_base = "https://sp.example.org/beta";
    let beta_peer = register(beta_base, options.provider(beta_base, credentials.clone())?)?;
    let beta_body = response(&old, &beta_peer, &other)?;
    let (left, right) = join!(
        post(0, "/beta/acs", &other.cookie, &beta_body),
        post(1, "/beta/acs", &other.cookie, &beta_body)
    );
    let mut outcomes = [left?, right?];
    outcomes.sort();
    assert_eq!(outcomes, [303, 400]);

    let unsolicited = register(
        base,
        ServiceProvider::builder(format!("{base}/metadata"))
            .acs_post(format!("{base}/unsolicited"))
            .build()?,
    )?;
    let issued = old
        .service_provider(&unsolicited)
        .initiate_login(assertion())
        .post()?;
    let message = encode(issued.post_form()?);
    let path = "/alpha/unsolicited";
    elapsed.store(0, std::sync::atomic::Ordering::Relaxed);
    registries[0].insert("/alpha", timed)?;
    assert_eq!(post(0, path, "", &message).await?, 400);
    assert_eq!(received.try_recv()?, saml_rs_web::Outcome::Failed);
    let behind = SystemTime::now() - Duration::from_secs(120);
    for (skew, expected) in [
        (saml_rs::ClockSkew::strict(), 400),
        (saml_rs::ClockSkew::five_minutes(), 200),
    ] {
        let receiver = super::provider(
            base,
            trusted(&old)?,
            SpSetup::new(credentials.clone())
                .login_options(options)
                .clock(move || behind)
                .clock_skew(skew),
        )?;
        registries[0].insert("/alpha", Arc::new(receiver))?;
        assert_eq!(post(0, path, "", &message).await?, expected);
    }
    registries[0].insert("/alpha", alpha[0].clone())?;
    assert_eq!(post(1, path, "", &message).await?, 400);
    assert_eq!(post(0, path, "", &message).await?, 200);
    assert!(alpha[0].replace_identity_provider(1, trusted(&overlap)?)?);
    assert!(alpha[1].replace_identity_provider(3, trusted(&overlap)?)?);
    assert_eq!(post(1, path, "", &message).await?, 400);

    let key = ReplayKey::SsoResponse(issued.id().clone());
    let deadline = SystemTime::now() + Duration::from_secs(60);
    assert!(matches!(
        alpha_cache.check_and_store(key.clone(), deadline),
        Err(saml_rs::SamlError::ReplayDetected { .. })
    ));
    beta_cache.check_and_store(key.clone(), deadline)?;
    replacement_cache.check_and_store(key, deadline)?;

    let logout = start(0, "/alpha/logout").await?;
    let mut replay = InMemoryReplayCache::new();
    let service = old.service_provider(&peer);
    let answer_logout = |logout: &Reply, replay: &mut InMemoryReplayCache| -> Result<_> {
        let request = service
            .receive_logout(
                old.validation_with_cache(replay)
                    .with_logout_request_fallback_max_age(Duration::from_secs(300)),
            )
            .redirect(&query(logout)?)?;
        let reply = service
            .respond_logout(&request, &Status::success())
            .redirect()?;
        let url = Url::parse(reply.redirect_url()?)?;
        let slo = format!("/alpha/slo?{}", url.query().ok_or("missing logout query")?);
        Ok((slo, reply.id().clone()))
    };
    let (slo, _) = answer_logout(&logout, &mut replay)?;
    let beta_slo = slo.replace("/alpha/", "/beta/");
    assert_eq!(send(1, &beta_slo, &logout.cookie, "").await?.status, 400);
    registries[1].insert("/alpha", replacement[1].clone())?;
    assert_eq!(send(1, &slo, &logout.cookie, "").await?.status, 400);
    registries[1].insert("/alpha", alpha[1].clone())?;
    assert_eq!(send(1, &slo, &logout.cookie, "").await?.status, 200);
    assert_eq!(send(0, &slo, &logout.cookie, "").await?.status, 400);
    let initiated = service.logout(&subject()?).redirect()?;
    let request = Url::parse(initiated.outbound.redirect_url()?)?;
    let raw = request.query().ok_or("missing logout request")?;
    let path = format!("/alpha/slo?{raw}");
    assert_eq!(start(1, &format!("/beta/slo?{raw}")).await?.status, 400);
    let answer = start(1, &path).await?;
    assert_eq!(answer.status, 303);
    service
        .finish_logout(
            &initiated.pending,
            old.validation_with_cache(&mut replay)
                .with_replay_retention(Duration::from_secs(3600)),
        )
        .redirect(
            Url::parse(&answer.location)?
                .query()
                .ok_or("missing answer")?,
        )?;
    assert_eq!(start(0, &path).await?.status, 400);
    assert_eq!(alpha_logouts.outstanding()?.len(), 1);
    assert!(beta_logouts.outstanding()?.is_empty());
    let instant = SystemTime::now();
    let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let clock = ticks.clone();
    let now =
        move || instant + Duration::from_secs(clock.load(std::sync::atomic::Ordering::Relaxed));
    let mut claims = Arc::new(Mutex::new(InMemoryReplayCache::with_clock(now.clone())));
    let receiver = super::provider(
        base,
        trusted(&old)?,
        SpSetup::new(credentials.clone())
            .login_options(options)
            .clock(now)
            .replay_retention(Duration::from_secs(30)),
    )?
    .with_stores(MemoryStore::new(1), claims.clone());
    registries[0].insert("/alpha", Arc::new(receiver))?;
    let logout = start(0, "/alpha/logout").await?;
    let (slo, id) = answer_logout(&logout, &mut replay)?;
    assert_eq!(send(0, &slo, &logout.cookie, "").await?.status, 200);
    let key = ReplayKey::LogoutResponse(id);
    let end = instant + Duration::from_secs(60);
    ticks.store(29, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        claims.check_and_store(key.clone(), end),
        Err(saml_rs::SamlError::ReplayDetected { .. })
    ));
    ticks.store(30, std::sync::atomic::Ordering::Relaxed);
    claims.check_and_store(key, end)?;
    registries[1].remove("/alpha")?;
    assert_eq!(start(1, "/beta/login").await?.status, 303);
    Ok(())
}
