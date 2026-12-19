#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]

use actix_web::{
    body::to_bytes,
    cookie::Cookie,
    http::{header, StatusCode},
    rt,
    test::TestRequest,
    web, HttpResponse,
};
use saml_rs::{
    AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId, IdentityProvider,
    IdpDescriptor, IdpValidationPolicy, InMemoryReplayCache, MetadataTrustPolicy, NameId,
    PrivateKeyPem, SpDescriptor, SsoAssertion, SsoOutcome,
};
use saml_rs_actix_web::{Idp, MemoryStore, Sp};
use std::{
    error::Error,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use url::Url;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const IDP: &str = "https://idp.example.test/metadata";
const BASE: &str = "https://sp.example.test/saml";

fn idp() -> TestResult<IdentityProvider> {
    let mut policy = IdpValidationPolicy::default();
    policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    Ok(IdentityProvider::builder(IDP)
        .sso_redirect("https://idp.example.test/sso")
        .slo_redirect("https://idp.example.test/slo")
        .validation(policy)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?)
}

fn sp() -> TestResult<Sp> {
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp()?.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(Sp::new(
        BASE.parse()?,
        peer,
        Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ),
    )?)
}

async fn descriptor(state: web::Data<Sp>) -> TestResult<SpDescriptor> {
    let xml = to_bytes(Sp::metadata(state).await.into_body()).await?;
    Ok(SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{BASE}/metadata"))?,
        std::str::from_utf8(&xml)?,
        MetadataTrustPolicy::Unverified,
    )?)
}

async fn start(state: web::Data<Sp>) -> actix_web::Result<HttpResponse> {
    Sp::login(
        state,
        TestRequest::get()
            .uri("/saml/login?return_to=/account")
            .to_http_request(),
    )
    .await
}

fn redirect(response: &HttpResponse) -> TestResult<Url> {
    Ok(Url::parse(
        response
            .headers()
            .get(header::LOCATION)
            .ok_or("missing redirect")?
            .to_str()?,
    )?)
}

fn assertion() -> SsoAssertion {
    SsoAssertion::new(
        NameId::email_address("alice@example.com"),
        SystemTime::now(),
    )
}

#[derive(Clone)]
struct Callback {
    cookie: Cookie<'static>,
    fields: Vec<(String, String)>,
}

impl Callback {
    async fn issue(state: web::Data<Sp>) -> TestResult<Self> {
        let peer = descriptor(state.clone()).await?;
        let login = start(state).await?;
        let cookie = login.cookies().next().ok_or("missing cookie")?.into_owned();
        let location = redirect(&login)?;
        let issuer = idp()?;
        let sp = issuer.service_provider(&peer);
        let request = sp.receive_login(Duration::from_secs(300)).redirect(
            location.query().ok_or("missing query")?,
            &mut InMemoryReplayCache::new(),
        )?;
        let response = sp.respond_login(&request, assertion()).post()?;
        let fields = response
            .post_form()?
            .fields()
            .iter()
            .map(|f| (f.name().to_owned(), f.value().to_owned()))
            .collect();
        Ok(Self { cookie, fields })
    }

    async fn finish(self, state: web::Data<Sp>) -> StatusCode {
        let request = TestRequest::post()
            .uri("/saml/acs")
            .cookie(self.cookie)
            .to_http_request();
        let result = Sp::acs(state, &request, web::Form(self.fields), async |login| {
            assert_eq!(login.session().name_id_value(), Some("alice@example.com"));
            Ok(login.redirect().finish())
        })
        .await;
        match result {
            Ok(response) => {
                assert_eq!(
                    response
                        .headers()
                        .get(header::LOCATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("https://sp.example.test/account")
                );
                response.status()
            }
            Err(err) => err.as_response_error().status_code(),
        }
    }
}

#[actix_web::test]
async fn replicas_share_capacity_and_only_one_can_finish_a_pending_login() -> TestResult {
    let pending = MemoryStore::new(1);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let replica = || -> TestResult<_> {
        Ok(web::Data::new(
            sp()?.with_stores(pending.clone(), replay.clone()),
        ))
    };
    let callback = Callback::issue(replica()?).await?;
    let full = start(replica()?)
        .await
        .unwrap_or_else(HttpResponse::from_error);
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    let first = rt::spawn(callback.clone().finish(replica()?));
    let second = rt::spawn(callback.finish(replica()?));
    let mut results = [first.await?, second.await?];
    results.sort();
    assert_eq!(results, [StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST]);
    Ok(())
}

#[actix_web::test]
async fn a_failed_replay_write_prevents_sign_in() -> TestResult {
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(0)));
    let state = web::Data::new(sp()?.with_stores(MemoryStore::new(1), replay));
    let callback = Callback::issue(state.clone()).await?;
    assert_eq!(
        callback.finish(state).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}

#[actix_web::test]
async fn idp_replicas_reject_replayed_requests_before_the_host_decides() -> TestResult {
    let state = web::Data::new(sp()?);
    let peer = descriptor(state.clone()).await?;
    let login = start(state).await?;
    let location = redirect(&login)?;
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let mut decisions = 0;
    for expected in [StatusCode::OK, StatusCode::FORBIDDEN] {
        let replica = Idp::new(idp()?, peer.clone()).with_replay_cache(replay.clone());
        let request = TestRequest::get().uri(location.as_str()).to_http_request();
        let response = Idp::sso(web::Data::new(replica), request, async |_| {
            decisions += 1;
            SsoOutcome::Success(assertion())
        })
        .await
        .unwrap_or_else(HttpResponse::from_error);
        assert_eq!(response.status(), expected);
    }
    assert_eq!(decisions, 1);
    Ok(())
}

#[cfg(feature = "redis")]
#[actix_web::test]
async fn unreachable_pending_storage_prevents_the_redirect() -> TestResult {
    let store = saml_rs_actix_web::RedisStore::new("redis://127.0.0.1:0/", "actix-test", 1)?;
    let state = web::Data::new(sp()?.with_stores(store.clone(), store));
    let response = start(state).await.unwrap_or_else(HttpResponse::from_error);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[cfg(feature = "redis")]
#[actix_web::test]
#[ignore = "requires SAML_RS_REDIS_URL pointing to a test database"]
async fn redis_restores_a_login_only_in_its_original_namespace() -> TestResult {
    let url = std::env::var("SAML_RS_REDIS_URL")?;
    let namespace = format!("actix-{:016x}", getrandom::u64()?);
    let replica = |name: &str| -> TestResult<_> {
        let store = saml_rs_actix_web::RedisStore::new(&url, name, 8)?;
        Ok(web::Data::new(sp()?.with_stores(store.clone(), store)))
    };
    let callback = Callback::issue(replica(&namespace)?).await?;
    assert_eq!(
        callback
            .clone()
            .finish(replica(&format!("{namespace}-other"))?)
            .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        callback.finish(replica(&namespace)?).await,
        StatusCode::SEE_OTHER
    );
    Ok(())
}

#[actix_web::test]
async fn another_replica_can_finish_a_signed_logout_once() -> TestResult {
    let pending = MemoryStore::new(1);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let replica = || -> TestResult<_> {
        Ok(web::Data::new(
            sp()?.with_stores(pending.clone(), replay.clone()),
        ))
    };
    let peer = descriptor(replica()?).await?;
    let subject = saml_rs::LogoutSubject::new(NameId::email_address("alice@example.com"))
        .with_session_index(saml_rs::SessionIndex::try_new("session")?);
    let start = Sp::logout(replica()?, subject).await?;
    let cookie = start.cookies().next().ok_or("missing cookie")?.into_owned();
    let issuer = idp()?;
    let service = issuer.service_provider(&peer);
    let mut cache = InMemoryReplayCache::new();
    let logout = service
        .receive_logout(
            issuer
                .validation_with_cache(&mut cache)
                .with_logout_request_fallback_max_age(Duration::from_secs(300)),
        )
        .redirect(redirect(&start)?.query().ok_or("missing logout query")?)?;
    let reply = service
        .respond_logout(&logout, &saml_rs::Status::success())
        .redirect()?;
    for expected in [StatusCode::OK, StatusCode::BAD_REQUEST] {
        let request = TestRequest::get()
            .uri(reply.redirect_url()?)
            .cookie(cookie.clone())
            .to_http_request();
        let result = Sp::slo(replica()?, request)
            .await
            .unwrap_or_else(HttpResponse::from_error);
        assert_eq!(result.status(), expected);
    }
    Ok(())
}
