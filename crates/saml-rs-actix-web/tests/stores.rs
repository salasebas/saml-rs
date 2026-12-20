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
    IdpDescriptor, IdpValidationPolicy, InMemoryReplayCache, LogoutSubject, MetadataTrustPolicy,
    NameId, OutstandingLogout, PrivateKeyPem, SpDescriptor, SsoAssertion, SsoOutcome, Status,
    SubordinateStatusCode,
};
use saml_rs_actix_web::{
    Idp, LogoutError, LogoutHooks, LogoutSessions, MemoryStore, Outcome, Sp, SpSetup, Stage,
    StoreError, VerifiedLogout,
};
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
    configured_sp(std::convert::identity)
}

fn configured_sp(configure: impl FnOnce(SpSetup) -> SpSetup) -> TestResult<Sp> {
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp()?.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(Sp::from_config(
        BASE.parse()?,
        peer,
        configure(SpSetup::new(Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ))),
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
    subject: LogoutSubject,
    cookie: Cookie<'static>,
    fields: Vec<(String, String)>,
}

impl Callback {
    async fn issue(state: web::Data<Sp>) -> TestResult<Self> {
        let peer = descriptor(state.clone()).await?;
        Self::from_login(peer, start(state).await?)
    }

    async fn operation(state: web::Data<Sp>, id: &str) -> TestResult<Self> {
        let peer = descriptor(state.clone()).await?;
        let login = Sp::login_with_context(
            state,
            TestRequest::get()
                .uri("/saml/login?return_to=/account")
                .to_http_request(),
            saml_rs::StartSso::redirect(),
            id.to_owned(),
        )
        .await?;
        for (_, value) in login.headers().iter() {
            assert!(!value.to_str()?.contains(id));
        }
        Self::from_login(peer, login)
    }

    fn from_login(peer: SpDescriptor, login: HttpResponse) -> TestResult<Self> {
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
        let subject = LogoutSubject::new(NameId::email_address("alice@example.com"))
            .with_session_index(response.session_index().ok_or("missing session")?.clone());
        Ok(Self {
            cookie,
            fields,
            subject,
        })
    }

    async fn finish(self, state: web::Data<Sp>) -> StatusCode {
        self.finish_operation(state, None).await
    }

    async fn finish_operation(self, state: web::Data<Sp>, expected: Option<&str>) -> StatusCode {
        let request = TestRequest::post()
            .uri("/saml/acs")
            .cookie(self.cookie)
            .to_http_request();
        let result = Sp::acs(state, &request, web::Form(self.fields), async |login| {
            assert_eq!(login.context_id(), expected);
            if let Some(id) = login.context_id() {
                let owner = match id {
                    "private-order-A" | "private-order-B" => "alice@example.com",
                    "private-order-C" => "bob@example.com",
                    _ => return Err(actix_web::error::ErrorForbidden("Unknown order")),
                };
                if login.session().name_id_value() != Some(owner) {
                    return Err(actix_web::error::ErrorForbidden("Order owner mismatch"));
                }
            }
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
    let other = web::Data::new(
        sp()?
            .with_connection("beta")?
            .with_stores(pending.clone(), replay.clone()),
    );
    assert_eq!(
        callback.clone().finish(other).await,
        StatusCode::BAD_REQUEST
    );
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

#[derive(Default)]
struct Records {
    active: Vec<LogoutSubject>,
    outstanding: Vec<OutstandingLogout>,
    completed: usize,
    revoked: usize,
}

#[derive(Clone, Default)]
struct Sessions(Arc<Mutex<Records>>);

impl LogoutSessions for Sessions {
    fn revoke(&self, logout: VerifiedLogout<'_>) -> Result<(), StoreError> {
        let issuer = EntityId::try_new(IDP).map_err(|e| StoreError::Unavailable(e.into()))?;
        let mut records = self.0.lock().map_err(|_| StoreError::Conflict)?;
        records.revoked += 1;
        records
            .active
            .retain(|subject| !logout.request().matches_sp_session(&issuer, subject));
        if let Some(record) = logout
            .outstanding_logout()
            .map_err(|e| StoreError::Unavailable(e.into()))?
        {
            records.outstanding.push(record);
        }
        Ok(())
    }

    fn outstanding(&self) -> Result<Vec<OutstandingLogout>, StoreError> {
        Ok(self
            .0
            .lock()
            .map_err(|_| StoreError::Conflict)?
            .outstanding
            .clone())
    }

    fn completed(&self) {
        if let Ok(mut records) = self.0.lock() {
            records.completed += 1;
        }
    }
}

#[actix_web::test]
async fn signed_peer_logout_revokes_once_and_blocks_only_the_matching_in_flight_login() -> TestResult
{
    let sessions = Sessions::default();
    let state = web::Data::new(sp()?.with_logout_hooks(LogoutHooks::new(sessions.clone())));
    let matching = Callback::issue(state.clone()).await?;
    let other = Callback::issue(state.clone()).await?;
    sessions.0.lock().map_err(|_| "sessions")?.active =
        vec![matching.subject.clone(), other.subject.clone()];
    let issuer = idp()?;
    let peer = descriptor(state.clone()).await?;
    let service = issuer.service_provider(&peer);
    let started = service.logout(&matching.subject).redirect()?;
    let request = || -> TestResult<_> {
        Ok(TestRequest::get()
            .uri(started.outbound.redirect_url()?)
            .to_http_request())
    };
    let answer = Sp::slo(state.clone(), request()?).await?;
    service
        .finish_logout(
            &started.pending,
            issuer
                .validation_with_cache(&mut InMemoryReplayCache::new())
                .with_replay_retention(Duration::from_secs(3600)),
        )
        .redirect(redirect(&answer)?.query().ok_or("missing answer")?)?;
    let replay = Sp::slo(state.clone(), request()?)
        .await
        .unwrap_or_else(HttpResponse::from_error);
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    {
        let records = sessions.0.lock().map_err(|_| "sessions")?;
        assert_eq!(records.revoked, 1);
        assert_eq!(records.active, std::slice::from_ref(&other.subject));
    }
    assert_eq!(
        matching.finish(state.clone()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(other.finish(state).await, StatusCode::SEE_OTHER);
    Ok(())
}

#[actix_web::test]
async fn local_logout_checks_origin_and_path_before_revoking_even_if_storage_is_full() -> TestResult
{
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let (send, events) = std::sync::mpsc::channel();
    let state = web::Data::new(sp()?.with_stores(MemoryStore::new(1), replay).on_event(
        move |event| {
            let _ = send.send((event.stage, event.outcome));
        },
    ));
    let login = Callback::issue(state.clone()).await?;
    let mut session = Some(login.subject);
    for (origin, path, status) in [
        ("https://evil.example", "/goodbye", StatusCode::FORBIDDEN),
        (
            "https://sp.example.test",
            "/one&return_to=/two",
            StatusCode::BAD_REQUEST,
        ),
        (
            "https://sp.example.test",
            "//evil.example",
            StatusCode::BAD_REQUEST,
        ),
        (
            "https://sp.example.test",
            "/goodbye",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let request = TestRequest::post()
            .uri(&format!("/saml/logout?return_to={path}"))
            .insert_header((header::ORIGIN, origin))
            .to_http_request();
        let result = Sp::local_logout(state.clone(), &request, async || Ok(session.take())).await;
        if status == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(result?.status(), status);
            assert!(session.is_none());
        } else {
            assert_eq!(
                result.unwrap_or_else(HttpResponse::from_error).status(),
                status
            );
            assert!(session.is_some());
        }
    }
    let req = TestRequest::post()
        .uri("/saml/logout")
        .insert_header((header::ORIGIN, "https://sp.example.test"))
        .to_http_request();
    assert_eq!(
        Sp::local_logout(state, &req, async || Ok(session.take()))
            .await?
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Started),
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::StorageFailed),
            (Stage::Logout, Outcome::LocalLogout)
        ]
    );
    Ok(())
}

#[actix_web::test]
async fn only_complete_logout_notifies_and_redirects_to_the_saved_path() -> TestResult {
    let issuer = idp()?;
    for (status, expected) in [
        (
            Status::success().with_subordinate(SubordinateStatusCode::partial_logout()),
            StatusCode::FORBIDDEN,
        ),
        (
            Status::responder().with_subordinate(SubordinateStatusCode::partial_logout()),
            StatusCode::FORBIDDEN,
        ),
        (Status::responder(), StatusCode::BAD_REQUEST),
        (Status::success(), StatusCode::SEE_OTHER),
        (Status::success(), StatusCode::OK),
    ] {
        let sessions = Sessions::default();
        let mut state = sp()?.with_logout_hooks(LogoutHooks::new(sessions.clone()));
        let (send, rendered) = std::sync::mpsc::channel();
        if expected != StatusCode::SEE_OTHER {
            state = state.on_logout_complete(move |target| {
                let _ = send.send(target);
                HttpResponse::Ok()
                    .cookie(Cookie::new("notice", "done"))
                    .body("Goodbye")
            });
        }
        let state = web::Data::new(state);
        let peer = descriptor(state.clone()).await?;
        let service = issuer.service_provider(&peer);
        let req = TestRequest::post()
            .uri("/saml/logout?return_to=/goodbye")
            .insert_header((header::ORIGIN, "https://sp.example.test"))
            .to_http_request();
        let subject = LogoutSubject::new(NameId::email_address("alice@example.com"))
            .with_session_index(saml_rs::SessionIndex::try_new("session")?);
        let start = Sp::local_logout(state.clone(), &req, async || Ok(Some(subject))).await?;
        let cookie = start.cookies().next().ok_or("missing cookie")?.into_owned();
        let logout = service
            .receive_logout(
                issuer
                    .validation_with_cache(&mut InMemoryReplayCache::new())
                    .with_logout_request_fallback_max_age(Duration::from_secs(300)),
            )
            .redirect(redirect(&start)?.query().ok_or("missing request")?)?;
        let reply = service.respond_logout(&logout, &status).redirect()?;
        let url = reply.redirect_url()?;
        for (uri, code, consumed) in [
            (
                format!("{url}&SAMLRequest=x"),
                StatusCode::BAD_REQUEST,
                false,
            ),
            (
                url.replace("/slo?", "/other?"),
                StatusCode::BAD_REQUEST,
                false,
            ),
            (url.to_string(), expected, true),
            (url.to_string(), StatusCode::BAD_REQUEST, false),
        ] {
            let request = TestRequest::get()
                .uri(&uri)
                .cookie(cookie.clone())
                .to_http_request();
            let result = Sp::slo(state.clone(), request)
                .await
                .unwrap_or_else(|error| {
                    let Some(failure) = error.as_error::<LogoutError>() else {
                        return HttpResponse::from_error(error);
                    };
                    let page = match failure.outcome() {
                        Outcome::PartialLogout => "Some sessions remain active",
                        Outcome::PeerRefused => "Sign-out declined",
                        _ => "Sign-out failed",
                    };
                    error.error_response().set_body(page).map_into_boxed_body()
                });
            assert_eq!(result.status(), code);
            assert_eq!(result.cookies().any(|c| c.name() == cookie.name() && c.max_age() == Some(time::Duration::ZERO)), consumed);
            if code == StatusCode::OK {
                assert!(result
                    .cookies()
                    .any(|c| c.name() == "notice" && c.value() == "done"));
                assert_eq!(to_bytes(result.into_body()).await?, "Goodbye");
            } else if consumed && code == StatusCode::FORBIDDEN {
                assert_eq!(
                    to_bytes(result.into_body()).await?,
                    "Some sessions remain active"
                );
            } else if consumed && code == StatusCode::BAD_REQUEST {
                assert_eq!(to_bytes(result.into_body()).await?, "Sign-out declined");
            } else if code == StatusCode::SEE_OTHER {
                assert_eq!(
                    redirect(&result)?.as_str(),
                    "https://sp.example.test/goodbye"
                );
            }
        }
        assert_eq!(
            sessions.0.lock().map_err(|_| "sessions")?.completed,
            usize::from(expected.is_success() || expected.is_redirection())
        );
        let targets = rendered.try_iter().collect::<Vec<_>>();
        if expected == StatusCode::OK {
            assert_eq!(
                targets,
                [Some(Url::parse("https://sp.example.test/goodbye")?)]
            );
        } else {
            assert!(targets.is_empty());
        }
    }
    Ok(())
}

#[path = "../../saml-rs-web/examples_support/sessions.rs"]
mod sessions;

#[actix_web::test]
async fn logout_between_validation_and_commit_blocks_only_the_affected_connection() -> TestResult {
    let sessions = sessions::Sessions::default();
    let independent = sessions::Sessions::default();
    let state = web::Data::new(sp()?.with_logout_hooks(LogoutHooks::new(sessions.clone())));
    let login = Callback::issue(state.clone()).await?;
    let started = idp()?
        .service_provider(&descriptor(state.clone()).await?)
        .logout(&login.subject)
        .redirect()?;
    let logout = TestRequest::get()
        .uri(started.outbound.redirect_url()?)
        .to_http_request();
    let req = TestRequest::post()
        .uri("/saml/acs")
        .cookie(login.cookie)
        .to_http_request();
    Sp::acs(
        state.clone(),
        &req,
        web::Form(login.fields),
        async |verified| {
            let session = verified.session();
            let unavailable = actix_web::error::ErrorServiceUnavailable;
            sessions
                .insert("existing".into(), session)
                .map_err(unavailable)?;
            assert_eq!(
                Sp::slo(state, logout).await?.status(),
                StatusCode::SEE_OTHER
            );
            assert!(!sessions.contains_key("existing").map_err(unavailable)?);
            assert!(matches!(
                sessions.insert("late".into(), session),
                Err(StoreError::Conflict)
            ));
            independent
                .insert("other".into(), session)
                .map_err(unavailable)?;
            Ok(HttpResponse::Forbidden().finish())
        },
    )
    .await?;
    assert_eq!(sessions.len()?, 0);
    assert_eq!(sessions.completions(), 0);
    assert_eq!(independent.remove("other")?, Some(login.subject));
    Ok(())
}

#[actix_web::test]
async fn unavailable_sessions_refuse_login_and_send_a_signed_logout_failure() -> TestResult {
    struct Unavailable;

    impl LogoutSessions for Unavailable {
        fn outstanding(&self) -> Result<Vec<OutstandingLogout>, StoreError> {
            Err(StoreError::Unavailable("session store offline".into()))
        }

        fn revoke(&self, _: VerifiedLogout<'_>) -> Result<(), StoreError> {
            Err(StoreError::Unavailable("session store offline".into()))
        }
    }

    let (send, events) = std::sync::mpsc::channel();
    let state = web::Data::new(
        sp()?
            .with_logout_hooks(LogoutHooks::new(Unavailable))
            .on_event(move |event| {
                let _ = send.send((event.stage, event.outcome));
            }),
    );
    let login = Callback::issue(state.clone()).await?;
    let issuer = idp()?;
    let peer = descriptor(state.clone()).await?;
    let service = issuer.service_provider(&peer);
    let started = service.logout(&login.subject).redirect()?;
    assert_eq!(
        login.finish(state.clone()).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let req = TestRequest::get()
        .uri(started.outbound.redirect_url()?)
        .to_http_request();
    let answer = Sp::slo(state, req).await?;
    let result = service
        .finish_logout(
            &started.pending,
            issuer
                .validation_with_cache(&mut InMemoryReplayCache::new())
                .with_replay_retention(Duration::from_secs(3600)),
        )
        .redirect(redirect(&answer)?.query().ok_or("missing answer")?);
    assert!(
        matches!(result, Err(saml_rs::SamlError::StatusNotSuccess { status, status_message: None, .. }) if status == Status::responder())
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::StorageFailed),
            (Stage::Slo, Outcome::StorageFailed),
        ]
    );
    Ok(())
}

#[actix_web::test]
async fn a_signed_reply_to_an_expired_request_reports_refusal_without_revocation() -> TestResult {
    let sessions = Sessions::default();
    let (send, events) = std::sync::mpsc::channel();
    let state = web::Data::new(
        sp()?
            .with_logout_hooks(LogoutHooks::new(sessions.clone()))
            .on_event(move |event| {
                let _ = send.send((event.stage, event.outcome));
            }),
    );
    let issuer = idp()?.with_clock(|| SystemTime::now() - Duration::from_secs(3600));
    let peer = descriptor(state.clone()).await?;
    let subject = LogoutSubject::new(NameId::email_address("alice@example.com"));
    let started = issuer.service_provider(&peer).logout(&subject).redirect()?;
    let req = TestRequest::get()
        .uri(started.outbound.redirect_url()?)
        .to_http_request();
    let response = Sp::slo(state, req).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(sessions.0.lock().map_err(|_| "sessions")?.revoked, 0);
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [(Stage::Slo, Outcome::RequestRefused)]
    );
    Ok(())
}

#[actix_web::test]
async fn busy_acs_preserves_the_attempt_until_failed_verification_releases_capacity() -> TestResult
{
    use futures_util::FutureExt;

    let sessions = Sessions::default();
    let state = web::Data::new(
        configured_sp(|setup| setup.concurrency(1))?
            .with_logout_hooks(LogoutHooks::new(sessions.clone())),
    );
    let mut bad = Callback::operation(state.clone(), "invalid-response").await?;
    bad.fields
        .iter_mut()
        .find(|(name, _)| name == "SAMLResponse")
        .ok_or("missing response")?
        .1 = "invalid".into();
    let retry = Callback::issue(state.clone()).await?;
    let mut verifying = std::pin::pin!(bad.finish(state.clone()));
    {
        let _lock = sessions.0.lock().map_err(|_| "sessions")?;
        assert!(verifying.as_mut().now_or_never().is_none());
        assert_eq!(
            retry.clone().finish(state.clone()).now_or_never(),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
    }
    assert_eq!(verifying.await, StatusCode::BAD_REQUEST);
    assert_eq!(retry.finish(state).await, StatusCode::SEE_OTHER);
    Ok(())
}

#[actix_web::test]
async fn pending_cookie_and_attempt_expire_at_the_configured_second() -> TestResult {
    use std::sync::atomic::{AtomicU64, Ordering};

    let now = SystemTime::now();
    let elapsed = Arc::new(AtomicU64::new(0));
    let clock = elapsed.clone();
    let state = web::Data::new(configured_sp(|setup| {
        setup
            .pending_lifetime(Duration::from_secs(15))
            .clock(move || now + Duration::from_secs(clock.load(Ordering::Relaxed)))
    })?);
    let valid = Callback::issue(state.clone()).await?;
    let expired = Callback::operation(state.clone(), "expired-operation").await?;
    assert_eq!(valid.cookie.max_age(), Some(time::Duration::seconds(15)));
    elapsed.store(14, Ordering::Relaxed);
    assert_eq!(valid.finish(state.clone()).await, StatusCode::SEE_OTHER);
    elapsed.store(15, Ordering::Relaxed);
    assert_eq!(expired.finish(state).await, StatusCode::BAD_REQUEST);
    Ok(())
}

#[actix_web::test]
async fn private_context_follows_the_verified_attempt_across_replicas() -> TestResult {
    let pending = MemoryStore::new(2);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let replica = |tenant| -> TestResult<_> {
        Ok(web::Data::new(
            sp()?
                .with_connection(tenant)?
                .with_stores(pending.clone(), replay.clone()),
        ))
    };
    let state = replica("alpha")?;
    let invalid = Sp::login_with_context(
        state.clone(),
        TestRequest::get().to_http_request(),
        saml_rs::StartSso::redirect(),
        String::new(),
    )
    .await
    .unwrap_or_else(HttpResponse::from_error);
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert!(invalid.cookies().next().is_none());
    let first = Callback::operation(state.clone(), "private-order-A").await?;
    let second = Callback::operation(state, "private-order-B").await?;
    let mut swapped = first.clone();
    swapped.cookie.set_value(second.cookie.value().to_owned());
    assert_eq!(
        swapped.finish(replica("alpha")?).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        first.clone().finish(replica("beta")?).await,
        StatusCode::BAD_REQUEST
    );
    for (callback, order) in [(second, "private-order-B"), (first, "private-order-A")] {
        assert_eq!(
            callback
                .clone()
                .finish_operation(replica("alpha")?, Some(order))
                .await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            callback.finish(replica("alpha")?).await,
            StatusCode::BAD_REQUEST
        );
    }
    let denied = Callback::operation(replica("alpha")?, "private-order-C").await?;
    assert_eq!(
        denied
            .finish_operation(replica("alpha")?, Some("private-order-C"))
            .await,
        StatusCode::FORBIDDEN
    );
    Ok(())
}
