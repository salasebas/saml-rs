#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]

#[path = "../../saml-web/tests_support/correlation.rs"]
mod correlation;
#[path = "../examples/browser/demo.rs"]
mod demo;
use demo::{alice, form, post, provider, service, trusted, TestResult, BASE, ISSUER};
use saml_rs::{
    EntityId, ForceAuthn, IdentityProvider, IdpDescriptor, MetadataTrustPolicy, RelayState,
    ServiceProvider, SsoOutcome, SsoResponseBinding, StartSso,
};
use saml_warp::{Idp, LoginOptions};
use std::sync::Arc;
use tower_service::Service as _;
use url::form_urlencoded;
use warp::{
    http::{header, HeaderValue, StatusCode},
    test::request,
    Filter, Reply,
};

#[tokio::test]
async fn browser_posts_to_the_selected_binding_once() -> TestResult {
    let sp = service(
        LoginOptions::default()
            .without_single_logout_service()
            .allow_simple_sign()
            .allow_unsolicited_login(),
    )?;
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp = Arc::new(
        Idp::with_mount(ISSUER.parse()?, provider()?, peer)?.allow_simple_sign_responses(),
    );
    let issuer = warp::path("company").and(idp.sso(|req, _| async move {
        assert_eq!(req.message().force_authn(), Some(ForceAuthn::Required));
        SsoOutcome::Success(alice())
    }));
    for (options, path) in [
        (StartSso::redirect(), "sso"),
        (StartSso::post(), "post"),
        (StartSso::simple_sign(), "simple"),
    ] {
        for (binding, leaf) in [
            (SsoResponseBinding::Post, "acs"),
            (SsoResponseBinding::SimpleSign, "simple-sign"),
        ] {
            let login = sp.login_with(
                options
                    .clone()
                    .response_binding(binding)
                    .force_authn(ForceAuthn::Required)
                    .relay_state(RelayState::try_new("caller")?),
            );
            let app = warp::path!("org" / "auth" / ..).and(
                login
                    .or(sp.acs(|login| async move {
                        assert_eq!(login.context_id(), None);
                        login.redirect()
                    }))
                    .or(sp.simple_sign_acs(|login| async move {
                        assert_eq!(login.context_id(), None);
                        login.redirect()
                    })?)
                    .or(sp.unsolicited_acs(|_| async { StatusCode::NO_CONTENT.into_response() })?),
            );
            let start = request()
                .path("/org/auth/login?return_to=/account")
                .reply(&app)
                .await;
            let cookie = start.headers()[header::SET_COOKIE]
                .to_str()?
                .split_once(';')
                .ok_or("missing cookie")?
                .0;
            let response = if path == "sso" {
                let url = url::Url::parse(start.headers()[header::LOCATION].to_str()?)?;
                request()
                    .path(&url[url::Position::BeforePath..])
                    .reply(&issuer)
                    .await
            } else {
                let body = form(start.body(), &format!("{ISSUER}/{path}"))?;
                assert!(!body.contains("RelayState=caller"));
                let send = || post(&format!("/company/{path}"), &body);
                if leaf == "simple-sign" && path == "simple" {
                    let disabled = Arc::new(Idp::with_mount(
                        ISSUER.parse()?,
                        provider()?,
                        trusted(std::str::from_utf8(metadata.body())?)?,
                    )?);
                    let routes = warp::path("company")
                        .and(disabled.sso(|_, _| async { SsoOutcome::Success(alice()) }));
                    assert_eq!(send().reply(&routes).await.status(), 403);
                    assert_eq!(
                        post("/company/post", &body).reply(&issuer).await.status(),
                        400
                    );
                }
                send().reply(&issuer).await
            };
            let answer = form(response.body(), &format!("{BASE}/{leaf}"))?;
            if leaf == "simple-sign" {
                assert_eq!(
                    post("/org/auth/acs", &answer)
                        .header("cookie", cookie)
                        .reply(&app)
                        .await
                        .status(),
                    400
                );
            }
            assert_eq!(
                post("/org/auth/unsolicited", &answer)
                    .header("cookie", cookie)
                    .reply(&app)
                    .await
                    .status(),
                400
            );
            let path = format!("/org/auth/{leaf}");
            assert_eq!(
                post(&path, &format!("{answer}&RelayState=other"))
                    .header("cookie", cookie)
                    .reply(&app)
                    .await
                    .status(),
                400
            );
            let finish = || post(&path, &answer);
            assert_eq!(finish().reply(&app).await.status(), 403);
            let complete = || finish().header("cookie", cookie);
            let result = complete().reply(&app).await;
            assert_eq!(result.status(), 303);
            assert_eq!(
                result.headers()[header::LOCATION],
                "https://app.example/account"
            );
            assert_eq!(complete().reply(&app).await.status(), 400);
        }
    }
    Ok(())
}

#[tokio::test]
async fn unsolicited_login_requires_a_separate_account_policy_and_rejects_replay() -> TestResult {
    let disabled = service(LoginOptions::default())?;
    assert!(matches!(disabled
        .unsolicited_acs(|_| async { StatusCode::OK.into_response() })
,Err(saml_rs::SamlError::Invalid(reason)) if reason == "unsolicited login is disabled"));
    assert!(matches!(disabled
        .simple_sign_acs(|login| async move { login.redirect() })
,Err(saml_rs::SamlError::Invalid(reason)) if reason == "SimpleSign is disabled"));
    let sp = service(LoginOptions::default().allow_unsolicited_login())?;
    let app = warp::path!("org" / "auth" / ..)
        .and(
            sp.login()
                .or(sp.acs(|login| async move { login.redirect() }))
                .or(sp.unsolicited_acs(|session| async move {
                    if session.name_id_value() == Some("alice@example.org") {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        StatusCode::FORBIDDEN.into_response()
                    }
                })?),
        )
        .or(warp::any().map(|| "granted"));
    assert_eq!(
        request()
            .path("/org/auth/login?return_to=%2f%2fother.example")
            .reply(&app)
            .await
            .status(),
        400
    );
    let endpoint = format!("{BASE}/unsolicited");
    let target = ServiceProvider::builder(format!("{BASE}/metadata"))
        .acs_post(endpoint)
        .build()?;
    let peer = trusted(target.metadata_xml())?;
    let idp = IdentityProvider::new(provider()?);
    let response = idp
        .service_provider(&peer)
        .initiate_login(alice())
        .relay_state(RelayState::try_new("https://other.example/")?)
        .post()?;
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            response
                .post_form()?
                .fields()
                .iter()
                .map(|f| (f.name(), f.value())),
        )
        .finish();
    assert_eq!(post("/org/auth/acs", &body).reply(&app).await.status(), 400);
    let send = || post("/org/auth/unsolicited", &body);
    let result = send().reply(&app).await;
    assert_eq!(result.status(), 204);
    assert!(!result.headers().contains_key(header::LOCATION));
    assert_eq!(send().reply(&app).await.status(), 400);
    Ok(())
}

#[tokio::test]
async fn unsigned_request_gets_a_signed_refusal_before_the_host_decides() -> TestResult {
    use saml_rs::{
        AuthnRequestSigningPolicy, InMemoryReplayCache, Inbound, SpValidationPolicy, Status,
        SubordinateStatusCode,
    };
    let mut policy = SpValidationPolicy::default();
    policy.authn_request_signing = AuthnRequestSigningPolicy::DoNotSign;
    let sp = ServiceProvider::builder(format!("{BASE}/metadata"))
        .validation(policy)
        .acs_post(format!("{BASE}/acs"))
        .build()?;
    let peer = trusted(sp.metadata_xml())?;
    assert!(
        matches!(Idp::with_mount("https://issuer.example/other".parse()?, provider()?, peer), Err(saml_rs::SamlError::Invalid(reason)) if reason == "invalid SSO mount path")
    );
    let idp = Arc::new(Idp::with_mount(
        ISSUER.parse()?,
        provider()?,
        trusted(sp.metadata_xml())?,
    )?);
    let issuer = warp::path("company").and(idp.sso(|_, _| async { SsoOutcome::Success(alice()) }));
    let metadata = request().path("/metadata").reply(&idp.metadata()).await;
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{ISSUER}/metadata"))?,
        std::str::from_utf8(metadata.body())?,
        MetadataTrustPolicy::Unverified,
    )?;
    let login = sp.identity_provider(&descriptor).login().post()?;
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            login
                .outbound
                .post_form()?
                .fields()
                .iter()
                .map(|f| (f.name(), f.value())),
        )
        .finish();
    let result = post("/company/post", &body).reply(&issuer).await;
    let answer = form(result.body(), &format!("{BASE}/acs"))?;
    let input = Inbound::post_pairs(form_urlencoded::parse(answer.as_bytes()));
    let error = sp
        .identity_provider(&descriptor)
        .finish_login(&login.pending)
        .inbound(input, &mut InMemoryReplayCache::new())
        .err()
        .ok_or("unexpected success")?;
    assert_eq!(
        error.status(),
        Some(&Status::requester().with_subordinate(SubordinateStatusCode::request_denied()))
    );
    Ok(())
}

#[tokio::test]
async fn a_live_attempt_cannot_turn_an_unsolicited_response_into_a_reply() -> TestResult {
    let sp = service(LoginOptions::default().allow_unsolicited_login())?;
    let app = warp::path!("org" / "auth" / ..).and(
        sp.login()
            .or(sp.acs(|login| async move { login.redirect() }))
            .or(sp.unsolicited_acs(|_| async { StatusCode::NO_CONTENT.into_response() })?),
    );
    let start = request().path("/org/auth/login").reply(&app).await;
    let cookie = start.headers()[header::SET_COOKIE]
        .to_str()?
        .split_once(';')
        .ok_or("missing cookie")?
        .0;
    let url = url::Url::parse(start.headers()[header::LOCATION].to_str()?)?;
    let relay = url
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .ok_or("missing RelayState")?
        .1;
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp = IdentityProvider::new(provider()?);
    let response = idp
        .service_provider(&peer)
        .initiate_login(alice())
        .relay_state(RelayState::try_new(relay)?)
        .post()?;
    let fields = response.post_form()?;
    assert_eq!(fields.action().as_str(), format!("{BASE}/acs"));
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.fields().iter().map(|f| (f.name(), f.value())))
        .finish();
    assert_eq!(
        post("/org/auth/acs", &body)
            .header("cookie", cookie)
            .reply(&app)
            .await
            .status(),
        400
    );
    Ok(())
}

#[tokio::test]
async fn grouped_routes_match_manual_registration() -> TestResult {
    use saml_rs::LogoutBinding::{Post, Redirect, SimpleSign};
    let deny = |_: saml_warp::VerifiedLogin| async { StatusCode::FORBIDDEN.into_response() };
    let nested = warp::path("outer").and(service(LoginOptions::default())?.routes(deny)?);
    assert_eq!(
        request()
            .path("/outer/org/auth/login")
            .reply(&nested)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    for binding in [None, Some(Redirect), Some(Post), Some(SimpleSign)] {
        let options = binding.map_or_else(LoginOptions::default, |b| {
            LoginOptions::default().with_logout_binding(b)
        });
        let sp = service(options)?;
        let login = sp
            .metadata()
            .or(sp.login())
            .unify()
            .or(sp.acs(deny))
            .unify();
        let (manual, grouped) = if binding.is_some() {
            (
                login.or(sp.slo()).unify().boxed(),
                sp.routes_with_logout(deny)?,
            )
        } else {
            (login.boxed(), sp.routes(deny)?)
        };
        let metadata = request().path("/org/auth/metadata").reply(&grouped).await;
        let xml = std::str::from_utf8(metadata.body())?;
        let peer = trusted(xml)?;
        assert_eq!(
            roxmltree::Document::parse(xml)?
                .descendants()
                .filter(|node| node.has_tag_name("SingleLogoutService"))
                .count(),
            1
        );
        assert_eq!(
            peer.single_logout_location(binding.unwrap_or(Redirect))?
                .as_ref()
                .map(|url| url.as_str()),
            Some("https://app.example/org/auth/slo")
        );
        let manual = warp::path!("org" / "auth" / ..).and(manual);
        for path in [
            "/org/auth/metadata",
            "/org/auth/login",
            "/org/auth/acs",
            "/org/auth/acs/",
            "/org/auth/slo",
            "/org/auth/logout",
            "/org/auth/unsolicited",
            "/org/auth/simple-sign",
            "/org/auth/artifact",
            "/other/login",
            "/other/metadata",
        ] {
            for method in ["GET", "HEAD", "POST"] {
                let send = || request().method(method).path(path);
                assert_eq!(
                    send().reply(&grouped).await.status(),
                    send().reply(&manual).await.status(),
                    "{method} {path} {binding:?}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn login_only_metadata_matches_the_mounted_routes() -> TestResult {
    let sp = service(
        LoginOptions::default()
            .without_single_logout_service()
            .with_logout_binding(saml_rs::LogoutBinding::Post),
    )?;
    let deny = |_: saml_warp::VerifiedLogin| async { StatusCode::FORBIDDEN.into_response() };
    let routes = sp.routes(deny)?;
    let metadata = request().path("/org/auth/metadata").reply(&routes).await;
    let xml = std::str::from_utf8(metadata.body())?;
    trusted(xml)?;
    assert!(!xml.contains("SingleLogoutService"));
    assert!(xml.contains("https://app.example/org/auth/acs"));
    for method in ["GET", "POST"] {
        assert_eq!(
            request()
                .method(method)
                .path("/org/auth/slo")
                .reply(&routes)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    assert!(matches!(
        sp.routes_with_logout(deny),
        Err(saml_rs::SamlError::MissingMetadata(service)) if service == "SingleLogoutService"
    ));
    Ok(())
}

#[tokio::test]
async fn pending_slot_and_cookie_expire_together() -> TestResult {
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, SystemTime},
    };
    let now = SystemTime::now();
    let elapsed = Arc::new(AtomicU64::new(0));
    let clock = elapsed.clone();
    let setup = saml_warp::SpSetup::new(demo::credentials())
        .pending_lifetime(Duration::from_secs(7))
        .clock(move || now + Duration::from_secs(clock.load(Ordering::Relaxed)));
    let sp = Arc::new(demo::configured(setup)?.with_stores(
        saml_warp::MemoryStore::new(1),
        Arc::new(std::sync::Mutex::new(saml_rs::InMemoryReplayCache::new())),
    ));
    let login = sp.login();
    let start = || request().path("/login").reply(&login);
    let first = start().await;
    assert!(first.headers()[header::SET_COOKIE]
        .to_str()?
        .contains("; Max-Age=7;"));
    elapsed.store(6, Ordering::Relaxed);
    assert_eq!(start().await.status(), 503);
    elapsed.store(7, Ordering::Relaxed);
    assert_eq!(start().await.status(), 303);
    Ok(())
}

#[tokio::test]
async fn busy_connection_keeps_the_callback_retryable_and_releases_failed_work() -> TestResult {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Mutex,
        },
        time::{Duration, SystemTime},
    };
    let block = Arc::new(AtomicBool::new(false));
    let armed = block.clone();
    let (entered, waiting) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let paused = Mutex::new(paused);
    let setup = saml_warp::SpSetup::new(demo::credentials())
        .concurrency(1)
        .clock(move || {
            if armed.swap(false, Ordering::Relaxed) {
                let _ = entered.send(());
                if let Ok(rx) = paused.lock() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
            SystemTime::now()
        });
    let sp = Arc::new(demo::configured(setup)?.with_connection("org")?);
    let app = sp.routes(|login| async move { login.redirect() })?;
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp = Arc::new(Idp::with_mount(ISSUER.parse()?, provider()?, peer)?);
    let issuer = warp::path("company").and(idp.sso(|_, _| async { SsoOutcome::Success(alice()) }));
    let start = request().path("/org/auth/login").reply(&app).await;
    let cookie = start.headers()[header::SET_COOKIE]
        .to_str()?
        .split_once(';')
        .ok_or("missing cookie")?
        .0;
    let url = url::Url::parse(start.headers()[header::LOCATION].to_str()?)?;
    let response = request()
        .path(&url[url::Position::BeforePath..])
        .reply(&issuer)
        .await;
    let answer = form(response.body(), &format!("{BASE}/acs"))?;
    let complete = || {
        post("/org/auth/acs", &answer)
            .header("cookie", cookie)
            .reply(&app)
    };

    block.store(true, Ordering::Relaxed);
    let login = sp.login();
    let job = tokio::spawn(async move { request().path("/login").reply(&login).await });
    tokio::task::spawn_blocking(move || waiting.recv_timeout(Duration::from_secs(5))).await??;
    assert_eq!(complete().await.status(), 503);
    let resolve = sp.resolve();
    let soap = || {
        request()
            .method("POST")
            .path("/resolve")
            .header("content-type", "text/xml")
            .body("bad")
            .reply(&resolve)
    };
    assert_eq!(soap().await.status(), 503);
    resume.send(())?;
    assert_eq!(job.await?.status(), 303);
    assert_eq!(soap().await.status(), 403);
    assert_eq!(complete().await.status(), 303);
    assert_eq!(complete().await.status(), 400);
    Ok(())
}

#[tokio::test]
async fn body_limits_reject_oversize_and_stalled_callbacks() -> TestResult {
    use saml_warp::{BodyLimits, SpSetup};
    use std::time::Duration;
    use tower_service::Service;
    for (bytes, deadline) in [
        (0, None),
        (usize::MAX, None),
        (1, Some(Duration::ZERO)),
        (1, Some(Duration::MAX)),
    ] {
        assert!(matches!(
            BodyLimits::new(bytes, deadline),
            Err(saml_rs::SamlError::Invalid(_))
        ));
    }
    let limits = BodyLimits::new(4, Some(Duration::from_millis(20)))?;
    let sp =
        Arc::new(demo::configured(SpSetup::new(demo::credentials()))?.with_body_limits(limits));
    let app = sp.routes(|login| async move { login.redirect() })?;
    assert_eq!(
        post("/org/auth/acs", "abcd").reply(&app).await.status(),
        400
    );
    assert_eq!(
        post("/org/auth/acs", "abcde").reply(&app).await.status(),
        413
    );
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp =
        Arc::new(Idp::with_mount(ISSUER.parse()?, provider()?, peer)?.with_body_limits(limits));
    let soap = request()
        .method("POST")
        .path("/resolve")
        .header("content-type", "text/xml")
        .body("abcde")
        .reply(&idp.resolve())
        .await;
    assert_eq!(soap.status(), 413);
    let stalled =
        futures_util::stream::pending::<Result<http_body::Frame<&'static [u8]>, std::io::Error>>();
    let req = warp::http::Request::post("/org/auth/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(http_body_util::StreamBody::new(stalled))?;
    let response =
        tokio::time::timeout(Duration::from_secs(2), warp::service(app).call(req)).await??;
    assert_eq!(response.status(), 408);
    Ok(())
}

#[tokio::test]
async fn private_operations_follow_only_their_verified_login() -> TestResult {
    use std::{
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex,
        },
        time::{Duration, SystemTime},
    };
    let now = SystemTime::now();
    let elapsed = Arc::new(AtomicU64::new(0));
    let pending = saml_warp::MemoryStore::new(8);
    let replay = Arc::new(Mutex::new(saml_rs::InMemoryReplayCache::new()));
    let tenant = |name: &str| -> TestResult<_> {
        let clock = elapsed.clone();
        let setup = saml_warp::SpSetup::new(demo::credentials())
            .pending_lifetime(Duration::from_secs(7))
            .clock(move || now + Duration::from_secs(clock.load(Ordering::Relaxed)));
        Ok(Arc::new(
            demo::configured(setup)?
                .with_connection(name)?
                .with_stores(pending.clone(), replay.clone()),
        ))
    };
    let sp = tenant("current")?;
    let other = tenant("other")?.acs(|_| async { StatusCode::OK.into_response() });
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp = Arc::new(Idp::with_mount(ISSUER.parse()?, provider()?, peer)?);
    let issuer = warp::path("company").and(idp.sso(|_, _| async { SsoOutcome::Success(alice()) }));

    let operations = [
        ("private-export", "alice@example.org"),
        ("private-order", "alice@example.org"),
        ("private-invoice", "bob@example.org"),
    ];
    let context = warp::header::<usize>("x-operation").and_then(move |index: usize| async move {
        operations
            .get(index)
            .map(|(id, _)| id.to_string())
            .ok_or_else(warp::reject::not_found)
    });
    let invalid = sp.login_with_context(StartSso::post(), warp::any().map(|| "x".repeat(1025)));
    let rejected = request().path("/login").reply(&invalid).await;
    assert_eq!(rejected.status(), 400);
    assert!(!rejected.headers().contains_key(header::SET_COOKIE));
    let login = sp.login_with_context(StartSso::post(), context);
    let (recorded, seen) = std::sync::mpsc::channel();
    let acs = tenant("current")?.acs(move |login| {
        let recorded = recorded.clone();
        async move {
            let Some(id) = login.context_id() else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            assert!(recorded.send(id.to_owned()).is_ok());
            if operations
                .iter()
                .any(|&(key, owner)| key == id && login.session().name_id_value() == Some(owner))
            {
                login.redirect()
            } else {
                StatusCode::FORBIDDEN.into_response()
            }
        }
    });

    let begin = async |index: usize| -> TestResult<_> {
        let start = request()
            .path("/login?return_to=/account")
            .header("x-operation", index.to_string())
            .reply(&login)
            .await;
        for value in start.headers().values() {
            assert!(!value.to_str()?.contains("private-"));
        }
        assert!(!std::str::from_utf8(start.body())?.contains("private-"));
        let cookie = start.headers()[header::SET_COOKIE]
            .to_str()?
            .split_once(';')
            .ok_or("missing cookie")?
            .0;
        let body = form(start.body(), &format!("{ISSUER}/post"))?;
        let response = post("/company/post", &body).reply(&issuer).await;
        let answer = form(response.body(), &format!("{BASE}/acs"))?;
        let relay = form_urlencoded::parse(answer.as_bytes())
            .find(|(k, _)| k == "RelayState")
            .ok_or("missing RelayState")?
            .1
            .into_owned();
        assert_eq!(relay.len(), 64);
        assert!(relay.bytes().all(|b| b.is_ascii_hexdigit()));
        Ok((cookie.to_owned(), answer, relay))
    };
    let (first, a, relay_a) = begin(0).await?;
    let (second, b, relay_b) = begin(1).await?;
    assert_ne!(relay_a, relay_b);
    let mount = warp::path!("org" / "auth" / ..);
    let acs = mount.and(acs);
    let other = mount.and(other);
    let submit =
        |answer: &str, cookies: &str| post("/org/auth/acs", answer).header("cookie", cookies);
    let swapped = second.replace(&relay_b, &relay_a);
    assert_eq!(submit(&a, &swapped).reply(&acs).await.status(), 400);
    assert_eq!(submit(&a, &first).reply(&other).await.status(), 400);
    let cookies = format!("{first}; {second}");
    for answer in [&b, &a] {
        let result = submit(answer, &cookies).reply(&acs).await;
        assert_eq!(result.status(), 303);
        assert_eq!(
            result.headers()[header::LOCATION],
            "https://app.example/account"
        );
        assert_eq!(submit(answer, &cookies).reply(&acs).await.status(), 400);
    }
    let (cookie, invoice, _) = begin(2).await?;
    assert_eq!(submit(&invoice, &cookie).reply(&acs).await.status(), 403);

    let (cookie, valid, relay) = begin(0).await?;
    let (_, unrelated, wrong) = begin(1).await?;
    let mismatched = unrelated.replace(&wrong, &relay);
    for answer in [&mismatched, &valid] {
        assert_eq!(submit(answer, &cookie).reply(&acs).await.status(), 400);
    }
    let (cookie, expired, _) = begin(0).await?;
    elapsed.store(7, Ordering::Relaxed);
    assert_eq!(submit(&expired, &cookie).reply(&acs).await.status(), 400);
    assert_eq!(
        seen.try_iter().collect::<Vec<_>>(),
        ["private-order", "private-export", "private-invoice"]
    );
    Ok(())
}

#[tokio::test]
async fn only_the_exact_cookie_name_finishes_a_login() -> TestResult {
    let sp = service(LoginOptions::default().without_single_logout_service())?;
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp = Arc::new(Idp::with_mount(ISSUER.parse()?, provider()?, peer)?);
    let issuer = warp::path("company").and(idp.sso(|_, _| async { SsoOutcome::Success(alice()) }));
    let app = warp::path!("org" / "auth" / ..).and(
        sp.login()
            .or(sp.acs(|login| async move { login.redirect() })),
    );
    let start = request().path("/org/auth/login").reply(&app).await;
    let cookie = start.headers()[header::SET_COOKIE]
        .to_str()?
        .split_once(';')
        .ok_or("missing cookie")?
        .0;
    let url = url::Url::parse(start.headers()[header::LOCATION].to_str()?)?;
    let response = request()
        .path(&url[url::Position::BeforePath..])
        .reply(&issuer)
        .await;
    let answer = form(response.body(), &format!("{BASE}/acs"))?;
    let submit = async |headers: Vec<Vec<u8>>| -> TestResult<StatusCode> {
        let mut callback = warp::http::Request::post("/org/auth/acs")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for value in headers {
            callback = callback.header(header::COOKIE, HeaderValue::from_bytes(&value)?);
        }
        let callback = callback.body(answer.clone())?;
        Ok(warp::service(app.clone()).call(callback).await?.status())
    };
    for (headers, status) in correlation::refused(cookie) {
        let shown = correlation::show(&headers);
        assert_eq!(submit(headers).await?, status, "{shown}");
    }
    let accepted = correlation::accepted(cookie, correlation::NON_ASCII);
    assert_eq!(submit(accepted).await?, StatusCode::SEE_OTHER);
    Ok(())
}
