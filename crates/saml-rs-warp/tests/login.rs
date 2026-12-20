#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]

#[path = "../examples/browser/demo.rs"]
mod demo;
use demo::{alice, form, post, provider, service, trusted, TestResult, BASE, ISSUER};
use saml_rs::{
    EntityId, ForceAuthn, IdentityProvider, IdpDescriptor, MetadataTrustPolicy, RelayState,
    ServiceProvider, SsoOutcome, SsoResponseBinding, StartSso,
};
use saml_rs_warp::{Idp, LoginOptions};
use std::sync::Arc;
use url::form_urlencoded;
use warp::{
    http::{header, StatusCode},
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
                    .or(sp.acs(|login| async move { login.redirect() }))
                    .or(sp.simple_sign_acs(|login| async move { login.redirect() })?)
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
    let deny = |_: saml_rs_warp::VerifiedLogin| async { StatusCode::FORBIDDEN.into_response() };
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
    let deny = |_: saml_rs_warp::VerifiedLogin| async { StatusCode::FORBIDDEN.into_response() };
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
