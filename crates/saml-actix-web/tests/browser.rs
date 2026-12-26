#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
use actix_web::{
    http::{header, StatusCode},
    test::TestRequest,
    web, HttpResponse,
};
use saml_actix_web::{Idp, LoginOptions, Outcome, Sp, Stage};
use saml_rs::{
    CertificatePem, Credentials, EntityId, ForceAuthn, IdentityProvider, IdpConfig, IdpDescriptor,
    MetadataTrustPolicy, NameId, PrivateKeyPem, RelayState, ServiceProvider, SpDescriptor,
    SsoAssertion, SsoEndpoint, SsoOutcome, SsoResponseBinding, StartSso, Status,
};
use std::time::SystemTime;
use url::Url;

#[path = "../../saml-web/tests_support/correlation.rs"]
mod correlation;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn rejection(response: actix_web::Result<HttpResponse>) -> TestResult<StatusCode> {
    Ok(response
        .err()
        .ok_or("expected rejection")?
        .as_response_error()
        .status_code())
}

async fn body(response: HttpResponse) -> TestResult<String> {
    Ok(String::from_utf8(
        actix_web::body::to_bytes(response.into_body())
            .await?
            .to_vec(),
    )?)
}

fn config() -> TestResult<IdpConfig> {
    Ok(IdentityProvider::builder("https://idp.example/metadata")
        .sso_post("https://idp.example/auth/post")
        .sso_endpoint(SsoEndpoint::simple_sign("https://idp.example/auth/simple")?)
        .sso_redirect("https://idp.example/auth/redirect")
        .slo_endpoint(saml_rs::SloEndpoint::new(
            saml_rs::LogoutBinding::Post,
            saml_rs::EndpointUrl::try_new("https://idp.example/slo/post")?,
        ))
        .slo_endpoint(saml_rs::SloEndpoint::new(
            saml_rs::LogoutBinding::SimpleSign,
            saml_rs::EndpointUrl::try_new("https://idp.example/slo/simple")?,
        ))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
            )),
            PrivateKeyPem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-key.pem"
            )),
        ))
        .build_config()?)
}

type Events = std::sync::mpsc::Receiver<(Stage, Outcome)>;

async fn providers(options: LoginOptions) -> TestResult<(web::Data<Sp>, Idp, Events)> {
    let (send, events) = std::sync::mpsc::channel();
    let config = config()?;
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example/metadata")?,
        IdentityProvider::new(config.clone()).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let sp = web::Data::new(
        Sp::with_login_options(
            "https://sp.example/custom".parse()?,
            peer,
            Credentials::signing(
                CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
                PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
            ),
            options,
        )?
        .on_event(move |event| {
            let _ = send.send((event.stage, event.outcome));
        }),
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example/custom/metadata")?,
        &body(Sp::metadata(sp.clone()).await).await?,
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((
        sp,
        Idp::with_mount("https://idp.example/auth".parse()?, config, peer)?,
        events,
    ))
}

fn accept() -> SsoOutcome {
    SsoOutcome::Success(SsoAssertion::new(
        NameId::email_address("alice@example.com"),
        SystemTime::now(),
    ))
}

#[actix_web::test]
async fn redirect_requires_the_advertised_mount() -> TestResult {
    let (sp, idp, _) = providers(LoginOptions::default()).await?;
    let start = Sp::login(
        sp,
        TestRequest::get().uri("/custom/login").to_http_request(),
    )
    .await?;
    let url = Url::parse(
        start
            .headers()
            .get(header::LOCATION)
            .ok_or("missing redirect")?
            .to_str()?,
    )?;
    let req = TestRequest::get()
        .uri(&format!("/wrong?{}", url.query().ok_or("missing query")?))
        .to_http_request();
    assert_eq!(
        rejection(Idp::sso(web::Data::new(idp), req, async |_| accept()).await)?,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

type Fields = Vec<(String, String)>;

async fn form(response: HttpResponse, action: &str) -> TestResult<Fields> {
    let html = body(response).await?;
    let page = roxmltree::Document::parse_with_options(
        &html,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let form = page
        .descendants()
        .find(|n| n.has_tag_name("form"))
        .ok_or("missing form")?;
    assert_eq!(form.attribute("action"), Some(action));
    Ok(form
        .descendants()
        .filter(|n| n.has_tag_name("input"))
        .filter_map(|n| {
            Some((
                n.attribute("name")?.to_string(),
                n.attribute("value")?.to_string(),
            ))
        })
        .collect())
}

#[actix_web::test]
async fn post_rejects_lossy_fields_before_login_and_preserves_utf8() -> TestResult {
    use actix_web::FromRequest;

    let (sp, idp, _) = providers(LoginOptions::default()).await?;
    let idp = web::Data::new(idp);
    let login = Sp::login_with(
        sp,
        TestRequest::get().uri("/custom/login").to_http_request(),
        StartSso::post(),
    )
    .await?;
    let fields = form(login, "https://idp.example/auth/post").await?;
    let mut encoder = url::form_urlencoded::Serializer::new(String::new());
    encoder.extend_pairs(fields.iter().filter(|(name, _)| name != "RelayState"));
    let message = encoder.finish();
    for extra in [
        "RelayState=%FF",
        "RelayState=%EF%BF%BD",
        "%FF=x",
        "RelayState=caf%C3%A9",
    ] {
        let (req, mut payload) = TestRequest::post()
            .uri("/auth/post")
            .insert_header((header::CONTENT_TYPE, "application/x-www-form-urlencoded"))
            .set_payload(format!("{message}&{extra}"))
            .to_http_parts();
        let fields = web::Form::from_request(&req, &mut payload).await?;
        let mut called = false;
        let answer = Idp::sso_form(idp.clone(), &req, fields, async |_| {
            called = true;
            accept()
        })
        .await;
        if extra == "RelayState=caf%C3%A9" {
            let response = form(answer?, "https://sp.example/custom/acs").await?;
            assert!(response.contains(&("RelayState".into(), "café".into())));
        } else {
            assert!(!called, "{extra}");
            assert_eq!(rejection(answer)?, StatusCode::BAD_REQUEST);
        }
    }
    Ok(())
}

#[actix_web::test]
async fn browser_bindings_keep_the_account_policy_and_browser_correlation() -> TestResult {
    let (sp, idp, events) = providers(
        LoginOptions::default()
            .allow_simple_sign()
            .allow_unsolicited_login(),
    )
    .await?;
    let idp = web::Data::new(idp.allow_simple_sign_responses());
    for (start, path, leaf, allow) in [
        (StartSso::redirect(), "/auth/redirect", "simple-sign", true),
        (StartSso::post(), "/auth/post", "acs", true),
        (StartSso::simple_sign(), "/auth/simple", "acs", true),
        (StartSso::post(), "/auth/post", "simple-sign", true),
        (
            StartSso::simple_sign(),
            "/auth/simple",
            "simple-sign",
            false,
        ),
    ] {
        let simple = leaf == "simple-sign";
        let binding = if simple {
            SsoResponseBinding::SimpleSign
        } else {
            SsoResponseBinding::Post
        };
        let login = Sp::login_with(
            sp.clone(),
            TestRequest::get()
                .uri("/custom/login?return_to=%2Faccount")
                .to_http_request(),
            start
                .response_binding(binding)
                .force_authn(ForceAuthn::Required)
                .relay_state(RelayState::try_new("fixed")?),
        )
        .await?;
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [(Stage::Login, Outcome::Started)]
        );
        let cookie = login
            .headers()
            .get(header::SET_COOKIE)
            .ok_or("missing cookie")?
            .to_str()?
            .split(';')
            .next()
            .ok_or("missing secret")?
            .to_owned();
        let decide = async |received: &saml_rs::Received<saml_rs::AuthnRequest>| {
            assert!(received.message().requires_fresh_authentication());
            assert_ne!(
                received.relay_state().map(RelayState::as_str),
                Some("fixed")
            );
            if allow {
                accept()
            } else {
                SsoOutcome::Failure(Status::responder())
            }
        };
        let answer = if path == "/auth/redirect" {
            let url = Url::parse(
                login
                    .headers()
                    .get(header::LOCATION)
                    .ok_or("missing redirect")?
                    .to_str()?,
            )?;
            assert_eq!(url.path(), path);
            let req = TestRequest::get()
                .uri(&url[url::Position::BeforePath..])
                .to_http_request();
            Idp::sso(idp.clone(), req, decide).await?
        } else {
            let request = form(login, &format!("https://idp.example{path}")).await?;
            let req = TestRequest::post().uri(path).to_http_request();
            Idp::sso_form(idp.clone(), &req, web::Form(request), decide).await?
        };
        let response = form(answer, &format!("https://sp.example/custom/{leaf}")).await?;
        if !simple {
            let wrong = TestRequest::post()
                .uri("/custom/unsolicited")
                .insert_header((header::COOKIE, cookie.as_str()))
                .to_http_request();
            let result = Sp::unsolicited_acs(
                sp.clone(),
                &wrong,
                web::Form(response.clone()),
                async |_| Ok(HttpResponse::NoContent().finish()),
            )
            .await;
            assert_eq!(rejection(result)?, StatusCode::BAD_REQUEST);
            assert_eq!(events.try_iter().count(), 1);
        }
        let consume = async |cookie: &str| {
            let req = TestRequest::post()
                .uri(&format!("/custom/{leaf}"))
                .insert_header((header::COOKIE, cookie))
                .to_http_request();
            let fields = web::Form(response.clone());
            if simple {
                Sp::simple_sign_acs(sp.clone(), &req, fields, async |login| {
                    Ok(login.redirect().finish())
                })
                .await
            } else {
                Sp::acs(sp.clone(), &req, fields, async |login| {
                    Ok(login.redirect().finish())
                })
                .await
            }
        };
        assert_eq!(
            rejection(consume("wrong=browser").await)?,
            StatusCode::FORBIDDEN
        );
        let result = consume(&cookie).await;
        if allow {
            assert_eq!(
                result?
                    .headers()
                    .get(header::LOCATION)
                    .ok_or("missing location")?,
                "https://sp.example/account"
            );
        } else {
            assert_eq!(rejection(result)?, StatusCode::FORBIDDEN);
        }
        assert_eq!(rejection(consume(&cookie).await)?, StatusCode::BAD_REQUEST);
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Acs, Outcome::CorrelationFailed),
                (
                    Stage::Acs,
                    if allow {
                        Outcome::Verified
                    } else {
                        Outcome::PeerRefused
                    }
                ),
                (Stage::Acs, Outcome::CorrelationFailed)
            ]
        );
    }
    Ok(())
}

#[actix_web::test]
async fn unsolicited_needs_a_separate_opt_in_and_cannot_redirect_or_replay() -> TestResult {
    let (disabled, _, disabled_events) = providers(LoginOptions::default()).await?;
    let metadata = body(Sp::metadata(disabled.clone()).await).await?;
    assert!(!metadata.contains("/unsolicited"));
    assert!(!metadata.contains("/simple-sign"));
    let req = TestRequest::get()
        .uri("/custom/login?return_to=%2F%2Fevil.example")
        .to_http_request();
    assert_eq!(
        rejection(Sp::login(disabled.clone(), req).await)?,
        StatusCode::BAD_REQUEST
    );
    let (sp, _, events) = providers(LoginOptions::default().allow_unsolicited_login()).await?;
    let entity = "https://sp.example/custom/metadata";
    let target = ServiceProvider::builder(entity)
        .acs_post("https://sp.example/custom/unsolicited")
        .build()?;
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(entity)?,
        target.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let response = IdentityProvider::new(config()?)
        .service_provider(&peer)
        .initiate_login(SsoAssertion::new(
            NameId::email_address("alice@example.com"),
            SystemTime::now(),
        ))
        .relay_state(RelayState::try_new("https://evil.example")?)
        .post()?;
    let post = response.post_form()?;
    let fields = || {
        web::Form(
            post.fields()
                .iter()
                .map(|f| (f.name().to_owned(), f.value().to_owned()))
                .collect(),
        )
    };
    let req = TestRequest::post()
        .uri("/custom/unsolicited")
        .to_http_request();
    let consume = async |state| {
        Sp::unsolicited_acs(state, &req, fields(), async |session| {
            assert_eq!(session.name_id_value(), Some("alice@example.com"));
            Ok(HttpResponse::NoContent().finish())
        })
        .await
    };
    assert_eq!(rejection(consume(disabled).await)?, StatusCode::BAD_REQUEST);
    let solicited = TestRequest::post().uri("/custom/acs").to_http_request();
    assert_eq!(
        rejection(
            Sp::acs(sp.clone(), &solicited, fields(), async |login| Ok(login
                .redirect()
                .finish()))
            .await
        )?,
        StatusCode::BAD_REQUEST
    );
    let accepted = consume(sp.clone()).await?;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
    assert!(!accepted.headers().contains_key(header::LOCATION));
    assert_eq!(rejection(consume(sp).await)?, StatusCode::BAD_REQUEST);
    assert_eq!(
        disabled_events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Failed),
            (Stage::Acs, Outcome::Failed)
        ]
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Acs, Outcome::CorrelationFailed),
            (Stage::Acs, Outcome::Verified),
            (Stage::Acs, Outcome::ReplayRejected)
        ]
    );
    Ok(())
}

#[actix_web::test]
async fn expired_request_requires_an_enabled_refusal_binding() -> TestResult {
    use saml_rs::{FormField, InMemoryReplayCache, SamlError, SubordinateStatusCode};
    use std::time::Duration;

    let expired = SystemTime::now() - Duration::from_secs(11 * 60);
    let sp = LoginOptions::default()
        .allow_simple_sign()
        .provider(
            "https://sp.example/custom",
            Credentials::signing(
                CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
                PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
            ),
        )?
        .with_clock(move || expired);
    let config = config()?;
    let descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example/metadata")?,
        IdentityProvider::new(config.clone()).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let started = sp
        .identity_provider(&descriptor)
        .login()
        .response_binding(SsoResponseBinding::SimpleSign)
        .post()?;
    let host = || -> TestResult<Idp> {
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new("https://sp.example/custom/metadata")?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        Ok(Idp::with_mount(
            "https://idp.example/auth".parse()?,
            config.clone(),
            peer,
        )?)
    };
    let req = TestRequest::post().uri("/auth/post").to_http_request();
    let fields = started
        .outbound
        .post_form()?
        .fields()
        .iter()
        .map(|field| (field.name().to_owned(), field.value().to_owned()))
        .collect::<Fields>();
    let called = std::cell::Cell::new(false);
    let send = async |idp| {
        Idp::sso_form(
            web::Data::new(idp),
            &req,
            web::Form(fields.clone()),
            async |_| {
                called.set(true);
                accept()
            },
        )
        .await
    };
    assert_eq!(rejection(send(host()?).await)?, StatusCode::FORBIDDEN);
    let answer = send(host()?.allow_simple_sign_responses()).await?;
    assert!(!called.get());
    let fields = form(answer, "https://sp.example/custom/simple-sign")
        .await?
        .into_iter()
        .map(|(name, value)| FormField::new(name, value))
        .collect();
    let result = sp
        .with_clock(SystemTime::now)
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .simple_sign(fields, &mut InMemoryReplayCache::new());
    let Err(SamlError::StatusNotSuccess { status, .. }) = result else {
        return Err("expected verified refusal".into());
    };
    assert_eq!(
        status,
        Status::requester().with_subordinate(SubordinateStatusCode::request_denied())
    );
    Ok(())
}

#[actix_web::test]
async fn a_valid_pending_cookie_cannot_turn_an_unsolicited_assertion_into_a_reply() -> TestResult {
    let (sp, _, _) = providers(LoginOptions::default().allow_unsolicited_login()).await?;
    let start = Sp::login(
        sp.clone(),
        TestRequest::get().uri("/custom/login").to_http_request(),
    )
    .await?;
    let cookie = start
        .headers()
        .get(header::SET_COOKIE)
        .ok_or("missing cookie")?
        .to_str()?
        .split(';')
        .next()
        .ok_or("missing secret")?;
    let redirect = Url::parse(
        start
            .headers()
            .get(header::LOCATION)
            .ok_or("missing request")?
            .to_str()?,
    )?;
    let relay = redirect
        .query_pairs()
        .find(|(name, _)| name == "RelayState")
        .ok_or("missing relay")?
        .1;
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example/custom/metadata")?,
        &body(Sp::metadata(sp.clone()).await).await?,
        MetadataTrustPolicy::Unverified,
    )?;
    let reply = IdentityProvider::new(config()?)
        .service_provider(&peer)
        .initiate_login(SsoAssertion::new(
            NameId::email_address("alice@example.com"),
            SystemTime::now(),
        ))
        .relay_state(RelayState::try_new(relay.into_owned())?)
        .post()?;
    let form = reply.post_form()?;
    assert_eq!(form.action().as_str(), "https://sp.example/custom/acs");
    let fields = web::Form(
        form.fields()
            .iter()
            .map(|field| (field.name().to_owned(), field.value().to_owned()))
            .collect(),
    );
    let req = TestRequest::post()
        .uri("/custom/acs")
        .insert_header((header::COOKIE, cookie))
        .to_http_request();
    let result = Sp::acs(sp, &req, fields, async |login| {
        Ok(login.redirect().finish())
    })
    .await;
    assert_eq!(rejection(result)?, StatusCode::BAD_REQUEST);
    Ok(())
}

#[actix_web::test]
async fn only_the_exact_cookie_name_finishes_a_login() -> TestResult {
    let (sp, idp, _) = providers(LoginOptions::default()).await?;
    let start = Sp::login_with(
        sp.clone(),
        TestRequest::get().uri("/custom/login").to_http_request(),
        StartSso::post(),
    )
    .await?;
    let cookie = start
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok()?.split(';').next())
        .ok_or("missing cookie")?
        .to_owned();
    let answer = Idp::sso_form(
        web::Data::new(idp),
        &TestRequest::post().uri("/auth/post").to_http_request(),
        web::Form(form(start, "https://idp.example/auth/post").await?),
        async |_| accept(),
    )
    .await?;
    let answer = form(answer, "https://sp.example/custom/acs").await?;
    let submit = async |headers: Vec<Vec<u8>>| -> TestResult<_> {
        let mut callback = TestRequest::post().uri("/custom/acs");
        for value in headers {
            callback =
                callback.append_header((header::COOKIE, header::HeaderValue::from_bytes(&value)?));
        }
        let fields = web::Form(answer.clone());
        Ok(Sp::acs(
            sp.clone(),
            &callback.to_http_request(),
            fields,
            async |login| Ok(login.redirect().finish()),
        )
        .await)
    };
    for (headers, status) in correlation::refused(&cookie) {
        let shown = correlation::show(&headers);
        assert_eq!(rejection(submit(headers).await?)?, status, "{shown}");
    }
    let accepted = correlation::accepted(&cookie, correlation::NON_ASCII);
    assert_eq!(submit(accepted).await??.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[actix_web::test]
async fn signed_logout_forms_need_the_cookie_and_an_unambiguous_response() -> TestResult {
    use saml_rs::{FormField, InMemoryReplayCache, LogoutBinding, LogoutSubject, SessionIndex};
    use std::time::Duration;
    let issuer = IdentityProvider::new(config()?);
    let subject = LogoutSubject::new(NameId::email_address("alice@example.com"))
        .with_session_index(SessionIndex::try_new("phone")?);
    for (binding, action) in [
        (LogoutBinding::Post, "https://idp.example/slo/post"),
        (LogoutBinding::SimpleSign, "https://idp.example/slo/simple"),
    ] {
        let (sp, _, events) =
            providers(LoginOptions::default().with_logout_binding(binding)).await?;
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new("https://sp.example/custom/metadata")?,
            &body(Sp::metadata(sp.clone()).await).await?,
            MetadataTrustPolicy::Unverified,
        )?;
        let start = Sp::logout(sp.clone(), subject.clone()).await?;
        let cookie = start.cookies().next().ok_or("missing cookie")?.into_owned();
        assert_eq!(cookie.same_site(), Some(actix_web::cookie::SameSite::None));
        assert_eq!(cookie.secure(), Some(true));
        let fields = form(start, action)
            .await?
            .into_iter()
            .map(|(k, v)| FormField::new(k, v))
            .collect();
        let service = issuer.service_provider(&peer);
        let mut cache = InMemoryReplayCache::new();
        let receive = service.receive_logout(
            issuer
                .validation_with_cache(&mut cache)
                .with_logout_request_fallback_max_age(Duration::from_secs(300)),
        );
        let logout = if binding == LogoutBinding::Post {
            receive.post(fields)?
        } else {
            receive.simple_sign(fields)?
        };
        let status = Status::success();
        let answer = service.respond_logout(&logout, &status);
        let reply = if binding == LogoutBinding::Post {
            answer.post()?
        } else {
            answer.simple_sign()?
        };
        let pairs: Fields = reply
            .post_form()?
            .fields()
            .iter()
            .map(|f| (f.name().to_owned(), f.value().to_owned()))
            .collect();
        let req = || TestRequest::post().uri("/custom/slo");
        assert_eq!(
            rejection(
                Sp::slo_form(
                    sp.clone(),
                    req().to_http_request(),
                    web::Form(pairs.clone())
                )
                .await
            )?,
            StatusCode::FORBIDDEN
        );
        let mut ambiguous = pairs.clone();
        ambiguous.push(("SAMLRequest".into(), "other".into()));
        assert_eq!(
            rejection(
                Sp::slo_form(
                    sp.clone(),
                    req().cookie(cookie.clone()).to_http_request(),
                    web::Form(ambiguous)
                )
                .await
            )?,
            StatusCode::BAD_REQUEST
        );
        let complete =
            Sp::slo_form(sp, req().cookie(cookie).to_http_request(), web::Form(pairs)).await?;
        assert_eq!(body(complete).await?, "Signed out");
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Logout, Outcome::Started),
                (Stage::Slo, Outcome::CorrelationFailed),
                (Stage::Slo, Outcome::Failed),
                (Stage::Slo, Outcome::Verified)
            ]
        );
    }
    Ok(())
}

#[actix_web::test]
async fn grouped_routes_match_manual_registration() -> TestResult {
    use actix_web::{test, App};
    use saml_rs::LogoutBinding::{Post, Redirect, SimpleSign};
    let (sp, _, _events) = providers(LoginOptions::default()).await?;
    let options = LoginOptions::default()
        .with_logout_binding(SimpleSign)
        .without_single_logout_service();
    let (login_only, _, _events) = providers(options).await?;
    let Err(error) = Sp::routes_with_logout(login_only.clone(), acs) else {
        return Err("mounted logout without SingleLogoutService".into());
    };
    assert_eq!(
        error.as_response_error().status_code(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(error.to_string(), "SingleLogoutService is disabled");
    let app = test::init_service(App::new().service(Sp::routes(login_only, acs)?())).await;
    let metadata = test::call_and_read_body(
        &app,
        TestRequest::get().uri("/custom/metadata").to_request(),
    )
    .await;
    let xml = std::str::from_utf8(&metadata)?;
    assert!(!xml.contains("SingleLogoutService"));
    assert!(xml.contains("https://sp.example/custom/acs"));
    for request in [TestRequest::get(), TestRequest::post()] {
        let response = test::call_service(&app, request.uri("/custom/slo").to_request()).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    let nested = test::init_service(
        App::new().service(web::scope("/outer").service(Sp::routes(sp, acs)?())),
    )
    .await;
    let request = TestRequest::get().uri("/outer/custom/login").to_request();
    assert_eq!(
        test::call_service(&nested, request).await.status(),
        StatusCode::NOT_FOUND
    );

    for binding in [None, Some(Redirect), Some(Post), Some(SimpleSign)] {
        let options = binding.map_or_else(LoginOptions::default, |b| {
            LoginOptions::default().with_logout_binding(b)
        });
        let (sp, _, _events) = providers(options).await?;
        let mut manual = web::scope("/custom")
            .app_data(sp.clone())
            .route("/metadata", web::get().to(Sp::metadata))
            .route("/login", web::get().to(Sp::login))
            .route("/acs", web::post().to(acs));
        if let Some(b) = binding {
            manual = manual.route(
                "/slo",
                if b == Redirect {
                    web::get().to(Sp::slo)
                } else {
                    web::post().to(Sp::slo_form)
                },
            );
        }
        let grouped = if binding.is_some() {
            Sp::routes_with_logout(sp, acs)?()
        } else {
            Sp::routes(sp, acs)?()
        };
        let manual = test::init_service(App::new().service(manual)).await;
        let grouped = test::init_service(App::new().service(grouped)).await;
        for path in [
            "/custom/metadata",
            "/custom/login",
            "/custom/acs",
            "/custom/slo",
            "/custom/logout",
            "/custom/unsolicited",
            "/custom/simple-sign",
            "/custom/artifact",
            "/other/login",
            "/other/metadata",
        ] {
            for method in ["GET", "HEAD", "POST"] {
                let verb = method.parse::<actix_web::http::Method>()?;
                let request = || {
                    TestRequest::default()
                        .uri(path)
                        .method(verb.clone())
                        .to_request()
                };
                let expected = test::call_service(&manual, request()).await;
                let actual = test::call_service(&grouped, request()).await;
                assert_eq!(
                    actual.status(),
                    expected.status(),
                    "{method} {path} {binding:?}"
                );
            }
        }
    }
    Ok(())
}

async fn acs(
    sp: web::Data<Sp>,
    req: actix_web::HttpRequest,
    fields: web::Form<Fields>,
) -> actix_web::Result<HttpResponse> {
    Sp::acs(sp, &req, fields, async |_| {
        Ok(HttpResponse::Forbidden().finish())
    })
    .await
}

#[actix_web::test]
async fn host_bounds_form_and_soap_bodies_before_handlers() -> TestResult {
    use actix_web::{
        body::MessageBody,
        dev::{Payload, ServiceRequest, ServiceResponse},
        middleware::{from_fn, Next},
        rt::time::timeout,
        test, App,
    };
    use std::time::Duration;

    async fn read_body(
        mut req: ServiceRequest,
        next: Next<impl MessageBody + 'static>,
    ) -> actix_web::Result<ServiceResponse> {
        match timeout(Duration::from_millis(50), req.extract::<web::Bytes>()).await {
            Ok(Ok(body)) => {
                req.set_payload(body.into());
                Ok(next.call(req).await?.map_into_boxed_body())
            }
            Ok(Err(err)) => Ok(req.error_response(err)),
            Err(_) => Ok(req.into_response(HttpResponse::RequestTimeout().finish())),
        }
    }

    let (sp, idp, events) = providers(LoginOptions::default()).await?;
    let app = test::init_service(
        App::new()
            .app_data(web::FormConfig::default().limit(8))
            .app_data(web::PayloadConfig::new(32))
            .wrap(from_fn(read_body))
            .app_data(web::Data::new(idp))
            .route("/resolve", web::post().to(Idp::resolve))
            .service(Sp::routes(sp, acs)?()),
    )
    .await;
    let request = || {
        TestRequest::post()
            .uri("/custom/acs")
            .insert_header((header::CONTENT_TYPE, "application/x-www-form-urlencoded"))
    };
    let large = request().set_payload("SAMLResponse=x").to_request();
    assert_eq!(
        test::call_service(&app, large).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let mut stalled = request().to_request();
    *stalled.payload() = Payload::Stream {
        payload: Box::pin(futures_util::stream::pending()),
    };
    assert_eq!(
        timeout(Duration::from_secs(2), test::call_service(&app, stalled))
            .await?
            .status(),
        StatusCode::REQUEST_TIMEOUT
    );
    let soap = TestRequest::post()
        .uri("/resolve")
        .insert_header((header::CONTENT_TYPE, "text/xml"))
        .set_payload(vec![0u8; 33])
        .to_request();
    assert_eq!(
        test::call_service(&app, soap).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(events.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
    Ok(())
}
