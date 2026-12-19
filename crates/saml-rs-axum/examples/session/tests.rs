use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

use axum::body::{to_bytes, Body};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use saml_rs::{Attribute, Attributes, PostForm, SsoAssertion, SsoOutcome};
use saml_rs_test::{TestIdp, IDP_CERTIFICATE};
use tower::ServiceExt as _;
use tower_sessions::cookie::Cookie;
use url::{form_urlencoded, Url};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Demo {
    app: Router,
    idp: TestIdp,
    start: SystemTime,
    elapsed: Arc<AtomicU64>,
}

impl Demo {
    async fn new() -> TestResult<Self> {
        let seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let start = UNIX_EPOCH + Duration::from_secs(seconds);
        let elapsed = Arc::new(AtomicU64::new(0));
        let clock = {
            let elapsed = elapsed.clone();
            move || start + Duration::from_secs(elapsed.load(Ordering::Relaxed))
        };
        let app = router(IDP_CERTIFICATE, Arc::new(clock))?;
        let metadata = app
            .clone()
            .oneshot(Request::get("/saml/metadata").body(Body::empty())?)
            .await?;
        assert_eq!(metadata.status(), StatusCode::OK);
        let xml = to_bytes(metadata.into_body(), 64 * 1024).await?;
        let idp = TestIdp::new(IDP, SSO, EntityId::try_new(SP)?, std::str::from_utf8(&xml)?)?;
        Ok(Self {
            app,
            idp,
            start,
            elapsed,
        })
    }

    fn at(&self, seconds: u64) {
        self.elapsed.store(seconds, Ordering::Relaxed);
    }

    async fn login(
        &mut self,
        assertion: SsoAssertion,
        current: Option<&str>,
    ) -> TestResult<Response> {
        let (form, cookies) = self.capture(assertion, current).await?;
        self.submit(&form, &cookies).await
    }

    async fn capture(
        &mut self,
        outcome: impl Into<SsoOutcome>,
        current: Option<&str>,
    ) -> TestResult<(PostForm, String)> {
        let mut request = Request::get("/saml/login");
        if let Some(current) = current {
            request = request.header(header::COOKIE, current);
        }
        let start = self
            .app
            .clone()
            .oneshot(request.body(Body::empty())?)
            .await?;
        assert_eq!(start.status(), StatusCode::SEE_OTHER);
        let location = Url::parse(start.headers()[header::LOCATION].to_str()?)?;
        let pending = Cookie::parse(start.headers()[header::SET_COOKIE].to_str()?)?;
        let mut cookies = pending.stripped().to_string();
        if let Some(current) = current {
            cookies.push_str("; ");
            cookies.push_str(current);
        }
        let form = self
            .idp
            .respond(location.query().ok_or("missing request")?, outcome)?;
        Ok((form, cookies))
    }

    async fn submit(&self, form: &PostForm, cookies: &str) -> TestResult<Response> {
        assert_eq!(form.action().as_str(), format!("{ORIGIN}/saml/acs"));
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(
                form.fields()
                    .iter()
                    .map(|field| (field.name(), field.value())),
            )
            .finish();
        let acs = Request::post("/saml/acs")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, cookies)
            .body(Body::from(body))?;
        Ok(self.app.clone().oneshot(acs).await?)
    }

    async fn page(&self, cookie: &str) -> TestResult<Response> {
        let request = Request::get("/")
            .header(header::COOKIE, cookie)
            .body(Body::empty())?;
        Ok(self.app.clone().oneshot(request).await?)
    }
}

fn alice() -> TestResult<NameId> {
    Ok(NameId::persistent("b527e1347f2a4c349f17d9b189a541b8")?
        .with_name_qualifier(IDP)
        .with_sp_name_qualifier(SP))
}

fn session_cookie(response: &Response) -> TestResult<Option<Cookie<'_>>> {
    for header in response.headers().get_all(header::SET_COOKIE) {
        let cookie = Cookie::parse(header.to_str()?)?;
        if cookie.name() == "demo_session" {
            return Ok(Some(cookie));
        }
    }
    Ok(None)
}

fn issued_cookie(response: &Response) -> TestResult<String> {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        "http://127.0.0.1:35100/"
    );
    let cookie = session_cookie(response)?.ok_or("missing local session")?;
    Ok(cookie.stripped().to_string())
}

#[tokio::test]
async fn a_second_login_replaces_the_session_and_only_a_local_post_can_revoke_it() -> TestResult {
    let mut demo = Demo::new().await?;
    let anonymous = demo
        .app
        .clone()
        .oneshot(Request::get("/").body(Body::empty())?)
        .await?;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let assertion = SsoAssertion::new(alice()?, demo.start);
    let (form, pending) = demo.capture(assertion.clone(), None).await?;
    let first = issued_cookie(&demo.submit(&form, &pending).await?)?;
    let page = demo.page(&first).await?;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(page.into_body(), 1024).await?,
        "Signed in to account 1."
    );

    let replay = demo.submit(&form, &pending).await?;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert!(session_cookie(&replay)?.is_none());
    assert_eq!(
        demo.page(&pending).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    let fresh = issued_cookie(&demo.login(assertion, Some(&first)).await?)?;
    assert_ne!(first, fresh);
    assert_eq!(demo.page(&first).await?.status(), StatusCode::UNAUTHORIZED);
    let get = Request::get("/logout")
        .header(header::COOKIE, &fresh)
        .body(Body::empty())?;
    let response = demo.app.clone().oneshot(get).await?;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    let logout = |origins: &[&str]| {
        let mut request = Request::post("/logout").header(header::COOKIE, &fresh);
        for origin in origins {
            request = request.header(header::ORIGIN, *origin);
        }
        request.body(Body::empty())
    };
    let foreign = "http://127.0.0.1:35101";
    for invalid in [&[][..], &[foreign], &[ORIGIN, foreign]] {
        let response = demo.app.clone().oneshot(logout(invalid)?).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{invalid:?}");
    }
    assert_eq!(demo.page(&fresh).await?.status(), StatusCode::OK);
    let local = demo.app.clone().oneshot(logout(&[ORIGIN])?).await?;
    assert_eq!(local.status(), StatusCode::NO_CONTENT);
    assert_eq!(demo.page(&fresh).await?.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn matching_email_cannot_replace_the_qualified_subject() -> TestResult {
    let mut demo = Demo::new().await?;
    let unknown = NameId::persistent("cf50e449adb247ff88ca153c54d58871")?
        .with_name_qualifier(IDP)
        .with_sp_name_qualifier(SP);
    for subject in [
        unknown,
        alice()?.with_sp_name_qualifier("https://other.example.test"),
    ] {
        let assertion =
            SsoAssertion::new(subject, demo.start).attributes(Attributes::new([Attribute::text(
                "mail",
                ["alice@example.com"],
            )]));
        let (form, pending) = demo.capture(assertion, None).await?;
        let denied = demo.submit(&form, &pending).await?;
        assert_eq!(
            demo.page(&pending).await?.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(session_cookie(&denied)?.is_none());
        assert_eq!(
            to_bytes(denied.into_body(), 1024).await?,
            "No linked account."
        );
    }
    Ok(())
}

#[tokio::test]
async fn activity_cannot_extend_the_earlier_of_the_idp_and_application_deadlines() -> TestResult {
    for (idp_seconds, deadline) in [
        (Some(600), 600),
        (Some(12 * 3600), 8 * 3600),
        (None, 8 * 3600),
    ] {
        let mut demo = Demo::new().await?;
        let mut assertion = SsoAssertion::new(alice()?, demo.start);
        if let Some(seconds) = idp_seconds {
            assertion =
                assertion.session_not_on_or_after(demo.start + Duration::from_secs(seconds));
        }
        let response = demo.login(assertion, None).await?;
        let cookie = issued_cookie(&response)?;
        let max_age = session_cookie(&response)?
            .and_then(|c| c.max_age())
            .ok_or("missing Max-Age")?;
        assert!((1..=deadline).contains(&u64::try_from(max_age.whole_seconds())?));
        demo.at(deadline - 1);
        assert_eq!(demo.page(&cookie).await?.status(), StatusCode::OK);
        demo.at(deadline);
        assert_eq!(demo.page(&cookie).await?.status(), StatusCode::UNAUTHORIZED);
        demo.at(0);
        assert_eq!(demo.page(&cookie).await?.status(), StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

#[tokio::test]
async fn a_verified_login_that_has_expired_by_session_creation_is_refused() -> TestResult {
    let mut demo = Demo::new().await?;
    let assertion = SsoAssertion::new(alice()?, demo.start)
        .session_not_on_or_after(demo.start + Duration::from_secs(600));
    demo.at(600);
    let denied = demo.login(assertion, None).await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(session_cookie(&denied)?.is_none());
    assert_eq!(
        to_bytes(denied.into_body(), 1024).await?,
        "Sign-in expired."
    );
    Ok(())
}

#[tokio::test]
async fn idp_refusal_leaves_the_browser_anonymous() -> TestResult {
    let mut demo = Demo::new().await?;
    let (form, pending) = demo.capture(SsoOutcome::request_denied(), None).await?;
    let response = form
        .fields()
        .iter()
        .find(|field| field.name() == "SAMLResponse")
        .ok_or("missing response")?;
    let xml = STANDARD.decode(response.value())?;
    let document = roxmltree::Document::parse(std::str::from_utf8(&xml)?)?;
    assert!(document
        .descendants()
        .any(|node| node.has_tag_name("StatusCode")
            && node.attribute("Value")
                == Some("urn:oasis:names:tc:SAML:2.0:status:RequestDenied")));
    assert!(document
        .root_element()
        .children()
        .any(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature"))));
    let denied = demo.submit(&form, &pending).await?;
    assert_eq!(denied.status(), StatusCode::OK);
    assert!(session_cookie(&denied)?.is_none());
    assert_eq!(
        to_bytes(denied.into_body(), 1024).await?,
        "SAML request failed"
    );
    assert_eq!(
        demo.page(&pending).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}
