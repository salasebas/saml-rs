use axum::http::{request::Builder, HeaderValue};

use super::*;

#[path = "../../../../crates/saml-web/tests_support/correlation.rs"]
mod correlation;

async fn send(
    harness: &Harness,
    mut request: Builder,
    cookies: Vec<Vec<u8>>,
    body: Body,
) -> TestResult<Response<Body>> {
    for value in cookies {
        request = request.header(header::COOKIE, HeaderValue::from_bytes(&value)?);
    }
    Ok(harness.router.clone().oneshot(request.body(body)?).await?)
}

fn without_prefix(cookie: &str) -> TestResult<&str> {
    Ok(cookie.strip_prefix("__Host-").ok_or("no __Host- prefix")?)
}

#[tokio::test]
async fn only_the_exact_pending_cookie_finishes_a_login() -> TestResult {
    let harness = Harness::new().await?;
    let login = harness.start_login(None).await?;
    let fields = harness.respond(&login, alice(harness.start))?;
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&fields)
        .finish();
    let submit = async |cookies| {
        let request = Request::post(paths::ACS)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        send(&harness, request, cookies, Body::from(body.clone())).await
    };

    let planted = vec![without_prefix(&login.pending_cookie)?.into()];
    assert_eq!(submit(planted).await?.status(), StatusCode::BAD_REQUEST);
    for (cookies, _) in correlation::refused(&login.pending_cookie) {
        let shown = correlation::show(&cookies);
        let response = submit(cookies).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{shown}");
    }
    let cookies = correlation::accepted(&login.pending_cookie, correlation::NON_ASCII);
    let accepted = submit(cookies).await?;
    assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&accepted, "__Host-sp_session").is_some());
    Ok(())
}

async fn check_session_cookie(harness: &Harness) -> TestResult {
    let session = harness.sign_in(alice(harness.start)).await?;
    let home = async |cookies| send(harness, Request::get("/"), cookies, Body::empty()).await;
    let logout = async |cookies| {
        let request = Request::post(paths::LOGOUT).header(header::ORIGIN, SP_ORIGIN);
        send(harness, request, cookies, Body::empty()).await
    };

    for planted in [
        without_prefix(&session)?.into(),
        format!("\u{a0}{session}").into_bytes(),
        session.replacen("__Host-", "__Host%2D", 1).into_bytes(),
    ] {
        let response = home(vec![planted.clone()]).await?;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&response)?, paths::LOGIN);
        assert!(logout(vec![planted]).await?.status().is_redirection());
    }

    let repeated = vec![session.clone().into_bytes(); 2];
    let refused = home(repeated.clone()).await?;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let refused = logout(repeated).await?;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

    let signed_in = home(correlation::accepted(&session, correlation::NON_ASCII)).await?;
    assert_eq!(signed_in.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn only_the_exact_session_cookie_opens_a_session() -> TestResult {
    check_session_cookie(&Harness::new().await?).await
}

#[cfg(feature = "adapter")]
#[tokio::test]
async fn the_adapter_application_reads_only_the_exact_session_cookie() -> TestResult {
    let harness = Harness::serving(|config, clock, replay| {
        Ok(axum_sp::adapter_router(config, clock, replay)?)
    })
    .await?;
    check_session_cookie(&harness).await
}
