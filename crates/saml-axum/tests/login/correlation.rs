use super::*;
use axum::http::HeaderValue;

#[path = "../../../saml-web/tests_support/correlation.rs"]
mod cookies;

#[tokio::test]
async fn only_the_exact_cookie_name_finishes_a_login() -> TestResult {
    let federation = Federation::new()?;
    let app = federation.saml.routes(success);
    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            form.fields()
                .iter()
                .map(|field| (field.name(), field.value())),
        )
        .finish();
    let submit = async |headers: Vec<Vec<u8>>| -> TestResult<Response> {
        let mut request =
            Request::post(ACS).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for value in headers {
            request = request.header(header::COOKIE, HeaderValue::from_bytes(&value)?);
        }
        let request = request.body(Body::from(body.clone()))?;
        Ok(app.clone().oneshot(request).await?)
    };
    for (headers, status) in cookies::refused(&login.cookie) {
        let shown = cookies::show(&headers);
        assert_eq!(submit(headers).await?.status(), status, "{shown}");
    }
    let accepted = submit(cookies::accepted(&login.cookie, cookies::NON_ASCII)).await?;
    assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
    check_cleared(&accepted, &login.cookie)
}
