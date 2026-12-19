use super::*;
use rocket::{
    data::{Limits, ToByteUnit},
    http::ContentType,
    local::asynchronous::Client,
};
use saml_rs::{
    constants::Binding,
    metadata::{self, Endpoint, IdpMetadataInput},
};
use saml_rs_test::{TestIdp, IDP_CERTIFICATE};
use url::{form_urlencoded, Url};

#[post("/acs", rank = 20)]
fn fallback() -> &'static str {
    "granted"
}

#[rocket::async_test]
async fn only_a_complete_verified_callback_reaches_the_host() -> ResultOf<()> {
    let issuer = "http://127.0.0.1:14981/metadata";
    let sso = "http://127.0.0.1:14981/sso";
    let mut trusted = IdpMetadataInput::default();
    trusted.entity_id = issuer.to_owned();
    trusted.signing_certs = vec![IDP_CERTIFICATE.to_owned()];
    trusted.single_sign_on_services = vec![Endpoint::new(Binding::Redirect, sso)];
    trusted.want_authn_requests_signed = true;
    let app = service_provider(&metadata::generate_idp_metadata(&trusted)?, 0)?
        .mount("/saml", routes![fallback])
        .configure(rocket::Config {
            limits: Limits::default().limit("saml", 16.kibibytes()),
            ..rocket::Config::debug_default()
        });
    let client = Client::tracked(app).await?;
    let invalid = client
        .get("/saml/login?return_to=%2Faccount%7Cx")
        .dispatch()
        .await;
    assert_eq!(invalid.status(), Status::BadRequest);
    assert!(invalid.cookies().iter().next().is_none());
    let xml = client
        .get("/saml/metadata")
        .dispatch()
        .await
        .into_string()
        .await
        .ok_or("missing metadata")?;
    let mut idp = TestIdp::new(
        issuer,
        sso,
        EntityId::try_new("http://localhost:14980/saml/metadata")?,
        &xml,
    )?;
    let start = client.get("/saml/login").dispatch().await;
    let location = Url::parse(start.headers().get_one("Location").ok_or("no redirect")?)?;
    let correlation = start.cookies().iter().next().ok_or("missing cookie")?;
    assert!(correlation.name().starts_with("__Host-saml_"));
    assert_eq!(correlation.path(), Some("/"));
    assert_eq!(correlation.secure(), Some(true));
    assert_eq!(correlation.http_only(), Some(true));
    assert_eq!(correlation.same_site(), Some(SameSite::None));
    let form = idp.respond(
        location.query().ok_or("no request")?,
        SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now()),
    )?;
    let mut body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.fields().iter().map(|f| (f.name(), f.value())))
        .finish();
    assert!(body.len() < 16384);
    body.extend(std::iter::repeat_n('&', 16384 - body.len()));
    for (content, data, expected) in [
        (
            ContentType::Plain,
            body.clone(),
            Status::UnsupportedMediaType,
        ),
        (
            ContentType::Form,
            "SAMLResponse=bad".into(),
            Status::BadRequest,
        ),
        (
            ContentType::Form,
            format!("{body}x"),
            Status::PayloadTooLarge,
        ),
    ] {
        let response = client
            .post("/saml/acs")
            .header(content)
            .body(data)
            .dispatch()
            .await;
        assert_eq!(response.status(), expected);
        assert_eq!(
            client.get("/account").dispatch().await.status(),
            Status::Unauthorized
        );
        assert_eq!(
            client
                .get("/sessions")
                .dispatch()
                .await
                .into_string()
                .await
                .as_deref(),
            Some("0")
        );
    }
    let response = client
        .post("/saml/acs")
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::SeeOther);
    let cleared = response
        .cookies()
        .get(correlation.name())
        .ok_or("missing removal")?;
    assert_eq!(cleared.max_age(), Some(rocket::time::Duration::ZERO));
    assert_eq!(cleared.secure(), Some(true));
    assert_eq!(cleared.path(), Some("/"));
    assert!(response.cookies().get("account").is_some());
    assert_eq!(client.get("/account").dispatch().await.status(), Status::Ok);
    let local = client.post("/local").dispatch().await;
    assert_eq!(local.status(), Status::SeeOther);
    for redirect in [response, local] {
        let target = redirect
            .headers()
            .get_one("Location")
            .ok_or("missing redirect")?;
        let url = Url::parse("http://localhost:14980")?.join(target)?;
        assert_eq!(url.as_str(), "http://localhost:14980/");
        assert_eq!(client.get(url.path()).dispatch().await.status(), Status::Ok);
    }
    assert_eq!(
        client.get("/account").dispatch().await.status(),
        Status::Unauthorized
    );
    Ok(())
}
