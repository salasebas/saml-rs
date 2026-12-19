//! Run a browser login in memory. The demo uses public keys and a fixed user.
#[path = "browser/demo.rs"]
mod demo;
use demo::{alice, form, post, provider, service, trusted, BASE, ISSUER};
use saml_rs::{ForceAuthn, SsoOutcome, SsoResponseBinding, StartSso};
use saml_rs_warp::{Idp, LoginOptions, VerifiedLogin};
use std::sync::Arc;
use warp::{
    http::{header, StatusCode},
    test::request,
    Filter, Reply,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sp = service(
        LoginOptions::default()
            .allow_simple_sign()
            .allow_unsolicited_login(),
    )?;
    let metadata = request().path("/metadata").reply(&sp.metadata()).await;
    let peer = trusted(std::str::from_utf8(metadata.body())?)?;
    let idp = Arc::new(
        Idp::with_mount(ISSUER.parse()?, provider()?, peer)?.allow_simple_sign_responses(),
    );
    let issuer = warp::path("company").and(idp.sso(|_, _| async { SsoOutcome::Success(alice()) }));
    let options = StartSso::post()
        .force_authn(ForceAuthn::Required)
        .response_binding(SsoResponseBinding::SimpleSign);
    let sign_in = |login: VerifiedLogin| async move {
        if login.session().name_id_value() == Some("alice@example.org") {
            login.redirect()
        } else {
            StatusCode::FORBIDDEN.into_response()
        }
    };
    let unsolicited = sp.unsolicited_acs(|session| async move {
        if session.name_id_value() == Some("alice@example.org") {
            "Confirm this login before you continue.".into_response()
        } else {
            StatusCode::FORBIDDEN.into_response()
        }
    })?;
    let app = warp::path!("org" / "auth" / ..).and(
        sp.login_with(options)
            .or(sp.acs(sign_in))
            .or(sp.simple_sign_acs(sign_in)?)
            .or(unsolicited),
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
    let body = form(start.body(), &format!("{ISSUER}/post"))?;
    let response = post("/company/post", &body).reply(&issuer).await;
    let answer = form(response.body(), &format!("{BASE}/simple-sign"))?;
    let result = post("/org/auth/simple-sign", &answer)
        .header("cookie", cookie)
        .reply(&app)
        .await;
    let target = result
        .headers()
        .get(header::LOCATION)
        .ok_or("login failed")?;
    println!("{} {}", result.status(), target.to_str()?);
    Ok(())
}
