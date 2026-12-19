use super::*;
use saml_rs::{
    constants::Binding,
    metadata::{self, Endpoint, IdpMetadataInput},
};
use saml_rs_test::{TestIdp, IDP_CERTIFICATE};
use url::{form_urlencoded, Url};
use warp::test::request;

#[tokio::test]
async fn callbacks_end_routing_before_permissive_host_fallbacks(
) -> Result<(), Box<dyn std::error::Error>> {
    let issuer = "http://127.0.0.1:14981/metadata";
    let sso = "http://127.0.0.1:14981/sso";
    let mut trusted = IdpMetadataInput::default();
    trusted.entity_id = issuer.to_owned();
    trusted.signing_certs = vec![IDP_CERTIFICATE.to_owned()];
    trusted.single_sign_on_services = vec![Endpoint::new(Binding::Redirect, sso)];
    trusted.want_authn_requests_signed = true;
    let sp = service_provider(&metadata::generate_idp_metadata(&trusted)?, 0)?;
    let sessions = Sessions::default();
    let app = routes(sp, sessions.clone())
        .or(warp::post().map(|| "granted"))
        .recover(|_| async { Ok::<_, std::convert::Infallible>("granted") });
    let xml = request().path("/saml/metadata").reply(&app).await;
    let mut idp = TestIdp::new(
        issuer,
        sso,
        EntityId::try_new("http://localhost:14980/saml/metadata")?,
        std::str::from_utf8(xml.body())?,
    )?;
    let acs = "/saml/acs";
    assert_eq!(request().path(acs).reply(&app).await.status(), 405);
    assert_eq!(request().path("/account").reply(&app).await.status(), 401);
    for denied in [true, false] {
        let start = request().path("/saml/login").reply(&app).await;
        let location = Url::parse(start.headers()[header::LOCATION].to_str()?)?;
        let cookie = start.headers()[header::SET_COOKIE]
            .to_str()?
            .split_once(';')
            .ok_or("missing attributes")?
            .0;
        let outcome = if denied {
            SsoOutcome::request_denied()
        } else {
            SsoOutcome::Success(SsoAssertion::new(
                NameId::email_address(ALICE),
                SystemTime::now(),
            ))
        };
        let form = idp.respond(location.query().ok_or("missing query")?, outcome)?;
        let mut body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.fields().iter().rev().map(|f| (f.name(), f.value())))
            .finish();
        let post = || {
            request()
                .method("POST")
                .path(acs)
                .header("cookie", format!("theme=dark; {cookie}"))
                .header("content-type", "application/x-www-form-urlencoded")
        };
        if !denied {
            assert_eq!(
                post()
                    .body(format!("{body}&{body}"))
                    .reply(&app)
                    .await
                    .status(),
                400
            );
            body.extend(std::iter::repeat_n('&', 1024 * 1024 - body.len()));
            assert_eq!(
                post().body(format!("{body}x")).reply(&app).await.status(),
                413
            );
        }
        let response = post().body(body).reply(&app).await;
        if denied {
            assert_eq!(response.status(), 403);
            assert!(sessions.lock().map_err(|_| "session lock")?.is_empty());
        } else {
            assert_eq!(response.status(), 303);
            let cookies = response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .map(|v| v.to_str())
                .collect::<Result<Vec<_>, _>>()?;
            assert!(cookies.iter().any(|v| v.starts_with("account=")));
            assert!(cookies
                .iter()
                .any(|v| v.starts_with("__Host-saml-") && v.contains("Max-Age=0")));
            assert_eq!(sessions.lock().map_err(|_| "session lock")?.len(), 1);
        }
    }
    Ok(())
}
