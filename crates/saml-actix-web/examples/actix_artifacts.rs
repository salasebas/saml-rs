//! Exchange request and response artifacts with in-process SOAP transports.

#[path = "../../saml-web/examples/artifacts/flow.rs"]
mod flow;

use actix_web::{
    dev::ServiceResponse,
    http::{header, StatusCode},
    test::{call_service, init_service, read_body, TestRequest},
    web, App, HttpMessage, HttpRequest, HttpResponse,
};
use flow::Case;
use saml_actix_web::{Idp, MemoryStore, Sp};
use saml_rs::{NameId, SsoAssertion, SsoOutcome};
use std::time::SystemTime;
use url::Url;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn sso(
    idp: web::Data<Idp>,
    req: HttpRequest,
    payload: web::Payload,
) -> actix_web::Result<HttpResponse> {
    Idp::sso_artifact(idp, &req, payload, async |_| {
        SsoOutcome::Success(SsoAssertion::new(
            NameId::email_address("alice@example.com"),
            SystemTime::now(),
        ))
    })
    .await
}

async fn acs(
    sp: web::Data<Sp>,
    req: HttpRequest,
    payload: web::Payload,
) -> actix_web::Result<HttpResponse> {
    Sp::artifact_acs(sp, &req, payload, async |login| {
        assert_eq!(login.session().name_id_value(), Some("alice@example.com"));
        Ok(login.redirect().finish())
    })
    .await
}

async fn delivery(
    response: ServiceResponse,
    target: &str,
    post: bool,
) -> Result<impl Fn() -> TestRequest> {
    let url = Url::parse(target)?;
    let data = if post {
        assert_eq!(response.status(), StatusCode::OK);
        let body = read_body(response).await;
        let html = std::str::from_utf8(&body)?;
        assert!(html.contains(target));
        flow::form(html)?
    } else {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(header::LOCATION)
            .ok_or("missing redirect")?
            .to_str()?;
        location
            .strip_prefix(&format!("{target}?"))
            .ok_or("unexpected target")?
            .to_owned()
    };
    assert!(data.contains("SAMLart="));
    Ok(move || {
        if post {
            TestRequest::post()
                .uri(url.path())
                .insert_header((header::CONTENT_TYPE, "application/x-www-form-urlencoded"))
                .set_payload(data.clone())
        } else {
            TestRequest::get().uri(&format!("{}?{data}", url.path()))
        }
    })
}

async fn exchange(case: Case, post: bool) -> Result {
    let f = flow::setup(case, post)?;
    let sp = Sp::with_artifacts(
        flow::SP.parse()?,
        f.idp,
        f.credentials,
        f.options,
        f.sp_artifacts,
    )?
    .with_stores(MemoryStore::new(16), flow::login_replay());
    let idp = Idp::with_artifacts(flow::IDP.parse()?, f.config, f.sp, f.idp_artifacts)?
        .with_replay_cache(flow::login_replay());
    let app = init_service(
        App::new()
            .app_data(web::Data::new(sp))
            .app_data(web::Data::new(idp))
            .route(
                "/sp/login",
                web::get().to(move |sp, req| Sp::login_with(sp, req, flow::start(post))),
            )
            .route("/sp/metadata", web::get().to(Sp::metadata))
            .route("/idp/metadata", web::get().to(Idp::metadata))
            .route("/idp/artifact", web::route().to(sso))
            .route("/sp/artifact", web::route().to(acs))
            .route("/sp/resolve", web::post().to(Sp::resolve))
            .route("/idp/resolve", web::post().to(Idp::resolve)),
    )
    .await;
    if matches!(case, Case::Success) && !post {
        for base in [flow::SP, flow::IDP] {
            let url = Url::parse(base)?;
            let request = TestRequest::get()
                .uri(&format!("{}/metadata", url.path()))
                .to_request();
            let body = read_body(call_service(&app, request).await).await;
            let xml = std::str::from_utf8(&body)?;
            assert!(xml.contains(&format!("{base}/resolve")));
            assert!(xml.contains(&format!("{base}/artifact")));
        }
        let soap = |path: &str| {
            TestRequest::post()
                .uri(path)
                .insert_header((header::CONTENT_TYPE, "text/xml; charset=utf-8"))
                .set_payload("<broken>")
                .to_request()
        };
        assert_eq!(
            call_service(&app, soap("/sp/resolve")).await.status(),
            StatusCode::FORBIDDEN
        );
        let request = soap("/sp/resolve");
        request.extensions_mut().insert(flow::idp_peer()?);
        for req in [request, soap("/idp/resolve")] {
            let fault = call_service(&app, req).await;
            assert_eq!(fault.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert!(std::str::from_utf8(&read_body(fault).await)?.contains("Fault"));
        }
    }
    let start = call_service(
        &app,
        TestRequest::get()
            .uri("/sp/login?return_to=/account")
            .to_request(),
    )
    .await;
    let cookie = start
        .response()
        .cookies()
        .next()
        .ok_or("missing cookie")?
        .into_owned();
    let request = delivery(start, "https://idp.example/idp/artifact", post).await?;
    let issued = call_service(&app, request().to_request()).await;
    if matches!(case, Case::WrongPeer | Case::Expired) {
        assert_eq!(issued.status(), StatusCode::FORBIDDEN);
        return Ok(());
    }
    let response = delivery(issued, "https://sp.example/sp/artifact", post).await?;
    let callback = || response().cookie(cookie.clone()).to_request();
    let result = call_service(&app, callback()).await;
    if matches!(case, Case::Unavailable) {
        assert_eq!(result.status(), StatusCode::BAD_REQUEST);
    } else {
        assert_eq!(result.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            result
                .headers()
                .get(header::LOCATION)
                .ok_or("missing return path")?,
            "https://sp.example/account"
        );
    }
    assert_eq!(
        call_service(&app, callback()).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call_service(&app, request().to_request()).await.status(),
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[actix_web::main]
async fn main() -> Result {
    for post in [false, true] {
        exchange(Case::Success, post).await?;
    }
    for case in [Case::WrongPeer, Case::Expired, Case::Unavailable] {
        exchange(case, false).await?;
    }
    println!("GET and POST logins passed. Invalid or repeated exchanges were rejected.");
    Ok(())
}

#[cfg(all(
    test,
    any(
        feature = "crypto-bergshamra",
        feature = "crypto-rustcrypto",
        feature = "crypto-aws-lc",
        feature = "crypto-fips"
    )
))]
mod tests {
    use super::*;
    use saml_actix_web::SpSetup;
    use saml_rs::{SamlError, SsoResponseBinding};
    use std::{
        sync::{mpsc, Mutex},
        time::Duration,
    };

    #[test]
    fn artifact_logins_require_successful_single_use_resolution() -> Result {
        main()
    }

    #[actix_web::test]
    async fn a_full_request_store_refuses_to_start_a_login() -> Result {
        let f = flow::setup(Case::Success, false)?;
        let setup = SpSetup::new(f.credentials).artifacts(flow::full_request_store()?);
        let sp = Sp::from_config(flow::SP.parse()?, f.idp, setup)?;
        let start = || flow::start(false).response_binding(SsoResponseBinding::Post);
        let app = init_service(App::new().app_data(web::Data::new(sp)).route(
            "/sp/login",
            web::get().to(move |sp, req| Sp::login_with(sp, req, start())),
        ))
        .await;
        let request = TestRequest::get().uri("/sp/login").to_request();
        assert_eq!(
            call_service(&app, request).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        Ok(())
    }

    async fn post_acs(
        sp: web::Data<Sp>,
        req: HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
    ) -> actix_web::Result<HttpResponse> {
        Sp::acs(sp, &req, fields, async |login| {
            Ok(login.redirect().finish())
        })
        .await
    }

    fn closed() -> SamlError {
        SamlError::Invalid("the exchange ended".into())
    }

    #[actix_web::test]
    async fn a_waiting_resolution_leaves_the_slot_of_other_logins() -> Result {
        let f = flow::setup(Case::Success, false)?;
        let (started, waiting) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let artifacts = f.sp_artifacts.resolve_responses(move |_| {
            started.send(()).map_err(|_| closed())?;
            let _ = released.lock().map_err(|_| closed())?.recv();
            Err(closed())
        });
        let setup = SpSetup::new(f.credentials)
            .artifacts(artifacts)
            .concurrency(1);
        let sp = Sp::from_config(flow::SP.parse()?, f.idp, setup)?;
        let idp = Idp::with_artifacts(flow::IDP.parse()?, f.config, f.sp, f.idp_artifacts)?;
        let app = init_service(
            App::new()
                .app_data(web::Data::new(sp))
                .app_data(web::Data::new(idp))
                .route(
                    "/sp/login",
                    web::get().to(|sp, req| Sp::login_with(sp, req, flow::start(false))),
                )
                .route("/idp/artifact", web::route().to(sso))
                .route("/sp/artifact", web::route().to(acs))
                .route("/sp/acs", web::post().to(post_acs)),
        )
        .await;
        let start = call_service(&app, TestRequest::get().uri("/sp/login").to_request()).await;
        let cookie = start
            .response()
            .cookies()
            .next()
            .ok_or("missing cookie")?
            .into_owned();
        let request = delivery(start, "https://idp.example/idp/artifact", false).await?;
        let issued = call_service(&app, request().to_request()).await;
        let response = delivery(issued, "https://sp.example/sp/artifact", false).await?;
        let callback = || response().cookie(cookie.clone()).to_request();
        let others = async {
            actix_web::rt::task::spawn_blocking(move || {
                waiting.recv_timeout(Duration::from_secs(10))
            })
            .await??;
            let login = TestRequest::post()
                .uri("/sp/acs")
                .insert_header((header::CONTENT_TYPE, "application/x-www-form-urlencoded"))
                .set_payload("SAMLResponse=response&RelayState=unknown")
                .to_request();
            let login = call_service(&app, login).await.status();
            let artifact = call_service(&app, callback()).await.status();
            drop(release);
            Result::Ok((login, artifact))
        };
        let (held, others) = futures_util::join!(call_service(&app, callback()), others);
        assert_eq!(
            others?,
            (StatusCode::BAD_REQUEST, StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(held.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }
}
