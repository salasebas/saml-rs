//! Exercise two live SP tenants with in-process requests and test keys.
#[path = "../../saml-rs-web/examples/tenants/flow.rs"]
mod flow;
use actix_web::rt::task::yield_now;
use saml_rs::IdpDescriptor;
use saml_rs_actix_web::{Sp, TenantRegistry};

fn provider(base: &str, idp: IdpDescriptor, setup: saml_rs_web::SpSetup) -> flow::Result<Sp> {
    Ok(Sp::from_config(base.parse()?, idp, setup)?)
}

use actix_web::{
    test::{call_service, init_service, TestRequest},
    web, App, FromRequest, HttpRequest, HttpResponse,
};
use futures_util::join;
use saml_rs_actix_web::Tenant;

#[cfg(all(test, feature = "redis"))]
const EXPIRED_LOGIN: u16 = 500;

#[cfg(all(test, feature = "redis"))]
use actix_web::rt::spawn;

async fn example(sessions: [flow::Sessions; 2]) -> flow::Result {
    let registries = [TenantRegistry::default(), TenantRegistry::default()];
    let app = |registry, sessions: &flow::Sessions| {
        App::new()
            .app_data(web::Data::new(sessions.clone()))
            .app_data(web::Data::new(flow::resolver(registry)))
            .route(
                "/{team}/login",
                web::get().to(async |Tenant(sp): Tenant<Sp>, req| Sp::login(sp, req).await),
            )
            .route(
                "/{team}/acs",
                web::post().to(
                    async |Tenant(sp): Tenant<Sp>,
                           req: HttpRequest,
                           payload: web::Payload,
                           sessions: web::Data<flow::Sessions>| {
                        let fields =
                            web::Form::from_request(&req, &mut payload.into_inner()).await?;
                        let tenant = sp.connection().to_owned();
                        Sp::acs(sp, &req, fields, async |login| {
                            let mut response = login.redirect();
                            if let Some(id) = sessions
                                .issue(&tenant, login.session())
                                .await
                                .map_err(actix_web::error::ErrorInternalServerError)?
                            {
                                response.cookie(actix_web::cookie::Cookie::new("host", id));
                            }
                            Ok(response.finish())
                        })
                        .await
                    },
                ),
            )
            .route(
                "/{team}/unsolicited",
                web::post().to(
                    async |Tenant(sp): Tenant<Sp>, req: HttpRequest, payload: web::Payload| {
                        let fields =
                            web::Form::from_request(&req, &mut payload.into_inner()).await?;
                        Sp::unsolicited_acs(sp, &req, fields, async |_| {
                            Ok(HttpResponse::Ok().finish())
                        })
                        .await
                    },
                ),
            )
            .route(
                "/{team}/sign-out",
                web::post().to(
                    async |Tenant(sp): Tenant<Sp>,
                           req: HttpRequest,
                           sessions: web::Data<flow::Sessions>| {
                        let cookie = req
                            .cookie("host")
                            .ok_or_else(|| actix_web::error::ErrorForbidden("missing session"))?;
                        sessions
                            .logout(sp.connection(), cookie.value())
                            .await
                            .map_err(actix_web::error::ErrorInternalServerError)?;
                        Ok::<_, actix_web::Error>(HttpResponse::NoContent().finish())
                    },
                ),
            )
            .route(
                "/{team}/logout",
                web::post().to(async |Tenant(sp): Tenant<Sp>| {
                    Sp::logout(
                        sp,
                        flow::subject().map_err(actix_web::error::ErrorInternalServerError)?,
                    )
                    .await
                }),
            )
            .route(
                "/{team}/slo",
                web::get().to(async |Tenant(sp): Tenant<Sp>, req| Sp::slo(sp, req).await),
            )
    };
    let apps = [
        init_service(app(&registries[0], &sessions[0])).await,
        init_service(app(&registries[1], &sessions[1])).await,
    ];
    for (path, status) in [("/missing/acs", 404), ("/offline/unsolicited", 503)] {
        let invalid = TestRequest::post()
            .uri(path)
            .insert_header(("content-type", "text/plain"))
            .to_request();
        assert_eq!(
            call_service(&apps[0], invalid).await.status().as_u16(),
            status
        );
    }
    flow::run(&sessions, &registries, async |i, path, cookie, body| {
        let req = if body.is_empty() && !path.ends_with("/logout") && !path.ends_with("/sign-out") {
            TestRequest::get()
        } else {
            TestRequest::post()
        };
        let req = req
            .uri(path)
            .insert_header(("cookie", cookie))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(body.to_owned());
        let reply = call_service(&apps[i], req.to_request()).await;
        let header = |name: &str| {
            reply
                .headers()
                .get(name)
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        Ok(flow::Reply {
            status: reply.status().as_u16(),
            location: header("location"),
            cookie: flow::cookie(
                reply
                    .headers()
                    .get_all("set-cookie")
                    .filter_map(|h| h.to_str().ok()),
            ),
        })
    })
    .await
}

#[actix_web::main]
async fn main() -> flow::Result {
    example(Default::default()).await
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
#[actix_web::test]
async fn live_tenants() -> flow::Result {
    example(Default::default()).await
}

#[cfg(all(test, feature = "redis"))]
#[actix_web::test]
#[ignore = "run scripts/check-web-replicas"]
async fn shared_replicas() -> flow::Result {
    example([
        flow::Sessions::connect().await?,
        flow::Sessions::connect().await?,
    ])
    .await
}
