//! Exercise two live SP tenants with in-process requests and test keys.
#[path = "../../saml-rs-web/examples/tenants/flow.rs"]
mod flow;
use actix_web::rt::task::yield_now;
use saml_rs::{Credentials, IdpDescriptor};
use saml_rs_actix_web::{Sp, TenantRegistry};

fn provider(
    base: &str,
    idp: IdpDescriptor,
    keys: Credentials,
    options: saml_rs_web::LoginOptions,
) -> flow::Result<Sp> {
    Ok(Sp::with_login_options(base.parse()?, idp, keys, options)?)
}

use actix_web::{
    test::{call_service, init_service, TestRequest},
    web, App, FromRequest, HttpRequest, HttpResponse,
};
use futures_util::join;
use saml_rs_actix_web::Tenant;

async fn example() -> flow::Result {
    let registries = [TenantRegistry::default(), TenantRegistry::default()];
    let app = |registry| {
        App::new()
            .app_data(web::Data::new(flow::resolver(registry)))
            .route(
                "/{team}/login",
                web::get().to(async |Tenant(sp): Tenant<Sp>, req| Sp::login(sp, req).await),
            )
            .route(
                "/{team}/acs",
                web::post().to(
                    async |Tenant(sp): Tenant<Sp>, req: HttpRequest, payload: web::Payload| {
                        let fields =
                            web::Form::from_request(&req, &mut payload.into_inner()).await?;
                        Sp::acs(sp, &req, fields, async |login| {
                            Ok(login.redirect().finish())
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
        init_service(app(&registries[0])).await,
        init_service(app(&registries[1])).await,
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
    flow::run(&registries, async |i, path, cookie, body| {
        let req = if body.is_empty() && !path.ends_with("/logout") {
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
            cookie: header("set-cookie")
                .split(';')
                .next()
                .unwrap_or_default()
                .to_owned(),
        })
    })
    .await
}

#[actix_web::main]
async fn main() -> flow::Result {
    example().await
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
    example().await
}
