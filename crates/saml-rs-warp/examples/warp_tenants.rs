//! Exercise two live SP tenants with in-process requests and test keys.
#[path = "../../saml-rs-web/examples/tenants/flow.rs"]
mod flow;
use saml_rs::IdpDescriptor;
use saml_rs_warp::{Sp, TenantRegistry};
use tokio::task::yield_now;

fn provider(base: &str, idp: IdpDescriptor, setup: saml_rs_web::SpSetup) -> flow::Result<Sp> {
    Ok(Sp::from_config(base.parse()?, idp, setup)?)
}

use saml_rs_warp::{tenant_routes, TenantResolver};
use std::sync::Arc;
use tokio::join;
use warp::{
    http::{Request, StatusCode},
    Filter, Reply,
};

#[cfg(all(test, feature = "redis"))]
const EXPIRED_LOGIN: u16 = 500;

#[cfg(all(test, feature = "redis"))]
use tokio::spawn;

async fn example(sessions: [flow::Sessions; 2]) -> flow::Result {
    let registries = [TenantRegistry::default(), TenantRegistry::default()];
    let apps = [0, 1].map(|i| {
        let registry = &registries[i];
        let sessions = sessions[i].clone();
        let resolve = Arc::new(flow::resolver(registry));
        TenantResolver::new(move |path| {
            let resolve = resolve.clone();
            let sessions = sessions.clone();
            async move {
                let Some(sp) = resolve.resolve(&path).await? else {
                    return Ok(None);
                };
                let login = sp.login();
                let tenant = sp.connection().to_owned();
                let db = sessions.clone();
                let acs = sp.acs(move |login| {
                    let tenant = tenant.clone();
                    let db = db.clone();
                    async move {
                        match db.issue(&tenant, login.session()).await {
                            Ok(Some(id)) => warp::reply::with_header(
                                login.redirect(),
                                "set-cookie",
                                format!("host={id}"),
                            )
                            .into_response(),
                            Ok(None) => login.redirect(),
                            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        }
                    }
                });
                let tenant = sp.connection().to_owned();
                let sign_out = warp::path!("sign-out")
                    .and(warp::post())
                    .and(warp::cookie("host"))
                    .then(move |id: String| {
                        let tenant = tenant.clone();
                        let sessions = sessions.clone();
                        async move {
                            match sessions.logout(&tenant, &id).await {
                                Ok(()) => StatusCode::NO_CONTENT,
                                Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
                            }
                            .into_response()
                        }
                    });
                let unsolicited = sp
                    .unsolicited_acs(|_| async { StatusCode::OK.into_response() })
                    .map_err(|_| saml_rs_warp::Unavailable)?;
                let slo = sp.slo();
                let subject = flow::subject().map_err(|_| saml_rs_warp::Unavailable)?;
                let logout = warp::path!("logout").and(warp::post()).then(move || {
                    let subject = subject.clone();
                    let sp = sp.clone();
                    async move {
                        sp.logout(subject)
                            .await
                            .unwrap_or_else(Reply::into_response)
                    }
                });
                let routes = warp::path::param::<String>()
                    .and(
                        login
                            .or(acs)
                            .unify()
                            .or(unsolicited)
                            .unify()
                            .or(sign_out)
                            .unify()
                            .or(logout)
                            .unify()
                            .or(slo)
                            .unify(),
                    )
                    .map(|_, response| response)
                    .boxed();
                Ok(Some(Arc::new(routes)))
            }
        })
    });
    flow::run(&sessions, &registries, async |i, path, cookie, body| {
        let req = if body.is_empty() && !path.ends_with("/logout") && !path.ends_with("/sign-out") {
            Request::get(path)
        } else {
            Request::post(path)
        };
        let req = req
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(http_body_util::Full::new(std::io::Cursor::new(
                body.as_bytes().to_vec(),
            )))?;
        let reply = tenant_routes(&apps[i], req).await;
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
                    .iter()
                    .filter_map(|h| h.to_str().ok()),
            ),
        })
    })
    .await
}

#[tokio::main]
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
#[tokio::test]
async fn live_tenants() -> flow::Result {
    example(Default::default()).await
}

#[cfg(all(test, feature = "redis"))]
#[tokio::test]
#[ignore = "run scripts/check-web-replicas"]
async fn shared_replicas() -> flow::Result {
    example([
        flow::Sessions::connect().await?,
        flow::Sessions::connect().await?,
    ])
    .await
}
