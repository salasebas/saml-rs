//! Exercise two live SP tenants with in-process requests and test keys.
#[path = "../../saml-rs-web/examples/tenants/flow.rs"]
mod flow;
use saml_rs::{Credentials, IdpDescriptor};
use saml_rs_warp::{Sp, TenantRegistry};
use tokio::task::yield_now;

fn provider(
    base: &str,
    idp: IdpDescriptor,
    keys: Credentials,
    options: saml_rs_web::LoginOptions,
) -> flow::Result<Sp> {
    Ok(Sp::with_login_options(base.parse()?, idp, keys, options)?)
}

use saml_rs_warp::{tenant_routes, TenantResolver};
use std::sync::Arc;
use tokio::join;
use warp::{
    http::{Request, StatusCode},
    Filter, Reply,
};

async fn example() -> flow::Result {
    let registries = [TenantRegistry::default(), TenantRegistry::default()];
    let apps = registries.each_ref().map(|registry| {
        let resolve = Arc::new(flow::resolver(registry));
        TenantResolver::new(move |path| {
            let resolve = resolve.clone();
            async move {
                let Some(sp) = resolve.resolve(&path).await? else {
                    return Ok(None);
                };
                let login = sp.login();
                let acs = sp.acs(|login| async move { login.redirect() });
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
    flow::run(&registries, async |i, path, cookie, body| {
        let req = if body.is_empty() && !path.ends_with("/logout") {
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
            cookie: header("set-cookie")
                .split(';')
                .next()
                .unwrap_or_default()
                .to_owned(),
        })
    })
    .await
}

#[tokio::main]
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
#[tokio::test]
async fn live_tenants() -> flow::Result {
    example().await
}
