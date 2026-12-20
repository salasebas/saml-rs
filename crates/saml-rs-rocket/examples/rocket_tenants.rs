//! Exercise two live SP tenants with in-process requests and test keys.
#[path = "../../saml-rs-web/examples/tenants/flow.rs"]
mod flow;
use rocket::tokio::task::yield_now;
use saml_rs::IdpDescriptor;
use saml_rs_rocket::{Sp, TenantRegistry};

fn provider(base: &str, idp: IdpDescriptor, setup: saml_rs_web::SpSetup) -> flow::Result<Sp> {
    Ok(Sp::from_config(base, idp, setup)?)
}

use rocket::tokio::join;
use rocket::{
    http::{ContentType, CookieJar, Status},
    local::asynchronous::Client,
    post, routes,
};
use saml_rs_rocket::{Delivery, Tenant, UnsolicitedLogin, VerifiedLogin};

#[post("/acs", data = "<login>")]
async fn acs(
    sp: Tenant<'_, Sp>,
    sessions: &rocket::State<flow::Sessions>,
    jar: &CookieJar<'_>,
    login: VerifiedLogin,
) -> Result<rocket::response::Redirect, Status> {
    if let Some(id) = sessions
        .issue(sp.0.connection(), login.session())
        .await
        .map_err(|_| Status::InternalServerError)?
    {
        jar.add(rocket::http::Cookie::new("host", id));
    }
    Ok(login.redirect())
}

#[post("/sign-out")]
async fn sign_out(
    sp: Tenant<'_, Sp>,
    sessions: &rocket::State<flow::Sessions>,
    jar: &CookieJar<'_>,
) -> Result<Status, Status> {
    let id = jar.get("host").ok_or(Status::Forbidden)?;
    sessions
        .logout(sp.0.connection(), id.value())
        .await
        .map_err(|_| Status::InternalServerError)?;
    Ok(Status::NoContent)
}

#[post("/unsolicited", data = "<login>")]
fn unsolicited(login: UnsolicitedLogin) -> Status {
    assert_eq!(login.session().name_id_value(), Some("alice@example.org"));
    Status::Ok
}

#[post("/logout")]
async fn logout(sp: Tenant<'_, Sp>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    sp.0.logout_async(
        jar,
        &flow::subject().map_err(|_| Status::InternalServerError)?,
    )
    .await
}

#[cfg(all(test, feature = "redis"))]
const EXPIRED_LOGIN: u16 = 400;

#[cfg(all(test, feature = "redis"))]
use rocket::tokio::spawn;

async fn example(sessions: [flow::Sessions; 2]) -> flow::Result {
    let registries = [TenantRegistry::default(), TenantRegistry::default()];
    let app = |registry, sessions: &flow::Sessions| {
        let mut app = rocket::build()
            .manage(sessions.clone())
            .manage(flow::resolver(registry));
        for mount in ["/alpha", "/beta", "/offline"] {
            app = app
                .mount(mount, Sp::tenant_routes())
                .mount(mount, routes![acs, sign_out, unsolicited, logout]);
        }
        Client::untracked(app)
    };
    let apps = [
        app(&registries[0], &sessions[0]).await?,
        app(&registries[1], &sessions[1]).await?,
    ];
    flow::run(&sessions, &registries, async |i, path, cookie, body| {
        let client = &apps[i];
        let mut req =
            if body.is_empty() && !path.ends_with("/logout") && !path.ends_with("/sign-out") {
                client.get(path)
            } else {
                client.post(path).header(ContentType::Form).body(body)
            };
        if let Some((name, value)) = cookie.split_once('=') {
            req = req.cookie((name.to_owned(), value.to_owned()));
        }
        let reply = req.dispatch().await;
        Ok(flow::Reply {
            status: reply.status().code,
            location: reply
                .headers()
                .get_one("Location")
                .unwrap_or_default()
                .to_owned(),
            cookie: flow::cookie(reply.headers().get("Set-Cookie")),
        })
    })
    .await
}

fn main() -> flow::Result {
    rocket::tokio::runtime::Runtime::new()?.block_on(example(Default::default()))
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
#[rocket::async_test]
async fn live_tenants() -> flow::Result {
    example(Default::default()).await
}

#[cfg(all(test, feature = "redis"))]
#[rocket::async_test]
#[ignore = "run scripts/check-web-replicas"]
async fn shared_replicas() -> flow::Result {
    example([
        flow::Sessions::connect().await?,
        flow::Sessions::connect().await?,
    ])
    .await
}
