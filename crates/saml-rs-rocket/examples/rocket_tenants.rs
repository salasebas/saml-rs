//! Exercise two live SP tenants with in-process requests and test keys.
#[path = "../../saml-rs-web/examples/tenants/flow.rs"]
mod flow;
use rocket::tokio::task::yield_now;
use saml_rs::{Credentials, IdpDescriptor};
use saml_rs_rocket::{Sp, TenantRegistry};

fn provider(
    base: &str,
    idp: IdpDescriptor,
    keys: Credentials,
    options: saml_rs_web::LoginOptions,
) -> flow::Result<Sp> {
    Ok(Sp::with_login_options(base, idp, keys, options)?)
}

use rocket::tokio::join;
use rocket::{
    http::{ContentType, CookieJar, Status},
    local::asynchronous::Client,
    post, routes,
};
use saml_rs_rocket::{Delivery, Tenant, UnsolicitedLogin, VerifiedLogin};

#[post("/acs", data = "<login>")]
fn acs(login: VerifiedLogin) -> rocket::response::Redirect {
    login.redirect()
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

async fn example() -> flow::Result {
    let registries = [TenantRegistry::default(), TenantRegistry::default()];
    let app = |registry| {
        let mut app = rocket::build().manage(flow::resolver(registry));
        for mount in ["/alpha", "/beta", "/offline"] {
            app = app
                .mount(mount, Sp::tenant_routes())
                .mount(mount, routes![acs, unsolicited, logout]);
        }
        Client::untracked(app)
    };
    let apps = [app(&registries[0]).await?, app(&registries[1]).await?];
    flow::run(&registries, async |i, path, cookie, body| {
        let client = &apps[i];
        let mut req = if body.is_empty() && !path.ends_with("/logout") {
            client.get(path)
        } else {
            client.post(path).header(ContentType::Form).body(body)
        };
        if let Some((name, value)) = cookie.split_once('=') {
            req = req.cookie((name.to_owned(), value.to_owned()));
        }
        let reply = req.dispatch().await;
        let header = |name: &str| reply.headers().get_one(name).unwrap_or_default().to_owned();
        Ok(flow::Reply {
            status: reply.status().code,
            location: header("Location"),
            cookie: header("Set-Cookie")
                .split(';')
                .next()
                .unwrap_or_default()
                .to_owned(),
        })
    })
    .await
}

fn main() -> flow::Result {
    rocket::tokio::runtime::Runtime::new()?.block_on(example())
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
    example().await
}
