//! Compare default and registered SP identities through local HTTP requests.
#[path = "../../saml-rs-web/examples/setup/flow.rs"]
mod flow;
use flow::{Result, BASE};
use saml_rs_rocket::Sp;

async fn example() -> Result {
    flow::run(async |idp, keys, setup| {
        let sp = match setup {
            Some(setup) => Sp::from_config(BASE, idp, setup)?,
            None => Sp::new(BASE, idp, keys)?,
        };
        let routes = sp.routes_with_logout();
        let app = rocket::build().manage(sp).mount("/auth", routes);
        let client = rocket::local::asynchronous::Client::tracked(app).await?;
        let xml = client
            .get("/auth/metadata")
            .dispatch()
            .await
            .into_string()
            .await
            .ok_or("missing metadata")?;
        let login = client.get("/auth/login").dispatch().await;
        Ok((
            xml,
            login
                .headers()
                .get_one("location")
                .ok_or("missing redirect")?
                .to_owned(),
        ))
    })
    .await
}

#[rocket::main]
async fn main() -> Result {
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
#[rocket::async_test]
async fn registered_and_default_login() -> Result {
    example().await
}
