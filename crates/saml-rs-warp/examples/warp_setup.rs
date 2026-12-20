//! Compare default and registered SP identities through local HTTP requests.
#[path = "../../saml-rs-web/examples/setup/flow.rs"]
mod flow;
use flow::{Result, BASE};
use saml_rs_warp::Sp;

async fn example() -> Result {
    flow::run(async |idp, keys, setup| {
        let sp = match setup {
            Some(setup) => Sp::from_config(BASE.parse()?, idp, setup)?,
            None => Sp::new(BASE.parse()?, idp, keys)?,
        };
        let sp = std::sync::Arc::new(sp);
        let routes = sp.routes(|login| async move { login.redirect() })?;
        let xml = warp::test::request()
            .path("/auth/metadata")
            .reply(&routes)
            .await;
        let login = warp::test::request()
            .path("/auth/login")
            .reply(&routes)
            .await;
        Ok((
            String::from_utf8(xml.body().to_vec())?,
            login.headers()["location"].to_str()?.to_owned(),
        ))
    })
    .await
}

#[tokio::main]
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
#[tokio::test]
async fn registered_and_default_login() -> Result {
    example().await
}
