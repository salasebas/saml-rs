//! Compare default and registered SP identities through local HTTP requests.
#[path = "../../saml-rs-web/examples/setup/flow.rs"]
mod flow;
use flow::{Result, BASE};
use saml_rs_actix_web::Sp;

async fn example() -> Result {
    flow::run(async |idp, keys, setup| {
        let sp = match setup {
            Some(setup) => Sp::from_config(BASE.parse()?, idp, setup)?,
            None => Sp::new(BASE.parse()?, idp, keys)?,
        };
        use actix_web::{test, web, App};
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(sp))
                .route("/auth/metadata", web::get().to(Sp::metadata))
                .route("/auth/login", web::get().to(Sp::login)),
        )
        .await;
        let xml = test::call_and_read_body(
            &app,
            test::TestRequest::get().uri("/auth/metadata").to_request(),
        )
        .await;
        let login = test::call_service(
            &app,
            test::TestRequest::get().uri("/auth/login").to_request(),
        )
        .await;
        Ok((
            String::from_utf8(xml.to_vec())?,
            login
                .headers()
                .get("location")
                .ok_or("missing redirect")?
                .to_str()?
                .to_owned(),
        ))
    })
    .await
}

#[actix_web::main]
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
#[actix_web::test]
async fn registered_and_default_login() -> Result {
    example().await
}
