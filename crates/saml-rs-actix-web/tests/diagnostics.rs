#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-aws-lc",
    feature = "crypto-rustcrypto",
    feature = "crypto-fips"
))]
use saml_rs_actix_web as adapter;

#[path = "../../saml-rs-web/tests_support/diagnostics.rs"]
mod checks;

fn mount(idp: saml_rs::IdpDescriptor, setup: adapter::SpSetup) -> checks::TestResult<adapter::Sp> {
    const BASE: &str = "https://sp.example/auth";
    Ok(adapter::Sp::from_config(BASE.parse()?, idp, setup)?)
}
