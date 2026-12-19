//! Callback selection across browser bindings.
use saml_rs::{IdentityProvider, SamlError, SsoEndpoint};
use saml_rs_web::sso_endpoints;

#[test]
fn post_and_simple_sign_need_distinct_paths() -> Result<(), Box<dyn std::error::Error>> {
    let url = "https://idp.example/mount/login";
    let config = IdentityProvider::builder("https://idp.example")
        .sso_post(url)
        .sso_endpoint(SsoEndpoint::simple_sign(url)?)
        .build_config()?;
    assert!(matches!(sso_endpoints(&config), Err(SamlError::Invalid(_))));
    Ok(())
}
