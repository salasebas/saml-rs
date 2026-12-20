//! Artifact reception with an explicitly configured resolver.
use saml_rs::{IdentityProvider, SamlError, SsoEndpoint};
use saml_rs_web::IdpArtifacts;

#[test]
fn artifact_needs_a_dedicated_get_and_post_path() -> Result<(), Box<dyn std::error::Error>> {
    let url = "https://idp.example/login";
    let config = |other: &str| {
        IdentityProvider::builder("https://idp.example")
            .sso_redirect(other)
            .sso_endpoint(SsoEndpoint::artifact(url)?)
            .build_config()
    };
    let enabled =
        IdpArtifacts::default().resolve_requests(|_| Err(SamlError::SoapChannelProtection));
    enabled.sso_endpoints(&config("https://idp.example/redirect")?)?;
    assert!(matches!(
        enabled.sso_endpoints(&config(url)?),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn mixed_browser_bindings_are_rejected_before_resolution() -> Result<(), SamlError> {
    use saml_rs::FormField;
    use saml_rs_web::{artifact_form, artifact_query};

    let artifact = "AAQAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJyg=";
    let query = format!("SAMLart={artifact}");
    artifact_query(&query)?;
    assert!(matches!(
        artifact_query(&format!("{query}&SAML%52equest=message")),
        Err(SamlError::Invalid(_))
    ));
    let fields = [
        FormField::new("SAMLart", artifact),
        FormField::new("SAMLResponse", "message"),
    ];
    assert!(matches!(artifact_form(&fields), Err(SamlError::Invalid(_))));
    Ok(())
}
