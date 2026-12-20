//! Callback selection across browser bindings.
use saml_rs::{
    constants::Binding, AuthnRequest, FormField, IdentityProvider, SamlError, SsoResponse,
};
use saml_rs_web::{login_form, sso_endpoints};

#[test]
fn login_counts_all_fields_including_repeated_extensions() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fields = vec![FormField::new("extra", "value"); 31];
    fields.push(FormField::new("SAMLRequest", "request"));
    let input = login_form::<AuthnRequest>(Binding::Post, fields.clone())?;
    assert_eq!(input.binding(), Binding::Post);
    fields.push(FormField::new("extra", "value"));
    assert!(login_form::<AuthnRequest>(Binding::Post, fields).is_err());
    Ok(())
}

#[test]
fn login_requires_one_message_in_the_expected_direction() {
    let response = FormField::new("SAMLResponse", "response");
    let request = FormField::new("SAMLRequest", "request");
    assert!(login_form::<AuthnRequest>(Binding::Post, vec![response.clone()]).is_err());
    assert!(login_form::<SsoResponse>(Binding::Post, vec![request.clone()]).is_err());
    for extra in [
        request,
        response.clone(),
        FormField::new("SAMLart", "artifact"),
    ] {
        assert!(login_form::<SsoResponse>(Binding::Post, vec![response.clone(), extra]).is_err());
    }
    assert!(login_form::<SsoResponse>(Binding::Redirect, vec![response]).is_err());
}

#[test]
fn simple_sign_fields_belong_only_to_simple_sign() -> Result<(), Box<dyn std::error::Error>> {
    let fields = vec![
        FormField::new("SAMLResponse", "response"),
        FormField::new("RelayState", "attempt"),
        FormField::new("SigAlg", "algorithm"),
        FormField::new("Signature", "signature"),
    ];
    assert!(login_form::<SsoResponse>(Binding::Post, fields.clone()).is_err());
    let input = login_form::<SsoResponse>(Binding::SimpleSign, fields)?;
    assert_eq!(input.binding(), Binding::SimpleSign);
    assert_eq!(
        input
            .unverified_relay_state()?
            .ok_or("missing relay")?
            .as_str(),
        "attempt"
    );
    Ok(())
}

#[test]
fn post_and_simple_sign_need_distinct_paths() -> Result<(), Box<dyn std::error::Error>> {
    let url = "https://idp.example/mount/login";
    let config = IdentityProvider::builder("https://idp.example")
        .sso_post(url)
        .sso_simple_sign(url)
        .build_config()?;
    assert!(matches!(sso_endpoints(&config), Err(SamlError::Invalid(_))));
    Ok(())
}
