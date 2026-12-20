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
    assert!(matches!(
        login_form::<AuthnRequest>(Binding::Post, fields),
        Err("too many binding fields")
    ));
    Ok(())
}

#[test]
fn login_requires_one_message_in_the_expected_direction() {
    let response = FormField::new("SAMLResponse", "response");
    let request = FormField::new("SAMLRequest", "request");
    assert!(matches!(
        login_form::<AuthnRequest>(Binding::Post, vec![response.clone()]),
        Err("unexpected message")
    ));
    assert!(matches!(
        login_form::<SsoResponse>(Binding::Post, vec![request.clone()]),
        Err("unexpected message")
    ));
    for (extra, reason) in [
        (request, "expected one SAML message"),
        (response.clone(), "empty or repeated binding field"),
        (FormField::new("SAMLart", "artifact"), "unexpected artifact"),
    ] {
        assert_eq!(
            login_form::<SsoResponse>(Binding::Post, vec![response.clone(), extra]).err(),
            Some(reason)
        );
    }
    assert!(matches!(
        login_form::<SsoResponse>(Binding::Redirect, vec![response]),
        Err("expected POST or SimpleSign")
    ));
}

#[test]
fn simple_sign_fields_belong_only_to_simple_sign() -> Result<(), Box<dyn std::error::Error>> {
    let fields = vec![
        FormField::new("SAMLResponse", "response"),
        FormField::new("RelayState", "attempt"),
        FormField::new("SigAlg", "algorithm"),
        FormField::new("Signature", "signature"),
    ];
    assert!(matches!(
        login_form::<SsoResponse>(Binding::Post, fields.clone()),
        Err("unexpected SimpleSign field")
    ));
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
