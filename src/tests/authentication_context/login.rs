use super::{parties, principal, request_xml, validation, MFA};
use saml_rs::{
    AuthnContextComparison, AuthnContextReference, EntityId, ExtensionElement, Inbound,
    RequestedAuthnContext, SamlError, Scoping, StartSso,
};

#[test]
fn scoped_redirect_keeps_the_subject_but_only_requests_the_context(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, local, peer) = parties()?;
    let scope = Scoping {
        proxy_count: Some(0),
        ..Scoping::default()
    };
    let exact = RequestedAuthnContext::try_new(
        AuthnContextComparison::Exact,
        [AuthnContextReference::class(MFA)?],
    )?;
    for started in [
        sp.start_sso(
            &peer,
            StartSso::redirect()
                .require_subject(principal())
                .scoping(scope.clone())
                .requested_authn_context(exact.clone())
                .omit_acs_url(),
        )?,
        sp.identity_provider(&peer)
            .login()
            .require_subject(principal())
            .scoping(scope.clone())
            .requested_authn_context(exact.clone())
            .omit_acs_url()
            .redirect()?,
    ] {
        let url = url::Url::parse(started.outbound.redirect_url()?)?;
        let query = url.query().ok_or("missing Redirect query")?;
        let request = idp.receive_sso(&local, Inbound::redirect(query), validation())?;
        let message = request.message();
        assert_eq!(message.scoping()?, Some(&scope));
        assert_eq!(message.requested_authn_context(), Some(&exact));
        assert_eq!(message.acs_url(), None);
        assert_eq!(
            message.requested_subject().and_then(|s| s.name_id()),
            Some(&principal())
        );
        assert_eq!(started.pending.required_subject(), Some(&principal()));
        assert_eq!(started.pending.required_authn_context(), None);
    }
    Ok(())
}

#[test]
fn post_requires_a_name_id_policy_for_an_affiliation() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, local, peer) = parties()?;
    let provider = sp.identity_provider(&peer);
    let affiliation = EntityId::try_new("urn:example:affiliation")?;
    let login = || provider.login().sp_name_qualifier(affiliation.clone());
    let started = login().post()?;
    let fields = started.outbound.post_form()?.fields();
    let request = idp.receive_sso(&local, Inbound::post(fields.to_vec()), validation())?;
    let policy = request
        .message()
        .name_id_policy()
        .ok_or("missing NameIDPolicy")?;
    assert_eq!(policy.sp_name_qualifier(), Some(affiliation.as_str()));
    for conflicting in [
        login().omit_name_id_policy(),
        provider
            .login()
            .omit_name_id_policy()
            .sp_name_qualifier(affiliation.clone()),
        login().require_subject(principal()),
    ] {
        assert!(
            matches!(conflicting.post(), Err(SamlError::Invalid(reason)) if reason.contains("SPNameQualifier"))
        );
    }
    Ok(())
}

#[test]
fn simple_sign_keeps_extensions_in_order_without_a_name_id_policy(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, local, peer) = parties()?;
    let provider = sp.identity_provider(&peer);
    let started = provider
        .login()
        .extension(ExtensionElement::from_xml(
            r#"<First xmlns="urn:example"/>"#,
        )?)
        .omit_name_id_policy()
        .extension(ExtensionElement::from_xml(
            r#"<Second xmlns="urn:example"/>"#,
        )?)
        .simple_sign()?;
    let fields = started.outbound.post_form()?.fields();
    let request = idp.receive_sso(&local, Inbound::simple_sign(fields.to_vec()), validation())?;
    assert_eq!(request.message().name_id_policy(), None);
    let xml = request_xml(&started.outbound)?;
    let document = roxmltree::Document::parse(&xml)?;
    let extensions = document
        .root_element()
        .children()
        .find(|n| n.has_tag_name((saml_rs::constants::namespace::PROTOCOL, "Extensions")))
        .ok_or("missing Extensions")?;
    let names: Vec<_> = extensions
        .children()
        .filter(roxmltree::Node::is_element)
        .map(|n| n.tag_name().name())
        .collect();
    assert_eq!(names, ["First", "Second"]);
    Ok(())
}

#[test]
fn redirect_refuses_signed_extensions() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, _, _, peer) = parties()?;
    let signed = ExtensionElement::from_xml(
        r#"<Ticket xmlns="urn:example"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/></Ticket>"#,
    )?;
    assert!(matches!(
        sp.identity_provider(&peer)
            .login()
            .extension(signed)
            .redirect(),
        Err(SamlError::SignedContentOnRedirect)
    ));
    Ok(())
}
