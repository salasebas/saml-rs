use std::panic::{RefUnwindSafe, UnwindSafe};

use saml_rs::{
    AcsEndpoint, AuthnRequest, EndpointUrl, FormField, IdentityProvider, Inbound, LogoutBinding,
    MessageId, NameIdCreationRequest, PendingAuthnRequest, PendingAuthnRequestSnapshot,
    PendingLogoutRequest, PendingLogoutRequestSnapshot, RelayState, SamlError, SamlInstant,
    ServiceProvider, SloEndpoint, SsoEndpoint, SsoRequestBinding, SsoResponse, SsoResponseBinding,
    SubordinateStatusCode, VerifiedXmlSignature, VerifiedXmlSignatureCoverage,
};

fn assert_send_sync<T: Send + Sync>() {}

fn assert_unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}

fn assert_eq_trait<T: Eq>() {}

#[test]
fn storage_errors_keep_the_backend_error_and_its_cause() -> Result<(), Box<dyn std::error::Error>> {
    use std::{error::Error, io};

    #[derive(Debug, thiserror::Error)]
    #[error("storage connection failed")]
    struct ConnectionError(#[source] io::Error);

    let failure = || ConnectionError(io::ErrorKind::TimedOut.into());
    let cache = SamlError::replay_cache_unavailable(failure());
    let boxed: Box<dyn Error + Send + Sync> = Box::new(failure());
    let store = SamlError::artifact_store_unavailable(boxed);
    assert!(matches!(cache, SamlError::ReplayCacheUnavailable { .. }));
    assert!(matches!(store, SamlError::ArtifactStoreUnavailable { .. }));
    for error in [cache, store] {
        let backend = error.source().ok_or("missing backend error")?;
        assert!(backend.is::<ConnectionError>());
        let cause = backend
            .source()
            .and_then(|cause| cause.downcast_ref::<io::Error>());
        assert_eq!(cause.map(io::Error::kind), Some(io::ErrorKind::TimedOut));
    }
    Ok(())
}

#[test]
fn typed_api_contract_exposes_role_markers() {
    assert_send_sync::<ServiceProvider>();
    assert_send_sync::<IdentityProvider>();
    assert_unwind_safe::<ServiceProvider>();
    assert_unwind_safe::<IdentityProvider>();
    assert_send_sync::<saml_rs::CertificatePem>();
    assert_send_sync::<saml_rs::IdpDescriptor>();
    assert_send_sync::<saml_rs::SpDescriptor>();
    assert_unwind_safe::<saml_rs::CertificatePem>();
    assert_unwind_safe::<saml_rs::IdpDescriptor>();
    assert_unwind_safe::<saml_rs::SpDescriptor>();
    let _: Option<SamlError> = None;
}

#[test]
fn typed_api_contract_reexports_config_builders() {
    let _ = std::any::type_name::<saml_rs::SpConfigBuilder>();
    let _ = std::any::type_name::<saml_rs::IdpConfigBuilder>();
    let _ = std::any::type_name::<saml_rs::AuthnRequestSigningPolicy>();
    let _ = std::any::type_name::<saml_rs::AuthnRequestValidationPolicy>();
}

#[test]
fn typed_api_contract_reexports_typed_binding_building_blocks(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_send_sync::<SsoRequestBinding>();
    assert_send_sync::<SsoResponseBinding>();
    assert_send_sync::<LogoutBinding>();
    assert_send_sync::<EndpointUrl>();
    assert_send_sync::<SsoEndpoint>();
    assert_send_sync::<AcsEndpoint>();
    assert_send_sync::<SloEndpoint>();
    assert_send_sync::<MessageId>();
    assert_send_sync::<RelayState>();
    assert_send_sync::<SamlInstant>();
    assert_send_sync::<PendingAuthnRequest>();
    assert_eq_trait::<PendingAuthnRequest>();
    assert_send_sync::<PendingAuthnRequestSnapshot>();
    assert_send_sync::<PendingLogoutRequest>();
    assert_send_sync::<PendingLogoutRequestSnapshot>();
    assert_send_sync::<NameIdCreationRequest>();
    assert_send_sync::<saml_rs::Received<AuthnRequest>>();
    assert_send_sync::<saml_rs::Received<saml_rs::LogoutRequest>>();

    let mut snapshot = PendingAuthnRequestSnapshot::new(
        "_request123",
        "https://idp.example.com/metadata",
        "post",
        "https://sp.example.com/acs",
    );
    snapshot.relay_state = Some("relay".to_string());
    let pending = PendingAuthnRequest::from_snapshot(snapshot)?;
    let _: &AcsEndpoint = pending.acs();
    let _: SsoResponseBinding = pending.acs().binding();
    let _: Option<&[saml_rs::AuthnContextReference]> = pending.required_authn_context();
    let _: fn(saml_rs::StartSso, saml_rs::RequestedAuthnContext) -> saml_rs::StartSso =
        saml_rs::StartSso::require_exact_authn_context;
    let mut logout_snapshot = PendingLogoutRequestSnapshot::new(
        "_logout123",
        "https://idp.example.com/metadata",
        "redirect",
    );
    logout_snapshot.relay_state = Some(String::new());
    let logout_pending = PendingLogoutRequest::from_snapshot(logout_snapshot)?;
    let _: LogoutBinding = logout_pending.request_binding();
    let _ = SsoEndpoint::redirect("https://idp.example.com/sso")?;
    let _ = SloEndpoint::new(
        LogoutBinding::Redirect,
        EndpointUrl::try_new("https://idp.example.com/slo")?,
    );
    let _ = SsoRequestBinding::Redirect;
    Ok(())
}

#[test]
fn typed_api_contract_compares_inbound_messages_by_binding_and_content() {
    let fields = vec![FormField::new("SAMLResponse", "PHNhbWxwOlJlc3BvbnNlLz4=")];
    let post: Inbound<SsoResponse> = Inbound::post(fields.clone());
    assert_eq_trait::<Inbound<SsoResponse>>();

    assert_eq!(post, Inbound::post(fields.clone()));
    assert_ne!(
        post,
        Inbound::post(vec![FormField::new(
            "SAMLResponse",
            "PHNhbWxwOkxvZ291dFJlc3BvbnNlLz4="
        )])
    );
    assert_ne!(post, Inbound::simple_sign(fields));
}

#[test]
fn typed_api_contract_reexports_browser_and_model_types() {
    let _: for<'a> fn(&'a AuthnRequest) -> &'a SamlInstant = AuthnRequest::issue_instant;
    let _: fn(&AuthnRequest) -> Option<saml_rs::ForceAuthn> = AuthnRequest::force_authn;
    let _: fn(&AuthnRequest) -> Option<saml_rs::IsPassive> = AuthnRequest::passive;
    let _: for<'a> fn(&'a AuthnRequest) -> Option<&'a saml_rs::RequestedSubject> =
        AuthnRequest::requested_subject;
    let _: for<'a> fn(&'a saml_rs::NameId) -> Option<&'a str> = saml_rs::NameId::name_qualifier;
    let _: for<'a> fn(&'a saml_rs::NameId) -> Option<&'a str> = saml_rs::NameId::sp_name_qualifier;
    let _: for<'a> fn(&'a saml_rs::NameId) -> Option<&'a str> = saml_rs::NameId::sp_provided_id;
    let _: for<'a> fn(&'a saml_rs::SsoSession) -> &'a SamlInstant =
        saml_rs::SsoSession::response_issue_instant;
    let _: for<'a> fn(&'a saml_rs::SsoSession) -> &'a [saml_rs::SubjectConfirmation] =
        saml_rs::SsoSession::subject_confirmations;
    let _: for<'a> fn(&'a saml_rs::AuthnStatement) -> Option<&'a SamlInstant> =
        saml_rs::AuthnStatement::session_not_on_or_after;
    let _: for<'a> fn(&'a saml_rs::SsoSession) -> &'a SamlInstant =
        saml_rs::SsoSession::assertion_issue_instant;
    let _: for<'a> fn(&'a saml_rs::SsoSession) -> &'a [VerifiedXmlSignature] =
        saml_rs::SsoSession::verified_xml_signatures;
    let _: for<'a> fn(&'a VerifiedXmlSignature) -> &'a str = VerifiedXmlSignature::algorithm_uri;
    let _: fn(&VerifiedXmlSignature) -> VerifiedXmlSignatureCoverage =
        VerifiedXmlSignature::coverage;
    let _ = std::any::type_name::<saml_rs::Inbound<saml_rs::AuthnRequest>>();
    let _ = std::any::type_name::<saml_rs::FormField>();
    let _ = std::any::type_name::<saml_rs::Outbound<saml_rs::AuthnRequest>>();
    let _ = std::any::type_name::<saml_rs::Pending<saml_rs::AuthnRequest>>();
    let _ = std::any::type_name::<saml_rs::PostForm>();
    let _ = std::any::type_name::<saml_rs::Started<saml_rs::AuthnRequest>>();
    let _ = std::any::type_name::<saml_rs::AssertionId>();
    let _ = std::any::type_name::<saml_rs::Attribute>();
    let _ = std::any::type_name::<saml_rs::AttributeValue>();
    let _ = std::any::type_name::<saml_rs::Attributes>();
    let _ = std::any::type_name::<saml_rs::AudienceRestriction>();
    let _ = std::any::type_name::<saml_rs::AuthnStatement>();
    let _ = std::any::type_name::<saml_rs::LogoutCompleted>();
    let _ = std::any::type_name::<saml_rs::LogoutRequest>();
    let _ = std::any::type_name::<saml_rs::LogoutResponse>();
    let _ = std::any::type_name::<saml_rs::OutstandingLogout>();
    let _ = std::any::type_name::<saml_rs::NameId>();
    let _ = std::any::type_name::<saml_rs::NameIdPolicy>();
    let _ = std::any::type_name::<saml_rs::Received<saml_rs::SsoResponse>>();
    let _ = std::any::type_name::<saml_rs::RelayState>();
    let _ = saml_rs::MAX_RELAY_STATE_BYTES;
    let _ = std::any::type_name::<saml_rs::SessionIndex>();
    let _ = std::any::type_name::<saml_rs::SsoResponse>();
    let _ = std::any::type_name::<saml_rs::SsoSession>();
    let _ = std::any::type_name::<VerifiedXmlSignature>();
    let _ = std::any::type_name::<VerifiedXmlSignatureCoverage>();
    let _ = std::any::type_name::<saml_rs::RequestedSubject>();
    let _ = std::any::type_name::<saml_rs::RequestedSubjectIdentifier>();
    let _ = std::any::type_name::<saml_rs::SubjectConfirmation>();
    let _ = std::any::type_name::<saml_rs::IsPassive>();
    let _ = std::any::type_name::<saml_rs::Status>();
    let _ = std::any::type_name::<saml_rs::SubordinateStatusCode>();
    let _ = std::any::type_name::<saml_rs::TopLevelStatusCode>();
}

#[test]
fn typed_api_contract_builds_each_core_second_level_status_code() {
    let cases = [
        (SubordinateStatusCode::authn_failed(), "AuthnFailed"),
        (
            SubordinateStatusCode::invalid_attr_name_or_value(),
            "InvalidAttrNameOrValue",
        ),
        (
            SubordinateStatusCode::invalid_name_id_policy(),
            "InvalidNameIDPolicy",
        ),
        (SubordinateStatusCode::no_authn_context(), "NoAuthnContext"),
        (SubordinateStatusCode::no_available_idp(), "NoAvailableIDP"),
        (SubordinateStatusCode::no_passive(), "NoPassive"),
        (SubordinateStatusCode::no_supported_idp(), "NoSupportedIDP"),
        (SubordinateStatusCode::partial_logout(), "PartialLogout"),
        (
            SubordinateStatusCode::proxy_count_exceeded(),
            "ProxyCountExceeded",
        ),
        (SubordinateStatusCode::request_denied(), "RequestDenied"),
        (
            SubordinateStatusCode::request_unsupported(),
            "RequestUnsupported",
        ),
        (
            SubordinateStatusCode::request_version_deprecated(),
            "RequestVersionDeprecated",
        ),
        (
            SubordinateStatusCode::request_version_too_high(),
            "RequestVersionTooHigh",
        ),
        (
            SubordinateStatusCode::request_version_too_low(),
            "RequestVersionTooLow",
        ),
        (
            SubordinateStatusCode::resource_not_recognized(),
            "ResourceNotRecognized",
        ),
        (
            SubordinateStatusCode::too_many_responses(),
            "TooManyResponses",
        ),
        (
            SubordinateStatusCode::unknown_attr_profile(),
            "UnknownAttrProfile",
        ),
        (
            SubordinateStatusCode::unknown_principal(),
            "UnknownPrincipal",
        ),
        (
            SubordinateStatusCode::unsupported_binding(),
            "UnsupportedBinding",
        ),
    ];
    for (code, name) in cases {
        assert_eq!(
            code.as_uri(),
            format!("urn:oasis:names:tc:SAML:2.0:status:{name}")
        );
    }
}
