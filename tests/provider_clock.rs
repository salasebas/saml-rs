#![cfg(crypto)]

mod common;

use common::signing_credentials;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use url::Url;

use saml_rs::{
    AcsEndpoint, ArtifactResolutionService, AuthnContextComparison, AuthnContextReference,
    AuthnRequestRefusalReason, AuthnRequestValidationPolicy, ClockSkew, EndpointUrl, EntityId,
    ForceAuthn, IdentifierEncryptionPolicy, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, InMemoryReplayCache, Inbound, IsPassive, IssuedArtifacts, LogoutSubject,
    ManageNameIdService, MetadataTrustPolicy, NameId, NameIdChange, NameIdFormat,
    NameIdManagementReceipt, RelayState, ReplayKey, ReplayPolicy, RequestAgePolicy,
    RequestedAuthnContext, RespondSlo, RespondSso, SamlError, SamlValidationContext,
    ServiceProvider, SessionIndex, SloEndpoint, SoapChannel, SoapRequest, SpConfig, SpDescriptor,
    SsoAssertion, SsoEndpoint, SsoOutcome, SsoResponseBinding, StartSlo, StartSso, Status,
    TimeWindowField,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const IDP_ARTIFACT_URL: &str = "https://idp.example.com/artifact";
const IDP_NIM_URL: &str = "https://idp.example.com/nameid";
const SECOND_ACS: &str = "https://sp.example.com/acs/second";
const MAX_AGE: Duration = Duration::from_secs(120);
const Y2040: u64 = 2_208_988_800;
const PINNED_ISSUE_INSTANT: &str = r#"IssueInstant="2040-01-01T00:00:00Z""#;

fn pinned() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(Y2040)
}

fn providers() -> Result<(ServiceProvider, IdentityProvider), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs")?.with_default(),
        )
        .acs_endpoint(AcsEndpoint::post(SECOND_ACS)?.with_index(2))
        .acs_endpoint(AcsEndpoint::simple_sign("https://sp.example.com/acs/simple")?.with_index(3))
        .slo_endpoint(SloEndpoint::post("https://sp.example.com/slo")?)
        .slo_endpoint(SloEndpoint::soap("https://sp.example.com/slo/soap")?)
        .credentials(signing_credentials())
        .build()?,
    )
    .with_clock(pinned);
    let mut validation = IdpValidationPolicy::default();
    validation.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .sso_endpoint(SsoEndpoint::redirect("https://idp.example.com/redirect")?)
        .sso_endpoint(SsoEndpoint::simple_sign("https://idp.example.com/simple")?)
        .validation(validation)
        .slo_endpoint(SloEndpoint::post("https://idp.example.com/slo")?)
        .slo_endpoint(SloEndpoint::soap("https://idp.example.com/slo/soap")?)
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new(IDP_ARTIFACT_URL)?,
        ))
        .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(
            IDP_NIM_URL,
        )?))
        .name_id_format(NameIdFormat::Persistent)
        .credentials(signing_credentials())
        .build()?,
    )
    .with_clock(pinned);
    Ok((sp, idp))
}

fn descriptors(
    sp: &ServiceProvider,
    idp: &IdentityProvider,
) -> Result<(SpDescriptor, IdpDescriptor), Box<dyn std::error::Error>> {
    let sp_metadata = sp.metadata_xml().replacen(
        "<AssertionConsumerService",
        r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.example.com/nameid"/><AssertionConsumerService"#,
        1,
    );
    Ok((
        SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            &sp_metadata,
            MetadataTrustPolicy::Unverified,
        )?,
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?,
    ))
}

fn principal() -> NameId {
    NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress)
}

#[test]
fn sso_completes_when_both_providers_and_every_context_read_one_pinned_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    assert_eq!(sp.now(), pinned());
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(pinned(), ReplayPolicy::NoCache).with_authn_request_age(
            RequestAgePolicy::Bounded {
                max_age: Duration::from_secs(60),
            },
        ),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), pinned()),
        RespondSso::post(),
    )?;
    let mut cache = InMemoryReplayCache::with_clock(pinned);
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        sp.validation_with_cache(&mut cache),
    )?;

    assert_eq!(session.name_id(), Some(&principal()));
    Ok(())
}

#[test]
fn role_bound_signing_keeps_both_provider_clocks_through_login(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{DigestAlgorithm, SignatureAlgorithm};
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let provider = sp.identity_provider(&idp_descriptor);
    let app = idp.service_provider(&sp_descriptor);
    let signatures = &[SignatureAlgorithm::RsaSha512];
    let digests = &[DigestAlgorithm::Sha384];
    let started = provider
        .signing_for_role(0, signatures, digests)?
        .login()
        .redirect()?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    assert!(url.query_pairs().any(|(name, value)| name == "SigAlg"
        && value == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"));
    let mut requests = InMemoryReplayCache::with_clock(pinned);
    let request = app
        .receive_login(MAX_AGE)
        .redirect(url.query().ok_or("missing query")?, &mut requests)?;
    let response = app
        .signing_for_role(0, signatures, digests)?
        .respond_login(&request, SsoAssertion::new(principal(), pinned()))
        .post()?;
    let mut responses = InMemoryReplayCache::with_clock(pinned);
    let session = provider
        .finish_login(&started.pending)
        .post(response.post_form()?.fields().to_vec(), &mut responses)?;
    assert!(session
        .verified_xml_signatures()
        .iter()
        .any(|s| s.algorithm_uri() == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"));
    assert_eq!(session.name_id(), Some(&principal()));
    Ok(())
}

#[test]
fn redirect_login_rejects_a_repeated_response_with_the_provider_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let provider = sp.identity_provider(&idp_descriptor);
    let app = idp.service_provider(&sp_descriptor);
    let started = provider.login().redirect()?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let query = url.query().ok_or("missing redirect query")?;
    let mut requests = InMemoryReplayCache::with_clock(pinned);
    let request = app.receive_login(MAX_AGE).redirect(query, &mut requests)?;

    let response = app
        .respond_login(&request, SsoAssertion::new(principal(), pinned()))
        .post()?;
    let fields = response.post_form()?.fields();
    let mut responses = InMemoryReplayCache::with_clock(pinned);
    let session = provider
        .finish_login(&started.pending)
        .post(fields.to_vec(), &mut responses)?;
    assert_eq!(session.name_id(), Some(&principal()));
    assert!(matches!(
        provider.finish_login(&started.pending).post(fields.to_vec(), &mut responses),
        Err(SamlError::ReplayDetected { key: ReplayKey::SsoResponse(id) })
            if &id == session.response_id()
    ));
    Ok(())
}

#[test]
fn simple_sign_login_requires_the_saved_request_for_a_correlated_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let provider = sp.identity_provider(&idp_descriptor);
    let app = idp.service_provider(&sp_descriptor);
    let state = RelayState::try_new("login-42")?;
    let started = provider
        .login()
        .relay_state(state.clone())
        .response_binding(SsoResponseBinding::SimpleSign)
        .simple_sign()?;
    let mut cache = InMemoryReplayCache::with_clock(pinned);
    let request = app
        .receive_login(MAX_AGE)
        .simple_sign(started.outbound.post_form()?.fields().to_vec(), &mut cache)?;
    let binding = SsoResponseBinding::SimpleSign;
    let location = app.sso_assertion_location(&request, binding)?;
    assert_eq!(
        app.attribute_consuming_service(&request, binding)?,
        saml_rs::metadata::AttributeConsumingServiceSelection::Unspecified
    );
    let response = app
        .respond_login(&request, SsoAssertion::new(principal(), pinned()))
        .simple_sign()?;
    assert_eq!(
        location,
        saml_rs::SsoAssertionLocation::Published(response.post_form()?.action().clone())
    );
    let fields = response.post_form()?.fields();
    assert!(matches!(
        provider.accept_unsolicited_login().simple_sign(fields.to_vec(), &mut cache),
        Err(SamlError::InResponseToMismatch { expected: None, actual: Some(id), .. })
            if id == started.pending.request_id().as_str()
    ));
    let session = provider
        .finish_login(&started.pending)
        .simple_sign(fields.to_vec(), &mut cache)?;
    assert_eq!(session.name_id(), Some(&principal()));
    assert_eq!(session.relay_state(), Some(&state));
    Ok(())
}

#[test]
fn idp_initiated_login_returns_the_chosen_relay_state_once(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let state = RelayState::try_new("from-idp")?;
    let response = idp
        .service_provider(&sp_descriptor)
        .initiate_login(SsoAssertion::new(principal(), pinned()))
        .relay_state(state.clone())
        .post()?;
    let fields = response.post_form()?.fields();
    let mut cache = InMemoryReplayCache::with_clock(pinned);
    let mut accept = || {
        sp.identity_provider(&idp_descriptor)
            .accept_unsolicited_login()
            .post(fields.to_vec(), &mut cache)
    };
    let session = accept()?;
    assert_eq!(session.name_id(), Some(&principal()));
    assert_eq!(session.relay_state(), Some(&state));
    assert!(matches!(
        accept(),
        Err(SamlError::ReplayDetected { key: ReplayKey::SsoResponse(id) })
            if &id == session.response_id()
    ));
    Ok(())
}

#[test]
fn strict_unsolicited_login_rejects_the_session_at_its_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = pinned() + Duration::from_secs(30);
    let (sp, idp) = providers()?;
    let sp = sp.with_clock(move || deadline);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let response = idp
        .service_provider(&sp_descriptor)
        .initiate_login(SsoAssertion::new(principal(), pinned()).session_not_on_or_after(deadline))
        .post()?;
    let fields = response.post_form()?.fields();
    let mut cache = InMemoryReplayCache::with_clock(move || deadline);
    let peer = sp.identity_provider(&idp_descriptor);
    let resolve = || {
        sp.accept_unsolicited_login()
            .resolve_with(|issuer| (issuer == IDP_ENTITY_ID).then_some(&idp_descriptor))
    };
    assert!(matches!(
        resolve()
            .clock_skew(ClockSkew::strict())
            .inbound(Inbound::post(fields.to_vec()), &mut cache),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::SessionNotOnOrAfter,
            ..
        })
    ));
    assert!(matches!(
        peer.accept_unsolicited_login()
            .clock_skew(ClockSkew::strict())
            .post(fields.to_vec(), &mut cache),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::SessionNotOnOrAfter,
            ..
        })
    ));
    peer.accept_unsolicited_login()
        .post(fields.to_vec(), &mut cache)?;
    assert!(matches!(
        resolve().inbound(Inbound::post(fields.to_vec()), &mut cache),
        Err(SamlError::ReplayDetected {
            key: ReplayKey::SsoResponse(_)
        })
    ));
    Ok(())
}

#[test]
fn resolved_request_uses_the_idp_clock_and_retains_the_last_accepted_instant(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let input = Inbound::post(started.outbound.post_form()?.fields().to_vec());
    let last = || pinned() + MAX_AGE;
    let idp = idp.with_clock(last);
    let mut cache = InMemoryReplayCache::with_clock(last);
    let mut receive = |age| {
        idp.receive_login(age)
            .resolve_with(|issuer| (issuer == SP_ENTITY_ID).then_some(&sp_descriptor))
            .clock_skew(ClockSkew::strict())
            .inbound(input.clone(), &mut cache)
    };
    assert!(matches!(
        receive(MAX_AGE - Duration::from_secs(1)),
        Err(SamlError::AuthnRequestRefused { refusal, .. })
            if refusal.reason() == AuthnRequestRefusalReason::OutsideAgeWindow
    ));
    let (selected, request) = receive(MAX_AGE)?;
    assert_eq!(selected.entity_id().as_str(), SP_ENTITY_ID);
    assert_eq!(request.message().id(), started.pending.request_id());
    assert!(matches!(
        receive(MAX_AGE),
        Err(SamlError::ReplayDetected { key: ReplayKey::AuthnRequest(id) })
            if &id == started.pending.request_id()
    ));
    Ok(())
}

#[test]
fn signed_login_stays_in_the_cache_through_the_last_accepted_instant(
) -> Result<(), Box<dyn std::error::Error>> {
    check_request_window(None, Duration::from_secs(300))?;
    check_request_window(
        Some(ClockSkew::from_millis(-300_000, 420_000)),
        Duration::from_secs(420),
    )
}

fn check_request_window(
    skew: Option<ClockSkew>,
    past_tolerance: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let fields = started.outbound.post_form()?.fields();
    let first = pinned() - Duration::from_secs(300);
    let elapsed = Arc::new(AtomicU64::new(0));
    let seconds = Arc::clone(&elapsed);
    let clock = move || first + Duration::from_secs(seconds.load(Ordering::SeqCst));

    let cache_elapsed = Arc::new(AtomicU64::new(0));
    let cache_seconds = Arc::clone(&cache_elapsed);
    let mut cache = InMemoryReplayCache::with_clock(move || {
        first + Duration::from_secs(cache_seconds.load(Ordering::SeqCst))
    });
    let idp = idp.with_clock(clock);
    let app = idp.service_provider(&sp_descriptor);
    let mut receive = || {
        let login = app.receive_login(MAX_AGE);
        let login = match skew {
            Some(skew) => login.clock_skew(skew),
            None => login,
        };
        login.post(fields.to_vec(), &mut cache)
    };
    receive()?;
    let last = (pinned() + MAX_AGE + past_tolerance)
        .duration_since(first)?
        .as_secs();
    elapsed.store(last, Ordering::SeqCst);
    cache_elapsed.store(last, Ordering::SeqCst);
    assert!(matches!(
        receive(),
        Err(SamlError::ReplayDetected { key: ReplayKey::AuthnRequest(id) })
            if &id == started.pending.request_id()
    ));
    cache_elapsed.store(last + 1, Ordering::SeqCst);
    assert!(matches!(
        receive(),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::ReplayExpiration,
            ..
        })
    ));
    elapsed.store(last + 1, Ordering::SeqCst);
    assert!(matches!(
        receive(),
        Err(SamlError::AuthnRequestRefused { refusal, .. })
            if refusal.reason() == AuthnRequestRefusalReason::OutsideAgeWindow
    ));
    Ok(())
}

#[test]
fn post_login_preserves_options_through_receive_and_respond_sso(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let provider = sp.identity_provider(&idp_descriptor);
    let state = RelayState::try_new("login-42")?;
    let class = AuthnContextReference::class("https://refeds.org/profile/mfa")?;
    let required = RequestedAuthnContext::try_new(AuthnContextComparison::Exact, [class.clone()])?;
    let started = provider
        .login()
        .force_authentication()
        .passive()
        .require_exact_authn_context(required.clone())
        .attribute_consuming_service_index(7)
        .relay_state(state.clone())
        .acs_index(2)
        .post()?;
    let request = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        context(),
    )?;
    assert_eq!(request.message().force_authn(), Some(ForceAuthn::Required));
    assert_eq!(request.message().passive(), Some(IsPassive::Required));
    assert_eq!(request.message().requested_authn_context(), Some(&required));
    assert_eq!(
        started.pending.required_authn_context(),
        Some(required.references())
    );
    assert_eq!(
        request.message().attribute_consuming_service_index(),
        Some(7)
    );
    assert_eq!(request.message().acs_index(), Some(2));
    let response = idp.respond_sso(
        &sp_descriptor,
        &request,
        SsoAssertion::new(principal(), pinned())
            .authn_context_with_declaration(class.uri(), "https://idp.example.org/mfa.xml")?
            .authenticating_authority("https://upstream.example.org")?,
        RespondSso::post(),
    )?;
    let form = response.post_form()?;
    assert_eq!(form.action().as_str(), SECOND_ACS);
    let mut cache = InMemoryReplayCache::with_clock(pinned);
    let session = provider
        .finish_login(&started.pending)
        .post(form.fields().to_vec(), &mut cache)?;
    assert_eq!(session.relay_state(), Some(&state));
    let context = session
        .authn_statements()
        .first()
        .ok_or("missing statement")?
        .authn_context();
    assert_eq!(context.class_reference(), Some(&class));
    assert_eq!(
        context
            .declaration_reference()
            .map(AuthnContextReference::uri),
        Some("https://idp.example.org/mfa.xml")
    );
    assert_eq!(
        context.authenticating_authorities(),
        ["https://upstream.example.org"]
    );
    Ok(())
}

#[test]
fn post_login_failure_reaches_finish_sso_with_the_original_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let app = idp.service_provider(&sp_descriptor);
    let mut cache = InMemoryReplayCache::with_clock(pinned);
    let request = app
        .receive_login(MAX_AGE)
        .post(started.outbound.post_form()?.fields().to_vec(), &mut cache)?;
    let status = Status::responder();
    let response = app
        .respond_login(&request, SsoOutcome::Failure(status.clone()))
        .status_message("Sign-in cancelled.")
        .post()?;
    let result = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        context(),
    );
    assert!(matches!(
        result,
        Err(SamlError::StatusNotSuccess {
            status: received,
            status_message: Some(message),
            ..
        }) if received == status && message.as_str() == "Sign-in cancelled."
    ));
    Ok(())
}

#[test]
fn identity_provider_logout_request_expires_from_its_pinned_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(
        &sp_descriptor,
        &LogoutSubject::new(principal()),
        StartSlo::post(),
    )?;

    sp.receive_slo(
        &idp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(pinned(), ReplayPolicy::NoCache),
    )?;
    Ok(())
}

fn context() -> SamlValidationContext<'static> {
    SamlValidationContext::new(pinned(), ReplayPolicy::NoCache)
}

fn sp_terminate_request() -> Result<String, SamlError> {
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_sp_manage_request" Version="2.0" {PINNED_ISSUE_INSTANT} Destination="{IDP_NIM_URL}"><saml:Issuer>{SP_ENTITY_ID}</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="{IDP_ENTITY_ID}" SPNameQualifier="{SP_ENTITY_ID}">current-value</saml:NameID><samlp:Terminate/></samlp:ManageNameIDRequest>"#
    );
    Ok(
        SoapRequest::try_new(EndpointUrl::try_new(IDP_NIM_URL)?, &xml)?
            .envelope()
            .to_string(),
    )
}

#[test]
fn logout_name_id_management_and_artifact_messages_carry_the_provider_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = providers()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let channel = SoapChannel::mutually_authenticated_confidential();

    let logout_request = sp
        .start_slo(
            &idp_descriptor,
            &LogoutSubject::new(principal()).with_session_index(SessionIndex::try_new("_session")?),
            StartSlo::soap(),
        )?
        .outbound
        .soap_request()?
        .envelope()
        .to_string();
    let received_logout = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(logout_request.as_str(), channel),
        context(),
    )?;
    let logout_response = idp
        .respond_slo(
            &sp_descriptor,
            &received_logout,
            &Status::success(),
            RespondSlo::soap(),
        )?
        .soap_response()?
        .envelope()
        .to_string();
    let manage_request = idp
        .start_name_id_management(
            &sp_descriptor,
            &NameId::new("current-value").with_format(NameIdFormat::Persistent),
            &NameIdChange::Terminate,
            IdentifierEncryptionPolicy::PlaintextIdentifiers,
            channel,
        )?
        .request()
        .envelope()
        .to_string();
    let NameIdManagementReceipt::Request(received_manage) = idp.receive_name_id_management(
        &sp_descriptor,
        &sp_terminate_request()?,
        channel,
        context(),
    )?
    else {
        return Err("the name identifier management request was refused".into());
    };
    let manage_response = idp
        .respond_name_id_management(&sp_descriptor, &received_manage, &Status::success())?
        .envelope()
        .to_string();
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60)).with_clock(pinned);
    let artifact = idp.issue_artifact(
        &sp_descriptor,
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"/>"#,
        0,
        &mut issued,
    )?;
    let artifact_resolve = sp
        .resolve_artifact(&idp_descriptor, &artifact, channel, context())?
        .request()
        .envelope()
        .to_string();
    let artifact_response = idp
        .answer_artifact_resolve(
            &sp_descriptor,
            &artifact_resolve,
            &EndpointUrl::try_new(IDP_ARTIFACT_URL)?,
            &mut issued,
            channel,
        )?
        .response()
        .envelope()
        .to_string();

    for (message, envelope) in [
        ("SP LogoutRequest", &logout_request),
        ("IdP LogoutResponse", &logout_response),
        ("IdP ManageNameIDRequest", &manage_request),
        ("IdP ManageNameIDResponse", &manage_response),
        ("SP ArtifactResolve", &artifact_resolve),
        ("IdP ArtifactResponse", &artifact_response),
    ] {
        assert!(
            envelope.contains(PINNED_ISSUE_INSTANT),
            "{message}: {envelope}"
        );
    }
    Ok(())
}

#[test]
fn a_provider_clock_before_year_one_fails_the_operation() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = providers()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let before_year_one = SystemTime::UNIX_EPOCH - Duration::from_secs(62_200_000_000);

    let started = sp
        .with_clock(move || before_year_one)
        .start_sso(&idp_descriptor, StartSso::post());

    assert!(
        matches!(&started, Err(SamlError::Invalid(message)) if message.contains("provider clock")),
        "{started:?}"
    );
    Ok(())
}
