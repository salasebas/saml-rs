//! SAML Core §3.6, Profiles §4.5, and Bindings §3.4, as corrected by Approved
//! Errata 05 E8, E12, E14, and E55.
#![cfg(crypto)]

mod response_location;

use super::common;

use super::replay_cache;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use replay_cache::RecordingReplayCache;

use common::signing_credentials;

#[cfg(feature = "crypto-rustcrypto")]
use saml_rs::Credentials;

use std::time::{Duration, SystemTime};

use saml_rs::binding::{append_signature, build_redirect_octet};
use saml_rs::constants::{
    name_id_format, signature_algorithm::RSA_SHA256, status_code, Binding, ParserType,
};
use saml_rs::crypto::{keys::read_private_key, sign_octet_string};
use saml_rs::{
    AcsEndpoint, ClockSkew, EndpointUrl, EntityId, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, Inbound, ManageNameIdRequest, ManageNameIdResponse, ManageNameIdService,
    MetadataTrustPolicy, NameId, NameIdChange, NameIdFormat, NameIdManagementReceipt,
    NameIdManagementRefusal, Outbound, PendingManageNameIdRequest, ReceiveNameIdManagement,
    Received, RelayState, ReplayCache, ReplayPolicy, RequestAgePolicy, RespondNameIdManagement,
    SamlError, SamlValidationContext, ServiceProvider, SoapChannel, SoapRequest, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoEndpoint, StartNameIdManagement, Status,
    SubordinateStatusCode,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const SP_MANAGE: &str = "https://sp.example.com/manage-name-id";
const SP_MANAGE_OTHER: &str = "https://sp.example.com/manage-name-id/other";
const IDP_SSO: &str = "https://idp.example.com/sso";
const IDP_MANAGE: &str = "https://idp.example.com/manage-name-id";

const PRIVKEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");

fn sp_with(endpoints: &[&str]) -> Result<saml_rs::ServiceProvider, SamlError> {
    let mut builder =
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
            .credentials(signing_credentials())
            .validation(SpValidationPolicy::default());
    for endpoint in endpoints {
        builder = builder.manage_name_id_redirect_service(EndpointUrl::try_new(*endpoint)?);
    }
    Ok(ServiceProvider::new(builder.build()?))
}

fn sp() -> Result<saml_rs::ServiceProvider, SamlError> {
    sp_with(&[SP_MANAGE])
}

fn idp_with_formats(formats: &[NameIdFormat]) -> Result<saml_rs::IdentityProvider, SamlError> {
    let builder = IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::redirect(IDP_SSO)?,
    )
    .manage_name_id_service(ManageNameIdService::redirect(EndpointUrl::try_new(
        IDP_MANAGE,
    )?))
    .credentials(signing_credentials())
    .validation(IdpValidationPolicy::default())
    .name_id_formats(formats.iter().cloned());
    Ok(IdentityProvider::new(builder.build()?))
}

fn idp() -> Result<saml_rs::IdentityProvider, SamlError> {
    idp_with_formats(&[])
}

fn sp_descriptor(sp: &saml_rs::ServiceProvider) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )
}

fn idp_descriptor(idp: &saml_rs::IdentityProvider) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

fn validation_with_cache(cache: &mut dyn ReplayCache) -> SamlValidationContext<'_> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(cache))
        .with_replay_retention(Duration::from_secs(300))
}

fn redirect_query<Message>(outbound: &Outbound<Message>) -> Result<String, SamlError> {
    let url = outbound.redirect_url()?;
    let (_, query) = url
        .split_once('?')
        .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
    Ok(query.to_string())
}

fn request_input(
    outbound: &Outbound<ManageNameIdRequest>,
) -> Result<Inbound<ManageNameIdRequest>, SamlError> {
    Ok(Inbound::redirect(redirect_query(outbound)?))
}

fn response_input(
    outbound: &Outbound<ManageNameIdResponse>,
) -> Result<Inbound<ManageNameIdResponse>, SamlError> {
    Ok(Inbound::redirect(redirect_query(outbound)?))
}

fn request<Response>(
    received: NameIdManagementReceipt<Response>,
) -> Result<Received<ManageNameIdRequest>, Box<dyn std::error::Error>> {
    match received {
        NameIdManagementReceipt::Request(request) => Ok(*request),
        NameIdManagementReceipt::Refused(refused) => {
            Err(format!("request was refused: {:?}", refused.reason()).into())
        }
    }
}

fn alice() -> NameId {
    NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress)
}

fn redirect_message_xml<Message>(
    outbound: &Outbound<Message>,
) -> Result<String, Box<dyn std::error::Error>> {
    let query = redirect_query(outbound)?;
    let encoded = url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "SAMLRequest" || name == "SAMLResponse")
        .map(|(_, value)| value.into_owned())
        .ok_or("redirect URL carries no SAML message")?;
    let deflated = STANDARD.decode(&encoded)?;
    Ok(String::from_utf8(saml_rs::binding::deflate_raw_decode(
        &deflated,
        saml_rs::binding::MAX_DEFLATE_RAW_DECODE_BYTES,
    )?)?)
}

fn restored(pending: &PendingManageNameIdRequest) -> Result<PendingManageNameIdRequest, SamlError> {
    PendingManageNameIdRequest::from_snapshot(pending.snapshot())
}

fn signed_request_input(xml: &str) -> Result<Inbound<ManageNameIdRequest>, SamlError> {
    let key = read_private_key(PRIVKEY, None)?;
    let octet = build_redirect_octet(ParserType::ManageNameIdRequest, xml, None, RSA_SHA256)?;
    let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
    let url = append_signature(SP_MANAGE, &octet, &signature)?;
    let (_, query) = url
        .split_once('?')
        .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
    Ok(Inbound::redirect(query))
}

fn signed_response_input(xml: &str) -> Result<Inbound<ManageNameIdResponse>, SamlError> {
    let key = read_private_key(PRIVKEY, None)?;
    let octet = build_redirect_octet(ParserType::ManageNameIdResponse, xml, None, RSA_SHA256)?;
    let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
    let url = append_signature(IDP_MANAGE, &octet, &signature)?;
    let (_, query) = url
        .split_once('?')
        .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
    Ok(Inbound::redirect(query))
}

fn unsigned_response_input(xml: &str) -> Result<Inbound<ManageNameIdResponse>, SamlError> {
    let url = saml_rs::binding::build_redirect_url(
        IDP_MANAGE,
        ParserType::ManageNameIdResponse,
        xml,
        None,
    )?;
    let (_, query) = url
        .split_once('?')
        .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
    Ok(Inbound::redirect(query))
}

fn sp_error_response_xml(in_response_to: &str) -> String {
    format!(
        concat!(
            r#"<samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_answer1" Version="2.0" "#,
            r#"IssueInstant="2026-01-01T00:00:00Z" Destination="{destination}" "#,
            r#"InResponseTo="{in_response_to}"><saml:Issuer>{issuer}</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>"#,
            r#"</samlp:ManageNameIDResponse>"#,
        ),
        destination = IDP_MANAGE,
        in_response_to = in_response_to,
        issuer = SP_ENTITY_ID,
        status = status_code::REQUESTER,
    )
}

fn idp_request_xml(identifier: &str, change: &str) -> String {
    format!(
        concat!(
            r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_manage1" Version="2.0" "#,
            r#"IssueInstant="2026-01-01T00:00:00Z" Destination="{destination}">"#,
            r#"<saml:Issuer>{issuer}</saml:Issuer>{identifier}{change}"#,
            r#"</samlp:ManageNameIDRequest>"#,
        ),
        destination = SP_MANAGE,
        issuer = IDP_ENTITY_ID,
        identifier = identifier,
        change = change,
    )
}

#[test]
fn identity_provider_changes_and_terminates_an_identifier_with_the_service_provider() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let peer = idp.service_provider(&sp_peer);
    let responder = sp.identity_provider(&idp_peer);
    let current = alice();
    for (operation, change) in [
        (
            peer.change_name_id(&current, "alice-2"),
            NameIdChange::NewId("alice-2".into()),
        ),
        (peer.terminate_name_id(&current), NameIdChange::Terminate),
    ] {
        let relay_state = RelayState::try_new("manage")?;
        let started = operation
            .redirect_with(StartNameIdManagement::new().relay_state(relay_state.clone()))?;
        assert!(started.outbound.redirect_url()?.starts_with(SP_MANAGE));

        let request = request(
            responder
                .receive_name_id_management(validation())
                .redirect(request_input(&started.outbound)?)?,
        )?;
        assert_eq!(request.message().issuer().as_str(), IDP_ENTITY_ID);
        assert_eq!(request.message().name_id(), &alice());
        assert_eq!(request.message().change(), &change);
        assert_eq!(request.relay_state(), Some(&relay_state));

        let response = responder
            .respond_name_id_management(&request, &Status::success())
            .redirect()?;
        assert!(response.redirect_url()?.starts_with(IDP_MANAGE));
        assert_eq!(
            response.relay_state().map(saml_rs::RelayState::as_str),
            Some("manage")
        );

        let mut cache = RecordingReplayCache::default();
        let relay_state_received = peer
            .finish_name_id_management(
                &restored(&started.pending)?,
                validation_with_cache(&mut cache),
            )
            .redirect(response_input(&response)?)?;
        assert_eq!(relay_state_received, Some(relay_state));
        match peer
            .finish_name_id_management(
                &restored(&started.pending)?,
                validation_with_cache(&mut cache),
            )
            .redirect(response_input(&response)?)
        {
            Err(SamlError::ReplayDetected { key }) => {
                assert_eq!(key.kind(), "manage_name_id_response_id");
            }
            other => return Err(format!("expected ReplayDetected, got {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn service_provider_changes_and_terminates_an_identifier_with_the_identity_provider() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let peer = sp.identity_provider(&idp_peer);
    let responder = idp.service_provider(&sp_peer);
    let current = alice();
    for (operation, change) in [
        (
            peer.change_sp_provided_id(&current, "alias-42"),
            NameIdChange::NewId("alias-42".into()),
        ),
        (peer.terminate_name_id(&current), NameIdChange::Terminate),
    ] {
        let started = operation.redirect()?;
        assert!(started.outbound.redirect_url()?.starts_with(IDP_MANAGE));

        let request = request(
            responder
                .receive_name_id_management(validation())
                .redirect(request_input(&started.outbound)?)?,
        )?;
        assert_eq!(request.message().issuer().as_str(), SP_ENTITY_ID);
        assert_eq!(request.message().name_id(), &alice());
        assert_eq!(request.message().change(), &change);
        assert_eq!(request.relay_state(), None);

        let soap_response = responder
            .respond_name_id_management(&request, &Status::success())
            .soap();
        assert!(
            matches!(
                soap_response,
                Err(SamlError::UnsupportedBinding {
                    binding: Binding::Soap
                })
            ),
            "SOAP response error: {:?}",
            soap_response.err()
        );

        let response = responder
            .respond_name_id_management(&request, &Status::success())
            .redirect()?;
        assert!(response.redirect_url()?.starts_with(SP_MANAGE));

        peer.finish_name_id_management(&started.pending, validation())
            .redirect(response_input(&response)?)?;
    }
    Ok(())
}

#[test]
fn redirect_messages_carry_no_xml_signature() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let from_idp = idp
        .service_provider(&sp_peer)
        .change_name_id(&alice(), "alice-2")
        .redirect()?;
    let at_sp = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&from_idp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    let sp_answer = sp.respond_name_id_management_redirect(
        &idp_peer,
        &at_sp,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    let from_sp = sp
        .identity_provider(&idp_peer)
        .change_sp_provided_id(&alice(), "alice-2")
        .redirect()?;
    let at_idp = request(idp.receive_name_id_management_redirect(
        &sp_peer,
        request_input(&from_sp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    let idp_answer = idp.respond_name_id_management_redirect(
        &sp_peer,
        &at_idp,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    for (query, xml) in [
        (
            redirect_query(&from_idp.outbound)?,
            redirect_message_xml(&from_idp.outbound)?,
        ),
        (
            redirect_query(&sp_answer)?,
            redirect_message_xml(&sp_answer)?,
        ),
        (
            redirect_query(&from_sp.outbound)?,
            redirect_message_xml(&from_sp.outbound)?,
        ),
        (
            redirect_query(&idp_answer)?,
            redirect_message_xml(&idp_answer)?,
        ),
    ] {
        assert!(url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "Signature"));
        assert!(!roxmltree::Document::parse(&xml)?
            .descendants()
            .any(|node| node.has_tag_name((saml_rs::constants::namespace::DSIG, "Signature"))));
    }
    Ok(())
}

#[test]
fn a_soap_manage_name_id_request_cannot_be_answered_over_redirect() -> TestResult {
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect(IDP_SSO)?,
        )
        .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(IDP_MANAGE)?))
        .credentials(signing_credentials())
        .build()?,
    );
    let sp = sp_descriptor(&sp()?)?;
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_terminate" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{IDP_MANAGE}">
          <saml:Issuer>{SP_ENTITY_ID}</saml:Issuer>
          <saml:NameID>alice@example.com</saml:NameID>
          <samlp:Terminate/>
        </samlp:ManageNameIDRequest>"#
    );
    let soap = SoapRequest::try_new(EndpointUrl::try_new(IDP_MANAGE)?, &xml)?;
    let received = request(idp.receive_name_id_management(
        &sp,
        soap.envelope(),
        SoapChannel::mutually_authenticated_confidential(),
        validation(),
    )?)?;
    let redirect_response = idp.respond_name_id_management_redirect(
        &sp,
        &received,
        &Status::success(),
        RespondNameIdManagement::new(),
    );
    assert!(
        matches!(
            redirect_response,
            Err(SamlError::UnsupportedBinding {
                binding: Binding::Redirect
            })
        ),
        "Redirect response error: {:?}",
        redirect_response.err()
    );
    Ok(())
}

#[test]
fn requester_accepts_relay_state_the_responder_adds_to_a_request_without_one() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let key = read_private_key(PRIVKEY, None)?;
    for (added, expected) in [
        ("added", RelayState::try_new("added")?),
        ("", RelayState::try_new("")?),
    ] {
        let started = sp.start_name_id_management_redirect(
            &idp_peer,
            &alice(),
            &NameIdChange::Terminate,
            StartNameIdManagement::new(),
        )?;
        let request = request(idp.receive_name_id_management_redirect(
            &sp_peer,
            request_input(&started.outbound)?,
            ReceiveNameIdManagement::new(),
            validation(),
        )?)?;
        let response = idp.respond_name_id_management_redirect(
            &sp_peer,
            &request,
            &Status::success(),
            RespondNameIdManagement::new(),
        )?;
        let octet = build_redirect_octet(
            ParserType::ManageNameIdResponse,
            &redirect_message_xml(&response)?,
            Some(added),
            RSA_SHA256,
        )?;
        let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
        let url = append_signature(SP_MANAGE, &octet, &signature)?;
        let (_, query) = url
            .split_once('?')
            .ok_or("redirect URL is missing a query")?;

        let relay_state = sp.finish_name_id_management_redirect(
            &idp_peer,
            &started.pending,
            Inbound::redirect(query),
            validation(),
        )?;

        assert_eq!(relay_state, Some(expected));
    }
    Ok(())
}

#[test]
fn responder_echoes_a_received_relay_state_up_to_the_receive_limit() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let key = read_private_key(PRIVKEY, None)?;
    let long = "n".repeat(200);
    let started = sp.start_name_id_management_redirect(
        &idp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let octet = build_redirect_octet(
        ParserType::ManageNameIdRequest,
        &redirect_message_xml(&started.outbound)?,
        Some(&long),
        RSA_SHA256,
    )?;
    let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
    let url = append_signature(IDP_MANAGE, &octet, &signature)?;
    let (_, query) = url
        .split_once('?')
        .ok_or("redirect URL is missing a query")?;

    let request = request(idp.receive_name_id_management_redirect(
        &sp_peer,
        Inbound::redirect(query),
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(
        request.relay_state().map(RelayState::as_str),
        Some(long.as_str())
    );

    let response = idp.respond_name_id_management_redirect(
        &sp_peer,
        &request,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    assert_eq!(
        response.relay_state().map(RelayState::as_str),
        Some(long.as_str())
    );

    let relay_state = sp.finish_name_id_management_redirect(
        &idp_peer,
        &started.pending,
        response_input(&response)?,
        validation(),
    )?;
    assert_eq!(
        relay_state.as_ref().map(RelayState::as_str),
        Some(long.as_str())
    );
    Ok(())
}

fn assert_unknown_principal(finished: Result<Option<RelayState>, SamlError>) -> TestResult {
    match finished {
        Err(SamlError::StatusNotSuccess { status, .. }) => {
            assert_eq!(status.top_level().as_uri(), status_code::REQUESTER);
            assert_eq!(
                status
                    .subordinate()
                    .map(saml_rs::SubordinateStatusCode::as_uri),
                Some(status_code::UNKNOWN_PRINCIPAL)
            );
            Ok(())
        }
        other => Err(format!("expected StatusNotSuccess, got {other:?}").into()),
    }
}

#[test]
fn requester_receives_an_error_status_for_an_unknown_principal() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let unknown_principal =
        Status::requester().with_subordinate(SubordinateStatusCode::unknown_principal());

    let app = idp.service_provider(&sp_peer);
    let provider = sp.identity_provider(&idp_peer);

    let started = app.terminate_name_id(&alice()).redirect()?;
    let received = request(
        provider
            .receive_name_id_management(validation())
            .redirect(request_input(&started.outbound)?)?,
    )?;
    let response = provider
        .respond_name_id_management(&received, &unknown_principal)
        .redirect()?;
    assert_unknown_principal(
        app.finish_name_id_management(&started.pending, validation())
            .redirect(response_input(&response)?),
    )?;

    let started = provider.terminate_name_id(&alice()).redirect()?;
    let received = request(
        app.receive_name_id_management(validation())
            .redirect(request_input(&started.outbound)?)?,
    )?;
    let response = app
        .respond_name_id_management(&received, &unknown_principal)
        .redirect()?;
    assert_unknown_principal(
        provider
            .finish_name_id_management(&started.pending, validation())
            .redirect(response_input(&response)?),
    )
}

#[test]
fn persistent_identifier_carries_the_qualifiers_core_names() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let persistent = NameId::persistent("pseudonym-1")?;
    let expected = NameId::new("pseudonym-1")
        .with_format(NameIdFormat::Persistent)
        .with_name_qualifier(IDP_ENTITY_ID)
        .with_sp_name_qualifier(SP_ENTITY_ID);

    let from_idp = idp.start_name_id_management_redirect(
        &sp_peer,
        &persistent,
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&from_idp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(received.message().name_id(), &expected.clone());

    let from_sp = sp.start_name_id_management_redirect(
        &idp_peer,
        &persistent,
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = request(idp.receive_name_id_management_redirect(
        &sp_peer,
        request_input(&from_sp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(received.message().name_id(), &expected.clone());

    let qualified = NameId::new("pseudonym-1")
        .with_format(NameIdFormat::Persistent)
        .with_name_qualifier("https://other-idp.example.com")
        .with_sp_name_qualifier("https://affiliation.example.com")
        .with_sp_provided_id("alias-7");
    let as_given = sp.start_name_id_management_redirect(
        &idp_peer,
        &qualified,
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = request(idp.receive_name_id_management_redirect(
        &sp_peer,
        request_input(&as_given.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(received.message().name_id(), &qualified.clone());
    Ok(())
}

#[test]
fn identity_provider_sends_an_unformatted_identifier_with_its_first_configured_format() -> TestResult
{
    let sp = sp()?;
    let idp = idp_with_formats(&[NameIdFormat::EmailAddress])?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &NameId::new("alice@example.com"),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(received.message().name_id(), &alice());
    Ok(())
}

#[test]
fn transient_identifier_is_not_managed() -> TestResult {
    let sp = sp()?;
    let idp = idp_with_formats(&[NameIdFormat::Transient])?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let attempts = [
        idp.start_name_id_management_redirect(
            &sp_peer,
            &NameId::generate_transient(),
            &NameIdChange::Terminate,
            StartNameIdManagement::new(),
        ),
        idp.start_name_id_management_redirect(
            &sp_peer,
            &NameId::new("_unformatted"),
            &NameIdChange::Terminate,
            StartNameIdManagement::new(),
        ),
        sp.start_name_id_management_redirect(
            &idp_peer,
            &NameId::generate_transient(),
            &NameIdChange::NewId("alias".into()),
            StartNameIdManagement::new(),
        ),
    ];
    for attempt in attempts {
        match attempt {
            Err(SamlError::ProtocolProfile(message)) if message.contains("transient") => {}
            other => return Err(format!("expected transient rejection, got {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn identity_provider_does_not_send_a_new_persistent_value_longer_than_256_characters() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let sp_peer = sp_descriptor(&sp)?;
    let at_limit = "a".repeat(256);
    idp.start_name_id_management_redirect(
        &sp_peer,
        &NameId::persistent("pseudonym-1")?,
        &NameIdChange::NewId(at_limit.clone()),
        StartNameIdManagement::new(),
    )?;
    match idp.start_name_id_management_redirect(
        &sp_peer,
        &NameId::persistent("pseudonym-1")?,
        &NameIdChange::NewId(format!("{at_limit}a")),
        StartNameIdManagement::new(),
    ) {
        Err(SamlError::Invalid(message)) if message.contains("256") => Ok(()),
        other => Err(format!("expected length rejection, got {other:?}").into()),
    }
}

#[test]
fn both_providers_reject_a_qualified_entity_in_management_requests() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let qualified_entity = NameId::new("https://partner.example.org/metadata")
        .with_format(NameIdFormat::Entity)
        .with_sp_name_qualifier(SP_ENTITY_ID);

    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &qualified_entity,
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    );
    assert!(matches!(started, Err(SamlError::Invalid(_))), "{started:?}");

    let started = sp.start_name_id_management_redirect(
        &idp_peer,
        &qualified_entity,
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    );
    assert!(matches!(started, Err(SamlError::Invalid(_))), "{started:?}");

    for established in [
        NameId::new("a".repeat(257)).with_format(NameIdFormat::Persistent),
        NameId::new("https://partner.example.org/metadata").with_format(NameIdFormat::Entity),
    ] {
        sp.start_name_id_management_redirect(
            &idp_peer,
            &established,
            &NameIdChange::Terminate,
            StartNameIdManagement::new(),
        )?;
    }
    Ok(())
}

#[test]
fn service_provider_does_not_send_a_name_id_string_or_new_id_of_only_xml_whitespace() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let start = |current: &NameId, change: &NameIdChange| {
        sp.start_name_id_management_redirect(
            &idp_peer,
            current,
            change,
            StartNameIdManagement::new(),
        )
    };

    start(
        &alice().with_sp_provided_id("\u{a0}"),
        &NameIdChange::NewId("\u{2003}".into()),
    )?;
    for (current, change) in [
        (
            NameId::new(" \n").with_format(NameIdFormat::Persistent),
            NameIdChange::Terminate,
        ),
        (alice().with_name_qualifier(""), NameIdChange::Terminate),
        (
            alice().with_sp_name_qualifier("\t"),
            NameIdChange::Terminate,
        ),
        (alice().with_sp_provided_id("\r"), NameIdChange::Terminate),
        (alice(), NameIdChange::NewId(String::new())),
        (alice(), NameIdChange::NewId(" \t".into())),
    ] {
        let started = start(&current, &change);
        assert!(
            matches!(started, Err(SamlError::Invalid(_))),
            "{current:?} {change:?}: {started:?}"
        );
    }
    Ok(())
}

#[test]
fn unsigned_request_is_rejected() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let query = redirect_query(&started.outbound)?;
    let unsigned: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.starts_with("SigAlg=") && !pair.starts_with("Signature="))
        .collect();
    match sp.receive_name_id_management_redirect(
        &idp_peer,
        Inbound::redirect(unsigned.join("&")),
        ReceiveNameIdManagement::new(),
        validation(),
    ) {
        Err(SamlError::SignatureMissing) => Ok(()),
        other => Err(format!("expected SignatureMissing, got {other:?}").into()),
    }
}

#[test]
fn request_for_another_name_identifier_management_endpoint_is_rejected() -> TestResult {
    let sp = sp_with(&[SP_MANAGE, SP_MANAGE_OTHER])?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let other = validation().with_recipient_endpoint(EndpointUrl::try_new(SP_MANAGE_OTHER)?);
    match sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        other,
    ) {
        Err(SamlError::DestinationMismatch { expected, actual }) => {
            assert_eq!(expected, SP_MANAGE_OTHER);
            assert_eq!(actual.as_deref(), Some(SP_MANAGE));
            Ok(())
        }
        other => Err(format!("expected DestinationMismatch, got {other:?}").into()),
    }
}

#[test]
fn replayed_request_is_rejected() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let mut cache = RecordingReplayCache::default();
    sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        validation_with_cache(&mut cache),
    )?;
    match sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        validation_with_cache(&mut cache),
    ) {
        Err(SamlError::ReplayDetected { key }) => {
            assert!(key.cache_key().starts_with("manage_name_id_request_id:"));
            Ok(())
        }
        other => Err(format!("expected ReplayDetected, got {other:?}").into()),
    }
}

fn issued_at_plus(seconds: i64) -> Result<SystemTime, Box<dyn std::error::Error>> {
    let issued = time::OffsetDateTime::parse(
        "2026-01-01T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )?;
    Ok(SystemTime::from(issued + time::Duration::seconds(seconds)))
}

fn one_hour_request_age(now: SystemTime, cache: &mut dyn ReplayCache) -> SamlValidationContext<'_> {
    SamlValidationContext::new(now, ReplayPolicy::RequireCache(cache))
        .with_clock_skew(ClockSkew::strict())
        .with_replay_retention(Duration::from_secs(300))
        .with_manage_name_id_request_age(RequestAgePolicy::Bounded {
            max_age: Duration::from_secs(60 * 60),
        })
}

#[test]
fn a_bounded_request_age_rejects_a_request_outside_the_window_before_replay_storage() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let xml = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    );
    let other_version = xml.replace(r#"Version="2.0""#, r#"Version="2.1""#);
    let mut cache = RecordingReplayCache::default();

    let request_denied = format!(
        r#"<samlp:StatusCode Value="{}"><samlp:StatusCode Value="{}"/></samlp:StatusCode>"#,
        status_code::REQUESTER,
        status_code::REQUEST_DENIED
    );
    let version_mismatch = format!(
        r#"<samlp:StatusCode Value="{}"/>"#,
        status_code::VERSION_MISMATCH
    );
    for (seconds, message, reason, status) in [
        (
            60 * 60 + 1,
            &xml,
            NameIdManagementRefusal::RequestAgeOutsideWindow,
            &request_denied,
        ),
        (
            -1,
            &xml,
            NameIdManagementRefusal::RequestAgeOutsideWindow,
            &request_denied,
        ),
        (
            60 * 60 + 1,
            &other_version,
            NameIdManagementRefusal::VersionMismatch,
            &version_mismatch,
        ),
    ] {
        let NameIdManagementReceipt::Refused(refused) = sp.receive_name_id_management_redirect(
            &idp_peer,
            signed_request_input(message)?,
            ReceiveNameIdManagement::new(),
            one_hour_request_age(issued_at_plus(seconds)?, &mut cache),
        )?
        else {
            return Err("the request was exposed for processing".into());
        };
        assert_eq!(refused.reason(), reason);
        let answer = redirect_message_xml(refused.response())?;
        assert!(answer.contains(r#"InResponseTo="_manage1""#));
        assert!(answer.contains(status.as_str()), "{answer}");
    }
    assert!(cache.seen.is_empty());

    for seconds in [0, 60 * 60] {
        let mut cache = RecordingReplayCache::default();
        request(sp.receive_name_id_management_redirect(
            &idp_peer,
            signed_request_input(&xml)?,
            ReceiveNameIdManagement::new(),
            one_hour_request_age(issued_at_plus(seconds)?, &mut cache),
        )?)?;
        assert!(cache
            .seen
            .contains_key("manage_name_id_request_id:_manage1"));
    }

    let unbounded =
        SamlValidationContext::new(issued_at_plus(30 * 24 * 60 * 60)?, ReplayPolicy::NoCache);
    assert_eq!(
        unbounded.manage_name_id_request_age(),
        RequestAgePolicy::Disabled
    );
    request(sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&xml)?,
        ReceiveNameIdManagement::new(),
        unbounded,
    )?)?;
    Ok(())
}

#[test]
fn identifiers_that_do_not_decrypt_are_answered_with_an_error_status() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let name_id = r#"<saml:NameID>alice@example.com</saml:NameID>"#;
    let encrypted_id = r#"<saml:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedID>"#;
    let new_encrypted_id = r#"<samlp:NewEncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></samlp:NewEncryptedID>"#;
    for (identifier, change, reason, status) in [
        (
            encrypted_id,
            "<samlp:Terminate/>",
            NameIdManagementRefusal::UndecryptableIdentifier,
            format!(
                r#"<samlp:StatusCode Value="{}"><samlp:StatusCode Value="{}"/></samlp:StatusCode>"#,
                status_code::REQUESTER,
                status_code::UNKNOWN_PRINCIPAL
            ),
        ),
        (
            name_id,
            new_encrypted_id,
            NameIdManagementRefusal::UndecryptableNewIdentifier,
            format!(r#"<samlp:StatusCode Value="{}"/>"#, status_code::REQUESTER),
        ),
    ] {
        let input = signed_request_input(&idp_request_xml(identifier, change))?;
        let NameIdManagementReceipt::Refused(refused) = sp.receive_name_id_management_redirect(
            &idp_peer,
            input,
            ReceiveNameIdManagement::new(),
            validation(),
        )?
        else {
            return Err("an undecryptable identifier was not refused".into());
        };
        assert_eq!(refused.reason(), reason);
        assert!(refused.response().redirect_url()?.starts_with(IDP_MANAGE));
        let xml = redirect_message_xml(refused.response())?;
        assert!(xml.contains(r#"InResponseTo="_manage1""#));
        assert!(xml.contains(&format!("<samlp:Status>{status}</samlp:Status>")));
    }
    Ok(())
}

fn assert_refused_as_malformed(
    received: saml_rs::NameIdManagementRedirectReceipt,
    content: &str,
) -> TestResult {
    let NameIdManagementReceipt::Refused(refused) = received else {
        return Err(format!("{content} was accepted").into());
    };
    assert_eq!(
        refused.reason(),
        NameIdManagementRefusal::MalformedRequest,
        "{content}"
    );
    assert!(
        matches!(refused.content_error(), Some(SamlError::ProtocolProfile(_))),
        "{content}: {:?}",
        refused.content_error()
    );
    let xml = redirect_message_xml(refused.response())?;
    assert!(
        xml.contains(r#"InResponseTo="_manage1""#),
        "{content}: {xml}"
    );
    assert!(
        xml.contains(&format!(
            r#"<samlp:StatusCode Value="{}"/>"#,
            status_code::REQUESTER
        )),
        "{content}: {xml}"
    );
    Ok(())
}

#[test]
fn a_request_without_one_identifier_and_one_change_is_answered_with_requester() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let name_id = r#"<saml:NameID>alice@example.com</saml:NameID>"#;
    for (identifier, change) in [
        ("", "<samlp:Terminate/>"),
        (name_id, ""),
        (name_id, "<samlp:NewID>a</samlp:NewID><samlp:Terminate/>"),
    ] {
        let input = signed_request_input(&idp_request_xml(identifier, change))?;
        let received = sp.receive_name_id_management_redirect(
            &idp_peer,
            input,
            ReceiveNameIdManagement::new(),
            validation(),
        )?;
        assert_refused_as_malformed(received, &format!("{identifier}{change}"))?;
    }
    for (identifier, change) in [
        (
            name_id,
            r#"<samlp:NewID><ext:Value xmlns:ext="urn:test">alias</ext:Value></samlp:NewID>"#,
        ),
        (name_id, "<samlp:Terminate>now</samlp:Terminate>"),
        (
            r#"<saml:NameID><ext:Value xmlns:ext="urn:test">alice</ext:Value></saml:NameID>"#,
            "<samlp:Terminate/>",
        ),
    ] {
        let input = signed_request_input(&idp_request_xml(identifier, change))?;
        let received = sp.receive_name_id_management_redirect(
            &idp_peer,
            input,
            ReceiveNameIdManagement::new(),
            validation(),
        )?;
        assert_refused_as_malformed(received, &format!("{identifier}{change}"))?;
    }
    let input = signed_request_input(&idp_request_xml(
        name_id,
        "<samlp:NewID>alice-2</samlp:NewID>",
    ))?;
    let request = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        input,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(
        request.message().change(),
        &NameIdChange::NewId("alice-2".into())
    );
    Ok(())
}

#[test]
fn a_signed_request_without_version_or_a_utc_issue_instant_is_answered_with_requester() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let xml = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    );
    let issue_instant = r#" IssueInstant="2026-01-01T00:00:00Z""#;
    for (defect, message) in [
        ("no Version", xml.replacen(r#" Version="2.0""#, "", 1)),
        (
            "Version 2",
            xml.replacen(r#"Version="2.0""#, r#"Version="2""#, 1),
        ),
        ("no IssueInstant", xml.replacen(issue_instant, "", 1)),
        (
            "IssueInstant with an offset",
            xml.replacen("2026-01-01T00:00:00Z", "2026-01-01T01:00:00+01:00", 1),
        ),
    ] {
        let NameIdManagementReceipt::Refused(refused) = sp.receive_name_id_management_redirect(
            &idp_peer,
            signed_request_input(&message)?,
            ReceiveNameIdManagement::new(),
            validation(),
        )?
        else {
            return Err(format!("a request with {defect} was accepted").into());
        };
        assert_eq!(
            refused.reason(),
            NameIdManagementRefusal::MalformedRequest,
            "{defect}"
        );
        assert!(refused.content_error().is_some(), "{defect}");
        let answer = redirect_message_xml(refused.response())?;
        assert!(
            answer.contains(r#"InResponseTo="_manage1""#),
            "{defect}: {answer}"
        );
        assert!(
            answer.contains(&format!(
                r#"<samlp:StatusCode Value="{}"/>"#,
                status_code::REQUESTER
            )),
            "{defect}: {answer}"
        );
    }

    let later_major = xml
        .replacen(r#"Version="2.0""#, r#"Version="3.0""#, 1)
        .replacen(issue_instant, "", 1);
    let NameIdManagementReceipt::Refused(refused) = sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&later_major)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?
    else {
        return Err("a later major version without IssueInstant was accepted".into());
    };
    assert_eq!(refused.reason(), NameIdManagementRefusal::VersionMismatch);

    let without_id = xml.replacen(r#" ID="_manage1""#, "", 1);
    let received = sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&without_id)?,
        ReceiveNameIdManagement::new(),
        validation(),
    );
    assert!(
        matches!(received, Err(SamlError::ProtocolProfile(_))),
        "{received:?}"
    );

    let unsigned = saml_rs::binding::build_redirect_url(
        SP_MANAGE,
        ParserType::ManageNameIdRequest,
        &xml.replacen(issue_instant, "", 1),
        None,
    )?;
    let (_, query) = unsigned
        .split_once('?')
        .ok_or("redirect URL is missing a query")?;
    let received = sp.receive_name_id_management_redirect(
        &idp_peer,
        Inbound::redirect(query),
        ReceiveNameIdManagement::new(),
        validation(),
    );
    assert!(
        matches!(received, Err(SamlError::SignatureMissing)),
        "{received:?}"
    );
    Ok(())
}

#[test]
fn an_http_only_name_identifier_management_endpoint_is_used_unless_https_is_required() -> TestResult
{
    let idp = idp()?;
    let sp = sp_with(&["http://sp.example.com/manage-name-id"])?;
    let sp_peer = sp_descriptor(&sp)?;
    match idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new().require_https(),
    ) {
        Err(SamlError::ProtocolProfile(message)) if message.contains("https") => {}
        other => return Err(format!("expected an https rejection, got {other:?}").into()),
    }
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    assert!(started
        .outbound
        .redirect_url()?
        .starts_with("http://sp.example.com/manage-name-id?"));

    let started = sp
        .identity_provider(&idp_descriptor(&idp)?)
        .terminate_name_id(&alice())
        .redirect()?;
    let peer = idp.service_provider(&sp_peer);
    let request = request(
        peer.receive_name_id_management(validation())
            .redirect(request_input(&started.outbound)?)?,
    )?;
    let status = Status::requester();
    match peer
        .respond_name_id_management(&request, &status)
        .redirect_with(RespondNameIdManagement::new().require_https())
    {
        Err(SamlError::ProtocolProfile(message)) if message.contains("https") => {}
        other => return Err(format!("expected an https rejection, got {other:?}").into()),
    }
    let response = peer
        .respond_name_id_management(&request, &status)
        .redirect()?;
    assert!(response
        .redirect_url()?
        .starts_with("http://sp.example.com/manage-name-id?"));
    Ok(())
}

#[test]
fn an_https_peer_endpoint_is_chosen_over_an_earlier_http_one() -> TestResult {
    const SP_MANAGE_HTTP: &str = "http://sp.example.com/manage-name-id";
    const IDP_RESPONSE_HTTPS: &str = "https://idp.example.com/manage-name-id/response";
    const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    let idp = idp()?;
    let sp = sp()?;
    let sp_peer = sp_descriptor(&sp_with(&[SP_MANAGE_HTTP, SP_MANAGE])?)?;
    let published =
        format!(r#"<ManageNameIDService Binding="{REDIRECT}" Location="{IDP_MANAGE}"/>"#);
    let idp_metadata = idp.metadata_xml();
    if !idp_metadata.contains(&published) {
        return Err("identity provider metadata does not publish the expected endpoint".into());
    }
    let idp_peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        &idp_metadata.replace(
            &published,
            &format!(
                r#"<ManageNameIDService Binding="{REDIRECT}" Location="{IDP_MANAGE}" ResponseLocation="http://idp.example.com/manage-name-id/response"/><ManageNameIDService Binding="{REDIRECT}" Location="http://idp.example.com/manage-name-id" ResponseLocation="{IDP_RESPONSE_HTTPS}"/>"#
            ),
        ),
        MetadataTrustPolicy::Unverified,
    )?;

    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    assert!(started
        .outbound
        .redirect_url()?
        .starts_with(&format!("{SP_MANAGE}?")));
    let strict = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new().require_https(),
    )?;
    assert!(strict
        .outbound
        .redirect_url()?
        .starts_with(&format!("{SP_MANAGE}?")));

    let request = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    let response = sp.respond_name_id_management_redirect(
        &idp_peer,
        &request,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    assert!(response
        .redirect_url()?
        .starts_with(&format!("{IDP_RESPONSE_HTTPS}?")));

    let sp_started = sp.start_name_id_management_redirect(
        &idp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    assert!(sp_started
        .outbound
        .redirect_url()?
        .starts_with(&format!("{IDP_MANAGE}?")));
    Ok(())
}

#[test]
fn peer_without_a_name_identifier_management_endpoint_is_missing_metadata() -> TestResult {
    let sp = sp_with(&[])?;
    let idp = idp()?;
    match idp.start_name_id_management_redirect(
        &sp_descriptor(&sp)?,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    ) {
        Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService" => Ok(()),
        other => Err(format!("expected MissingMetadata, got {other:?}").into()),
    }
}

#[test]
fn generated_request_names_the_identifier_and_one_change() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let sp_peer = sp_descriptor(&sp)?;
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::NewId("alice-2".into()),
        StartNameIdManagement::new(),
    )?;
    let query = redirect_query(&started.outbound)?;
    let encoded = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("SAMLRequest="))
        .ok_or("missing SAMLRequest")?;
    let decoded = url::form_urlencoded::parse(format!("v={encoded}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .ok_or("undecodable SAMLRequest")?;
    let xml = String::from_utf8(saml_rs::binding::deflate_raw_decode(
        &STANDARD.decode(&decoded)?,
        saml_rs::binding::MAX_DEFLATE_RAW_DECODE_BYTES,
    )?)?;
    assert!(xml.contains(&format!(
        r#"<saml:NameID Format="{}">alice@example.com</saml:NameID><samlp:NewID>alice-2</samlp:NewID>"#,
        name_id_format::EMAIL_ADDRESS
    )));
    assert!(xml.contains(&format!("<saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>")));
    assert!(!xml.contains("Terminate"));
    Ok(())
}

#[test]
fn error_status_is_reported_only_for_an_authenticated_matching_response() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let sp_peer = sp_descriptor(&sp)?;
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let request_id = started.pending.request_id().as_str();

    let unsigned = unsigned_response_input(&sp_error_response_xml(request_id))?;
    match idp.finish_name_id_management_redirect(&sp_peer, &started.pending, unsigned, validation())
    {
        Err(SamlError::SignatureMissing) => {}
        other => return Err(format!("expected SignatureMissing, got {other:?}").into()),
    }

    let other_request = signed_response_input(&sp_error_response_xml("_another_request"))?;
    match idp
        .service_provider(&sp_peer)
        .finish_name_id_management(&started.pending, validation())
        .redirect(other_request)
    {
        Err(SamlError::InResponseToMismatch { .. }) => {}
        other => return Err(format!("expected InResponseToMismatch, got {other:?}").into()),
    }

    let padded = sp_error_response_xml(request_id).replacen(
        &format!("InResponseTo=\"{request_id}\""),
        &format!(
            "xmlns:InResponseTo=\"urn:example:prefix\" InResponseTo=\"&#10; {request_id}&#9;\""
        ),
        1,
    );
    let mut cache = RecordingReplayCache::default();
    for xml in [sp_error_response_xml(request_id), padded] {
        let matching = signed_response_input(&xml)?;
        match idp.finish_name_id_management_redirect(
            &sp_peer,
            &started.pending,
            matching,
            validation_with_cache(&mut cache),
        ) {
            Err(SamlError::StatusNotSuccess { status, .. })
                if status.top_level().as_uri() == status_code::REQUESTER => {}
            other => return Err(format!("expected StatusNotSuccess, got {other:?}").into()),
        }
    }
    assert!(cache.seen.is_empty(), "{:?}", cache.seen);
    Ok(())
}

#[test]
fn an_issuer_is_compared_by_its_value_whatever_its_format() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let sp_peer = sp_descriptor(&sp)?;
    let unspecified =
        r#"<saml:Issuer Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">"#;

    let request_xml = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    )
    .replacen("<saml:Issuer>", unspecified, 1);
    assert!(request_xml.contains(unspecified));
    request(sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&request_xml)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;

    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let success = sp_error_response_xml(started.pending.request_id().as_str())
        .replacen(status_code::REQUESTER, status_code::SUCCESS, 1)
        .replacen("<saml:Issuer>", unspecified, 1);
    assert!(success.contains(status_code::SUCCESS) && success.contains(unspecified));
    let finished = idp.finish_name_id_management_redirect(
        &sp_peer,
        &started.pending,
        signed_response_input(&success)?,
        validation(),
    )?;
    assert_eq!(finished, None);
    Ok(())
}

#[test]
fn a_request_id_that_is_not_an_ncname_is_rejected_before_replay_storage() -> TestResult {
    let sp = sp()?;
    let idp_peer = idp_descriptor(&idp()?)?;
    let request_xml = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    )
    .replacen(r#"ID="_manage1""#, r#"ID="1bad:id""#, 1);
    let other_version = request_xml.replacen(r#"Version="2.0""#, r#"Version="2.1""#, 1);
    assert!(other_version.contains(r#"ID="1bad:id" Version="2.1""#));

    let mut cache = RecordingReplayCache::default();
    for xml in [request_xml, other_version] {
        let received = sp.receive_name_id_management_redirect(
            &idp_peer,
            signed_request_input(&xml)?,
            ReceiveNameIdManagement::new(),
            validation_with_cache(&mut cache),
        );
        assert!(
            matches!(received, Err(SamlError::ProtocolProfile(_))),
            "{received:?}"
        );
    }
    assert!(cache.seen.is_empty(), "{:?}", cache.seen);

    let padded = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    )
    .replacen(r#"ID="_manage1""#, r#"ID=" _manage1&#9;""#, 1);
    let received = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&padded)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    sp.respond_name_id_management_redirect(
        &idp_peer,
        &received,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    Ok(())
}

#[test]
fn a_signed_request_with_a_child_or_attribute_outside_its_namespace_returns_an_error() -> TestResult
{
    let sp = sp()?;
    let idp_peer = idp_descriptor(&idp()?)?;
    let name_id = r#"<saml:NameID>alice@example.com</saml:NameID>"#;
    for (xml, error) in [
        (
            idp_request_xml(
                r#"<samlp:NameID>alice@example.com</samlp:NameID>"#,
                "<samlp:Terminate/>",
            ),
            "NameID has an invalid namespace",
        ),
        (
            idp_request_xml(name_id, "<saml:Terminate/>"),
            "Terminate has an invalid namespace",
        ),
        (
            idp_request_xml(name_id, "<samlp:Terminate/>").replacen(
                r#"Version="2.0""#,
                r#"xmlns:x="urn:example:foreign" x:Version="2.0""#,
                1,
            ),
            "attribute Version on ManageNameIDRequest must be unqualified",
        ),
        (
            idp_request_xml(
                r#"<saml:NameID xmlns:x="urn:example:foreign" x:NameQualifier="https://idp.example.com/metadata">alice@example.com</saml:NameID>"#,
                "<samlp:Terminate/>",
            ),
            "attribute NameQualifier on NameID must be unqualified",
        ),
    ] {
        let received = sp.receive_name_id_management_redirect(
            &idp_peer,
            signed_request_input(&xml)?,
            ReceiveNameIdManagement::new(),
            validation(),
        );
        assert!(
            matches!(&received, Err(SamlError::ProtocolProfile(reason)) if reason == error),
            "{error}: {received:?}"
        );
    }
    Ok(())
}

#[test]
fn request_goes_to_the_service_provider_role_of_a_dual_role_peer() -> TestResult {
    let dual_role = format!(
        concat!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}">"#,
            r#"<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
            r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example.com/as-idp/manage-name-id"/>"#,
            r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example.com/as-idp/sso"/>"#,
            r#"</IDPSSODescriptor>"#,
            r#"<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
            r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{manage}"/>"#,
            r#"<AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}"/>"#,
            r#"</SPSSODescriptor></EntityDescriptor>"#,
        ),
        entity = SP_ENTITY_ID,
        manage = SP_MANAGE,
        acs = SP_ACS,
    );
    let sp_peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &dual_role,
        MetadataTrustPolicy::Unverified,
    )?;
    let started = idp()?.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    assert!(started
        .outbound
        .redirect_url()?
        .starts_with(&format!("{SP_MANAGE}?")));
    Ok(())
}

#[test]
fn a_provider_without_its_own_endpoint_neither_sends_nor_accepts() -> TestResult {
    let lite_sp = sp_with(&[])?;
    let sp = sp()?;
    let idp = idp()?;
    let (sp_peer, idp_peer) = (sp_descriptor(&sp)?, idp_descriptor(&idp)?);

    let started = lite_sp.start_name_id_management_redirect(
        &idp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    );
    assert!(
        matches!(started, Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService")
    );

    let from_idp = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let received = lite_sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&from_idp.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    );
    assert!(
        matches!(received, Err(SamlError::MissingMetadata(element)) if element == "ManageNameIDService")
    );
    Ok(())
}

#[test]
fn metadata_publishes_each_endpoint_in_the_schema_order() -> TestResult {
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
            .credentials(signing_credentials())
            .manage_name_id_redirect_service(EndpointUrl::try_new(SP_MANAGE)?)
            .name_id_format(NameIdFormat::Persistent)
            .build()?,
    );
    let sp_metadata = sp.metadata_xml();
    let sp_positions = [
        "<KeyDescriptor",
        "<ManageNameIDService",
        "<NameIDFormat",
        "<AssertionConsumerService",
    ]
    .map(|element| sp_metadata.find(element));
    assert!(sp_metadata.contains(&format!(
        r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SP_MANAGE}"/>"#
    )));
    assert!(sp_positions.iter().all(Option::is_some));
    assert!(sp_positions.is_sorted());

    let both = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect(IDP_SSO)?,
        )
        .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(
            "https://idp.example.com/manage-name-id/soap",
        )?))
        .manage_name_id_service(ManageNameIdService::redirect(EndpointUrl::try_new(
            IDP_MANAGE,
        )?))
        .credentials(signing_credentials())
        .validation(IdpValidationPolicy::default())
        .build()?,
    );
    let idp_metadata = both.metadata_xml();
    assert!(idp_metadata.contains(
        r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example.com/manage-name-id/soap"/>"#
    ));
    assert!(idp_metadata.contains(&format!(
        r#"<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{IDP_MANAGE}"/>"#
    )));

    let sp_peer = sp_descriptor(&sp)?;
    let started = both.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let request = request(sp.receive_name_id_management_redirect(
        &idp_descriptor(&both)?,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    let response = sp.respond_name_id_management_redirect(
        &idp_descriptor(&both)?,
        &request,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    assert!(response.redirect_url()?.starts_with(IDP_MANAGE));
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn hmac_sha1_signed_messages_verify_with_the_peer_secret() -> TestResult {
    use saml_rs::{AlgorithmPolicy, HmacSecret, SignatureAlgorithm};

    let hmac = |secret: &[u8]| -> Result<(AlgorithmPolicy, Credentials), SamlError> {
        Ok((
            AlgorithmPolicy {
                signature: SignatureAlgorithm::HmacSha1,
                ..AlgorithmPolicy::default()
            },
            Credentials::default().with_hmac_secret(HmacSecret::try_new(secret)?),
        ))
    };
    let (sp_algorithms, sp_credentials) = hmac(b"service-provider-hmac-secret")?;
    let (idp_algorithms, idp_credentials) = hmac(b"identity-provider-hmac-secret")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
            .manage_name_id_redirect_service(EndpointUrl::try_new(SP_MANAGE)?)
            .credentials(sp_credentials)
            .algorithms(sp_algorithms)
            .validation(SpValidationPolicy::default())
            .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect(IDP_SSO)?,
        )
        .manage_name_id_service(ManageNameIdService::redirect(EndpointUrl::try_new(
            IDP_MANAGE,
        )?))
        .credentials(idp_credentials)
        .algorithms(idp_algorithms)
        .validation(IdpValidationPolicy::default())
        .build()?,
    );
    let sp_peer =
        sp_descriptor(&sp)?.with_hmac_secret(HmacSecret::try_new(b"service-provider-hmac-secret")?);
    let idp_peer = idp_descriptor(&idp)?
        .with_hmac_secret(HmacSecret::try_new(b"identity-provider-hmac-secret")?);

    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let request = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        request_input(&started.outbound)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    let response = sp.respond_name_id_management_redirect(
        &idp_peer,
        &request,
        &Status::success(),
        RespondNameIdManagement::new(),
    )?;
    idp.finish_name_id_management_redirect(
        &sp_peer,
        &started.pending,
        response_input(&response)?,
        validation(),
    )?;
    Ok(())
}

#[test]
fn a_response_with_two_statuses_is_rejected() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let sp_peer = sp_descriptor(&sp)?;
    let started = idp.start_name_id_management_redirect(
        &sp_peer,
        &alice(),
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let xml = format!(
        concat!(
            r#"<samlp:ManageNameIDResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_answer2" Version="2.0" "#,
            r#"IssueInstant="2026-01-01T00:00:00Z" Destination="{destination}" "#,
            r#"InResponseTo="{in_response_to}"><saml:Issuer>{issuer}</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="{success}"/></samlp:Status>"#,
            r#"<samlp:Status><samlp:StatusCode Value="{requester}"/></samlp:Status>"#,
            r#"</samlp:ManageNameIDResponse>"#,
        ),
        destination = IDP_MANAGE,
        in_response_to = started.pending.request_id().as_str(),
        issuer = SP_ENTITY_ID,
        success = status_code::SUCCESS,
        requester = status_code::REQUESTER,
    );

    let finished = idp.finish_name_id_management_redirect(
        &sp_peer,
        &started.pending,
        signed_response_input(&xml)?,
        validation(),
    );

    assert!(
        matches!(
            finished,
            Err(SamlError::ProtocolProfile(_) | SamlError::Xml { .. })
        ),
        "two statuses were accepted: {finished:?}"
    );
    Ok(())
}

#[test]
fn a_version_other_than_2_0_is_answered_with_version_mismatch() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let xml = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    )
    .replace(r#"Version="2.0""#, r#"Version="2.1""#);
    let mut cache = RecordingReplayCache::default();

    let NameIdManagementReceipt::Refused(refused) = sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&xml)?,
        ReceiveNameIdManagement::new(),
        one_hour_request_age(issued_at_plus(0)?, &mut cache),
    )?
    else {
        return Err("a version mismatch was not refused".into());
    };

    assert_eq!(refused.reason(), NameIdManagementRefusal::VersionMismatch);
    let answer = redirect_message_xml(refused.response())?;
    assert!(answer.contains(&format!(
        r#"<samlp:StatusCode Value="{}"/>"#,
        status_code::VERSION_MISMATCH
    )));
    let NameIdManagementReceipt::Refused(repeated) = sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&xml)?,
        ReceiveNameIdManagement::new(),
        one_hour_request_age(issued_at_plus(0)?, &mut cache),
    )?
    else {
        return Err("a repeated version mismatch was not refused".into());
    };
    assert_eq!(repeated.reason(), NameIdManagementRefusal::VersionMismatch);
    assert!(cache.seen.is_empty(), "{:?}", cache.seen);

    let declared = idp_request_xml(
        r#"<saml:NameID>alice@example.com</saml:NameID>"#,
        "<samlp:Terminate/>",
    )
    .replace(
        r#"Version="2.0""#,
        r#"xmlns:Version="urn:unused" Version="2.0""#,
    );
    let request = request(sp.receive_name_id_management_redirect(
        &idp_peer,
        signed_request_input(&declared)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;
    assert_eq!(request.message().change(), &NameIdChange::Terminate);
    Ok(())
}

#[test]
fn a_request_is_read_under_the_configured_xml_limits() -> TestResult {
    let limits = saml_rs::XmlLimits {
        max_attributes_per_element: 128,
        ..saml_rs::XmlLimits::default()
    };
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
            .manage_name_id_redirect_service(EndpointUrl::try_new(SP_MANAGE)?)
            .credentials(signing_credentials())
            .xml(saml_rs::XmlPolicy {
                limits,
                ..saml_rs::XmlPolicy::default()
            })
            .validation(SpValidationPolicy::default())
            .build()?,
    );
    let idp = idp()?;
    let attributes: String = (0..65).map(|index| format!(r#" a{index}="v""#)).collect();
    let extensions = format!(
        r#"<samlp:Extensions><ext:Data xmlns:ext="urn:test"{attributes}/></samlp:Extensions>"#
    );
    let xml = idp_request_xml(
        &format!("{extensions}<saml:NameID>alice@example.com</saml:NameID>"),
        "<samlp:Terminate/>",
    );

    let request = request(sp.receive_name_id_management_redirect(
        &idp_descriptor(&idp)?,
        signed_request_input(&xml)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?)?;

    assert_eq!(request.message().change(), &NameIdChange::Terminate);
    Ok(())
}

#[test]
fn a_request_out_of_schema_order_or_with_an_extra_element_is_answered_with_requester() -> TestResult
{
    let sp = sp()?;
    let idp = idp()?;
    let idp_peer = idp_descriptor(&idp)?;
    let name_id = r#"<saml:NameID>alice@example.com</saml:NameID>"#;
    for (identifier, change) in [
        ("<samlp:Terminate/>", name_id),
        (
            name_id,
            r#"<samlp:Terminate/><samlp:Extra xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
        ),
    ] {
        let input = signed_request_input(&idp_request_xml(identifier, change))?;
        let received = sp.receive_name_id_management_redirect(
            &idp_peer,
            input,
            ReceiveNameIdManagement::new(),
            validation(),
        )?;
        assert_refused_as_malformed(received, &format!("{identifier}{change}"))?;
    }
    Ok(())
}

#[test]
fn only_the_idp_can_change_an_entity_identifier() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let current = NameId::new("https://partner.example.org").with_format(NameIdFormat::Entity);
    let change = NameIdChange::NewId("https://new.example.org".into());
    idp.start_name_id_management_redirect(
        &sp_descriptor(&sp)?,
        &current,
        &change,
        StartNameIdManagement::new(),
    )?;
    let started = sp.start_name_id_management_redirect(
        &idp_descriptor(&idp)?,
        &current,
        &change,
        StartNameIdManagement::new(),
    );
    assert!(matches!(started, Err(SamlError::ProtocolProfile(_))));
    Ok(())
}
