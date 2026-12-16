use super::replay_cache::RecordingReplayCache;
use super::sso_flow_document::set_authn_statements;

use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::{Binding, ParserType};
use saml_rs::error::{SubjectConfirmationReason, TimeWindowField};
use saml_rs::flow::{
    ExpectedAudience, ExpectedMessage, FlowOptions, FlowResult, HttpRequest,
    LoginResponseCorrelation,
};
use saml_rs::tests::engine::{flow, test_flow_options};
use saml_rs::util::Value;
use saml_rs::{
    AuthnRequest, ClockSkew, EntityId, ReplayKey, ReplayPolicy, SamlError, SamlValidationContext,
    SsoSession, XmlLimits,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const RESPONSE: &str = include_str!("../../tests/fixtures/misc/response.xml");

fn instant(value: &str) -> Result<SystemTime, time::error::Parse> {
    OffsetDateTime::parse(value, &Rfc3339).map(SystemTime::from)
}

fn response_request(xml: &str) -> HttpRequest {
    HttpRequest::post(vec![(
        "SAMLResponse".to_string(),
        STANDARD.encode(xml.as_bytes()),
    )])
}

const REQUEST_ID: &str = "_41e758fee373d51639552c4b040b1090e97f6685";
const FIXTURE_BEARER_REQUEST_ID: &str = "_4fee3b046395c4e751011e97f8900b5273d56685";

fn parse_response_at(
    xml: &str,
    validation: &SamlValidationContext<'_>,
) -> Result<FlowResult, SamlError> {
    let idp = EntityId::try_new("https://idp.example.com/metadata")?;
    let options = FlowOptions {
        now: validation.now(),
        clock_skew: validation.clock_skew(),
        message: ExpectedMessage::LoginResponse {
            audience: ExpectedAudience {
                entity_id: "https://sp.example.com/metadata",
                require_restriction: false,
            },
            in_response_to: LoginResponseCorrelation::MessageId(REQUEST_ID),
        },
        ..test_flow_options(Binding::Post, ParserType::SamlResponse, &idp)
    };
    let solicited = xml.replace(FIXTURE_BEARER_REQUEST_ID, REQUEST_ID);
    flow(&options, &response_request(&solicited))
}

fn xml_with_late_subject_and_session() -> String {
    RESPONSE
        .replace(
            "SubjectConfirmationData NotOnOrAfter=\"2024-01-18T06:21:48Z\"",
            "SubjectConfirmationData NotOnOrAfter=\"2026-01-18T06:21:48Z\"",
        )
        .replace(
            "SessionNotOnOrAfter=\"2024-07-17T09:01:48Z\"",
            "SessionNotOnOrAfter=\"2026-07-17T09:01:48Z\"",
        )
}

fn xml_with_late_conditions_and_session() -> String {
    RESPONSE
        .replace(
            "Conditions NotBefore=\"2014-07-17T01:01:18Z\" NotOnOrAfter=\"2024-01-18T06:21:48Z\"",
            "Conditions NotBefore=\"2014-07-17T01:01:18Z\" NotOnOrAfter=\"2026-01-18T06:21:48Z\"",
        )
        .replace(
            "SessionNotOnOrAfter=\"2024-07-17T09:01:48Z\"",
            "SessionNotOnOrAfter=\"2026-07-17T09:01:48Z\"",
        )
}

fn xml_with_late_subject_and_conditions() -> String {
    RESPONSE
        .replace(
            "SubjectConfirmationData NotOnOrAfter=\"2024-01-18T06:21:48Z\"",
            "SubjectConfirmationData NotOnOrAfter=\"2026-01-18T06:21:48Z\"",
        )
        .replace(
            "Conditions NotBefore=\"2014-07-17T01:01:18Z\" NotOnOrAfter=\"2024-01-18T06:21:48Z\"",
            "Conditions NotBefore=\"2014-07-17T01:01:18Z\" NotOnOrAfter=\"2026-01-18T06:21:48Z\"",
        )
}

const SKEW_NOW: &str = "2026-07-15T12:00:00Z";
const FAR_FUTURE: &str = "2027-01-01T00:00:00Z";

fn xml_with_time_window(
    not_before: &str,
    conditions_not_on_or_after: &str,
    subject_not_on_or_after: &str,
    session_not_on_or_after: &str,
) -> String {
    RESPONSE
        .replace(
            "Conditions NotBefore=\"2014-07-17T01:01:18Z\" NotOnOrAfter=\"2024-01-18T06:21:48Z\"",
            &format!(
                "Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{conditions_not_on_or_after}\""
            ),
        )
        .replace(
            "SubjectConfirmationData NotOnOrAfter=\"2024-01-18T06:21:48Z\"",
            &format!("SubjectConfirmationData NotOnOrAfter=\"{subject_not_on_or_after}\""),
        )
        .replace(
            "SessionNotOnOrAfter=\"2024-07-17T09:01:48Z\"",
            &format!("SessionNotOnOrAfter=\"{session_not_on_or_after}\""),
        )
}

fn context_at(now: &str) -> Result<SamlValidationContext<'static>, time::error::Parse> {
    Ok(SamlValidationContext::new(
        instant(now)?,
        ReplayPolicy::NoCache,
    ))
}

fn value_str(value: &str) -> Value {
    Value::Str(value.to_string())
}

fn value_object(entries: Vec<(&str, Value)>) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn bearer_subject_confirmation(not_on_or_after: &str) -> Value {
    value_str(&format!(
        "<saml:SubjectConfirmation xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"{not_on_or_after}\"/></saml:SubjectConfirmation>"
    ))
}

fn session_flow_with_ids(response_id: &str, assertion_id: &str) -> FlowResult {
    let mut flow = FlowResult {
        saml_content: "<samlp:Response/>".to_string(),
        sig_alg: None,
        extract: value_object(vec![
            (
                "response",
                value_object(vec![
                    ("id", value_str(response_id)),
                    ("issueInstant", value_str("2024-01-01T00:00:00Z")),
                ]),
            ),
            (
                "assertion",
                value_object(vec![
                    ("id", value_str(assertion_id)),
                    ("issueInstant", value_str("2024-01-01T00:00:01Z")),
                ]),
            ),
            ("issuer", value_str("https://idp.example.com/metadata")),
            ("nameID", value_str("alice@example.com")),
            (
                "subjectConfirmation",
                bearer_subject_confirmation("2026-07-04T14:00:00Z"),
            ),
            (
                "conditions",
                value_object(vec![("notOnOrAfter", value_str("2026-07-04T13:00:00Z"))]),
            ),
        ]),
    };
    set_authn_statements(
        &mut flow,
        value_object(vec![
            ("sessionIndex", value_str("_session123")),
            ("authnInstant", value_str("2026-07-04T12:00:00Z")),
            ("sessionNotOnOrAfter", value_str("2026-07-04T13:30:00Z")),
        ]),
    );
    flow
}

fn session_flow() -> FlowResult {
    session_flow_with_ids("_response123", "_assertion123")
}

fn sso_session() -> Result<SsoSession, SamlError> {
    SsoSession::try_from_with_verified_xml_signatures(session_flow(), Vec::new(), None)
}

fn authn_request() -> Result<AuthnRequest, SamlError> {
    AuthnRequest::from_flow(&FlowResult {
        saml_content: "<samlp:AuthnRequest/>".to_string(),
        sig_alg: None,
        extract: value_object(vec![
            (
                "request",
                value_object(vec![
                    ("id", value_str("_request123")),
                    ("issueInstant", value_str("2024-01-01T00:00:00Z")),
                ]),
            ),
            ("issuer", value_str("https://sp.example.com/metadata")),
        ]),
    })
    .map(|read| read.request)
}

fn remove_extract_keys(flow: &mut FlowResult, keys: &[&str]) {
    if let Value::Object(entries) = &mut flow.extract {
        entries.retain(|(key, _)| !keys.iter().any(|remove| key == remove));
    }
}

#[test]
fn typed_validation_context_expired_condition_uses_fixed_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = xml_with_late_subject_and_session();
    let validation =
        SamlValidationContext::new(instant("2025-01-01T00:00:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict());

    match parse_response_at(&xml, &validation) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
            Ok(())
        }
        other => Err(format!("expected expired Conditions, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_expired_subject_confirmation_uses_fixed_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = xml_with_late_conditions_and_session();
    let validation =
        SamlValidationContext::new(instant("2025-01-01T00:00:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict());

    match parse_response_at(&xml, &validation) {
        Err(SamlError::SubjectConfirmationInvalid { reason, .. }) => {
            assert_eq!(reason, SubjectConfirmationReason::TimeWindowInvalid);
            Ok(())
        }
        other => Err(format!("expected expired SubjectConfirmationData, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_expired_session_not_on_or_after_uses_fixed_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = xml_with_late_subject_and_conditions();
    let validation =
        SamlValidationContext::new(instant("2025-01-01T00:00:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict());

    match parse_response_at(&xml, &validation) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::SessionNotOnOrAfter);
            Ok(())
        }
        other => Err(format!("expected expired SessionNotOnOrAfter, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_repeated_session_applies_skew_after_raw_minimum(
) -> Result<(), Box<dyn std::error::Error>> {
    const EARLIEST: &str = "2024-12-31T23:59:30.1234567891Z";
    let statement = |bound: &str| {
        format!(
            "<saml:AuthnStatement AuthnInstant=\"2024-12-31T23:00:00Z\"{bound}><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
        )
    };
    let unbounded = statement("");
    let earlier = statement(&format!(" SessionNotOnOrAfter=\"{EARLIEST}\""));
    let xml = xml_with_late_subject_and_conditions()
        .replace(
            "SessionNotOnOrAfter=\"2024-07-17T09:01:48Z\"",
            "SessionNotOnOrAfter=\"2024-12-31T23:59:30.1234567892Z\"",
        )
        .replacen(
            "</saml:AuthnStatement>",
            &format!("</saml:AuthnStatement>{unbounded}{earlier}"),
            1,
        );
    let validation =
        SamlValidationContext::new(instant("2025-01-01T00:00:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::from_millis(0, 60_000));

    for (deadline, expected) in [
        (EARLIEST, "2024-12-31T23:59:30.123456789Z"),
        ("2024-12-31T23:59:30Z", "2024-12-31T23:59:30Z"),
    ] {
        let flow = parse_response_at(&xml.replace(EARLIEST, deadline), &validation)?;
        let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
        assert_eq!(session.session_not_on_or_after(), Some(instant(expected)?));
    }
    Ok(())
}

#[test]
fn typed_validation_context_reports_a_session_deadline_before_1970(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = xml_with_time_window(
        "1969-12-31T23:00:00Z",
        FAR_FUTURE,
        FAR_FUTURE,
        "1969-12-31T23:59:59.5Z",
    );
    let flow = parse_response_at(&xml, &context_at("1969-12-31T23:30:00Z")?)?;
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    assert_eq!(
        session.session_not_on_or_after(),
        SystemTime::UNIX_EPOCH.checked_sub(Duration::from_millis(500))
    );
    Ok(())
}

#[test]
fn typed_validation_context_not_yet_valid_condition_uses_fixed_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let validation =
        SamlValidationContext::new(instant("2014-07-17T01:01:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict());

    match parse_response_at(RESPONSE, &validation) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
            Ok(())
        }
        other => Err(format!("expected not-yet-valid Conditions, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_invalid_timestamp_fails_closed_at_fixed_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = xml_with_late_subject_and_session().replace(
        "NotBefore=\"2014-07-17T01:01:18Z\"",
        "NotBefore=\"not-a-date\"",
    );
    let validation =
        SamlValidationContext::new(instant("2014-07-17T01:02:00Z")?, ReplayPolicy::NoCache);

    match parse_response_at(&xml, &validation) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
            Ok(())
        }
        other => Err(format!("expected invalid Conditions timestamp, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_clock_skew_exposes_named_millis() {
    let clock_skew = ClockSkew::from_millis(-30_000, 120_000);

    assert_eq!(clock_skew.not_before_millis(), -30_000);
    assert_eq!(clock_skew.not_on_or_after_millis(), 120_000);
}

#[test]
fn new_validation_context_allows_five_minutes_on_not_before_and_not_on_or_after(
) -> Result<(), Box<dyn std::error::Error>> {
    let validation = context_at(SKEW_NOW)?;
    assert_eq!(
        (
            validation.clock_skew().not_before_millis(),
            validation.clock_skew().not_on_or_after_millis()
        ),
        (-300_000, 300_000)
    );

    parse_response_at(
        &xml_with_time_window("2026-07-15T12:05:00Z", FAR_FUTURE, FAR_FUTURE, FAR_FUTURE),
        &validation,
    )?;
    match parse_response_at(
        &xml_with_time_window("2026-07-15T12:05:01Z", FAR_FUTURE, FAR_FUTURE, FAR_FUTURE),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
        }
        other => {
            return Err(format!("expected NotBefore beyond five minutes, got {other:?}").into());
        }
    }

    parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            "2026-07-15T11:55:01Z",
            FAR_FUTURE,
            FAR_FUTURE,
        ),
        &validation,
    )?;
    match parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            "2026-07-15T11:55:00Z",
            FAR_FUTURE,
            FAR_FUTURE,
        ),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
        }
        other => {
            return Err(
                format!("expected NotOnOrAfter exactly five minutes ago, got {other:?}").into(),
            );
        }
    }

    parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            FAR_FUTURE,
            "2026-07-15T11:55:01Z",
            FAR_FUTURE,
        ),
        &validation,
    )?;
    match parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            FAR_FUTURE,
            "2026-07-15T11:55:00Z",
            FAR_FUTURE,
        ),
        &validation,
    ) {
        Err(SamlError::SubjectConfirmationInvalid { reason, .. }) => {
            assert_eq!(reason, SubjectConfirmationReason::TimeWindowInvalid);
            Ok(())
        }
        other => Err(format!(
            "expected bearer NotOnOrAfter exactly five minutes ago, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn clock_skew_strict_allows_no_skew() -> Result<(), Box<dyn std::error::Error>> {
    let validation = context_at(SKEW_NOW)?.with_clock_skew(ClockSkew::strict());

    match parse_response_at(
        &xml_with_time_window("2026-07-15T12:01:00Z", FAR_FUTURE, FAR_FUTURE, FAR_FUTURE),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
        }
        other => return Err(format!("expected strict NotBefore rejection, got {other:?}").into()),
    }

    match parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            "2026-07-15T11:59:00Z",
            FAR_FUTURE,
            FAR_FUTURE,
        ),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
        }
        other => {
            return Err(format!("expected strict NotOnOrAfter rejection, got {other:?}").into());
        }
    }

    match parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            FAR_FUTURE,
            "2026-07-15T11:59:00Z",
            FAR_FUTURE,
        ),
        &validation,
    ) {
        Err(SamlError::SubjectConfirmationInvalid { reason, .. }) => {
            assert_eq!(reason, SubjectConfirmationReason::TimeWindowInvalid);
            Ok(())
        }
        other => {
            Err(format!("expected strict bearer NotOnOrAfter rejection, got {other:?}").into())
        }
    }
}

#[test]
fn bearer_subject_confirmation_not_before_allows_five_minutes(
) -> Result<(), Box<dyn std::error::Error>> {
    let validation = context_at(SKEW_NOW)?;
    let xml = xml_with_time_window("2020-01-01T00:00:00Z", FAR_FUTURE, FAR_FUTURE, FAR_FUTURE);
    let with_bearer_not_before = |not_before: &str| {
        xml.replace(
            "<saml:SubjectConfirmationData ",
            &format!("<saml:SubjectConfirmationData NotBefore=\"{not_before}\" "),
        )
    };

    parse_response_at(&with_bearer_not_before("2026-07-15T12:05:00Z"), &validation)?;
    match parse_response_at(&with_bearer_not_before("2026-07-15T12:05:01Z"), &validation) {
        Err(SamlError::SubjectConfirmationInvalid { reason, .. }) => {
            assert_eq!(reason, SubjectConfirmationReason::TimeWindowInvalid);
        }
        other => {
            return Err(
                format!("expected bearer NotBefore beyond five minutes, got {other:?}").into(),
            )
        }
    }

    let annotated = xml.replace(
        "<saml:SubjectConfirmationData ",
        "<saml:SubjectConfirmationData xmlns:ext=\"urn:example:directory\" ext:NotBefore=\"next-sync\" NotBefore=\"2026-07-15T12:05:00Z\" ",
    );
    parse_response_at(&annotated, &validation)?;
    Ok(())
}

#[test]
fn equal_not_before_and_not_on_or_after_fail_within_the_default_skew(
) -> Result<(), Box<dyn std::error::Error>> {
    let validation = context_at(SKEW_NOW)?;

    match parse_response_at(
        &xml_with_time_window(SKEW_NOW, SKEW_NOW, FAR_FUTURE, FAR_FUTURE),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
        }
        other => {
            return Err(format!("expected an empty Conditions window, got {other:?}").into());
        }
    }

    let empty_bearer_window =
        xml_with_time_window("2020-01-01T00:00:00Z", FAR_FUTURE, SKEW_NOW, FAR_FUTURE).replace(
            "<saml:SubjectConfirmationData ",
            &format!("<saml:SubjectConfirmationData NotBefore=\"{SKEW_NOW}\" "),
        );
    match parse_response_at(&empty_bearer_window, &validation) {
        Err(SamlError::SubjectConfirmationInvalid { reason, .. }) => {
            assert_eq!(reason, SubjectConfirmationReason::TimeWindowInvalid);
            Ok(())
        }
        other => Err(format!("expected an empty bearer window, got {other:?}").into()),
    }
}

#[test]
fn explicit_clock_skew_replaces_five_minute_default() -> Result<(), Box<dyn std::error::Error>> {
    let validation = context_at(SKEW_NOW)?.with_clock_skew(ClockSkew::from_millis(-60_000, 60_000));

    parse_response_at(
        &xml_with_time_window("2026-07-15T12:01:00Z", FAR_FUTURE, FAR_FUTURE, FAR_FUTURE),
        &validation,
    )?;
    match parse_response_at(
        &xml_with_time_window("2026-07-15T12:01:01Z", FAR_FUTURE, FAR_FUTURE, FAR_FUTURE),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
        }
        other => return Err(format!("expected one-minute NotBefore limit, got {other:?}").into()),
    }

    parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            "2026-07-15T11:59:01Z",
            FAR_FUTURE,
            FAR_FUTURE,
        ),
        &validation,
    )?;
    match parse_response_at(
        &xml_with_time_window(
            "2020-01-01T00:00:00Z",
            "2026-07-15T11:59:00Z",
            FAR_FUTURE,
            FAR_FUTURE,
        ),
        &validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::Conditions);
            Ok(())
        }
        other => Err(format!("expected one-minute NotOnOrAfter limit, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_replay_cache_stores_new_keys() -> Result<(), Box<dyn std::error::Error>>
{
    let session = sso_session()?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::from_millis(0, 1_000));

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(cache.seen.len(), 2);
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("2026-07-04T13:00:01Z")?)
    );
    assert_eq!(
        cache.seen.get("assertion_id:_assertion123"),
        Some(&instant("2026-07-04T14:00:01Z")?)
    );
    Ok(())
}

#[test]
fn require_cache_keeps_assertion_id_until_subject_confirmation_not_on_or_after(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    set_authn_statements(
        &mut flow,
        value_object(vec![
            ("sessionIndex", value_str("_earlier")),
            ("authnInstant", value_str("2026-07-04T12:00:00Z")),
            ("sessionNotOnOrAfter", value_str("2026-07-04T12:30:00Z")),
        ]),
    );
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache.seen.get("assertion_id:_assertion123"),
        Some(&instant("2026-07-04T14:00:00Z")?)
    );
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("2026-07-04T12:30:00Z")?)
    );
    Ok(())
}

#[test]
fn typed_validation_context_replay_expiration_preserves_pre_epoch_nanoseconds(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(&mut flow, &["sessionIndex", "subjectConfirmation"]);
    flow.extract.insert(
        "conditions",
        value_object(vec![(
            "notOnOrAfter",
            value_str("1969-12-31T23:59:59.123456789Z"),
        )]),
    );
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("1969-12-31T23:59:59.123456788Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("1969-12-31T23:59:59.123456789Z")?)
    );
    Ok(())
}

#[test]
fn typed_validation_context_out_of_range_instant_returns_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let max_supported_second = time::Date::MAX
        .with_time(time::Time::MAX)
        .assume_utc()
        .unix_timestamp();
    let first_unsupported_second = u64::try_from(max_supported_second)?.saturating_add(1);
    let out_of_range = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(first_unsupported_second))
        .ok_or("platform SystemTime cannot represent the test instant")?;
    let session = sso_session()?;
    let mut cache = RecordingReplayCache::default();
    let mut validation =
        SamlValidationContext::new(out_of_range, ReplayPolicy::RequireCache(&mut cache));

    assert_eq!(validation.now(), out_of_range);
    match session.check_and_store_replay(&mut validation, XmlLimits::default()) {
        Err(SamlError::Invalid(message)) => {
            assert!(message.contains("validation instant"));
            Ok(())
        }
        other => Err(format!("expected invalid validation instant, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_zero_replay_retention_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let request = authn_request()?;
    let mut cache = RecordingReplayCache::default();
    let mut validation =
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache))
            .with_replay_retention(Duration::ZERO);

    match validation.check_and_store_message_replay(ReplayKey::AuthnRequest(request.id().clone())) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::ReplayExpiration);
            Ok(())
        }
        other => Err(format!("expected zero-retention failure, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_replay_retention_overflow_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let request = authn_request()?;
    let mut cache = RecordingReplayCache::default();
    let mut validation =
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache))
            .with_replay_retention(Duration::MAX);

    match validation.check_and_store_message_replay(ReplayKey::AuthnRequest(request.id().clone())) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::ReplayExpiration);
            Ok(())
        }
        other => Err(format!("expected replay-retention overflow, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_duplicate_response_id_replay_returns_semantic_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let session = sso_session()?;
    let now = instant("2026-07-04T12:05:00Z")?;
    let mut cache = saml_rs::InMemoryReplayCache::with_clock(move || now);
    {
        let mut validation =
            SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache));
        session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    }

    let mut validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache));
    match session.check_and_store_replay(&mut validation, XmlLimits::default()) {
        Err(SamlError::ReplayDetected { key }) => {
            assert_eq!(key.cache_key(), "response_id:_response123");
            Ok(())
        }
        other => Err(format!("expected ReplayDetected, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_duplicate_assertion_id_replay_returns_semantic_error(
) -> Result<(), Box<dyn std::error::Error>> {
    let first = sso_session()?;
    let second = SsoSession::try_from_with_verified_xml_signatures(
        session_flow_with_ids("_response456", "_assertion123"),
        Vec::new(),
        None,
    )?;
    let now = instant("2026-07-04T12:05:00Z")?;
    let mut cache = RecordingReplayCache::default();
    {
        let mut validation =
            SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache));
        first.check_and_store_replay(&mut validation, XmlLimits::default())?;
    }

    let mut validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache));
    match second.check_and_store_replay(&mut validation, XmlLimits::default()) {
        Err(SamlError::ReplayDetected { key }) => {
            assert_eq!(key.cache_key(), "assertion_id:_assertion123");
            assert!(!cache.seen.contains_key("response_id:_response456"));
            Ok(())
        }
        other => Err(format!("expected ReplayDetected, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_replay_expiration_uses_conditions_fallback(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(&mut flow, &["sessionIndex", "subjectConfirmation"]);
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::from_millis(0, 2_000));

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("2026-07-04T13:00:02Z")?)
    );
    Ok(())
}

#[test]
fn typed_validation_context_replay_expiration_uses_subject_confirmation_data(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(&mut flow, &["conditions", "sessionIndex"]);
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("2026-07-04T14:00:00Z")?)
    );
    Ok(())
}

#[test]
fn typed_validation_context_replay_expiration_uses_session_not_on_or_after(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(&mut flow, &["conditions", "subjectConfirmation"]);
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("2026-07-04T13:30:00Z")?)
    );
    Ok(())
}

#[test]
fn typed_validation_context_replay_expiration_uses_earliest_authn_statement(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(&mut flow, &["conditions", "subjectConfirmation"]);
    set_authn_statements(
        &mut flow,
        Value::Array(vec![
            value_object(vec![
                ("sessionIndex", value_str("_later")),
                ("authnInstant", value_str("2026-07-04T12:00:00Z")),
                ("sessionNotOnOrAfter", value_str("2026-07-04T13:30:00Z")),
            ]),
            value_object(vec![
                ("sessionIndex", value_str("_earlier")),
                ("authnInstant", value_str("2026-07-04T12:00:00Z")),
                ("sessionNotOnOrAfter", value_str("2026-07-04T12:30:00Z")),
            ]),
        ]),
    );
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache.seen.get("response_id:_response123"),
        Some(&instant("2026-07-04T12:30:00Z")?)
    );
    Ok(())
}

#[test]
fn typed_validation_context_unrepresentable_authn_statement_expiration_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(&mut flow, &["conditions", "subjectConfirmation"]);
    set_authn_statements(
        &mut flow,
        Value::Array(vec![
            value_object(vec![
                ("authnInstant", value_str("2026-07-04T12:00:00Z")),
                ("sessionNotOnOrAfter", value_str("2026-07-04T13:30:00Z")),
            ]),
            value_object(vec![
                ("authnInstant", value_str("2026-07-04T12:00:00Z")),
                ("sessionNotOnOrAfter", value_str("10000-01-01T00:00:00Z")),
            ]),
        ]),
    );

    match SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::SessionNotOnOrAfter);
            Ok(())
        }
        other => Err(format!("expected SessionNotOnOrAfter failure, got {other:?}").into()),
    }
}

#[test]
fn typed_validation_context_replay_expiration_at_now_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let session = sso_session()?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T13:00:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());

    match session.check_and_store_replay(&mut validation, XmlLimits::default()) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::ReplayExpiration);
            Ok(())
        }
        other => Err(format!("expected ReplayExpiration failure, got {other:?}").into()),
    }
}

#[test]
fn unevaluated_bearer_confirmation_gives_the_same_replay_outcome_under_every_policy(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = RESPONSE.replace(
        "</saml:SubjectConfirmation>",
        "</saml:SubjectConfirmation><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"2024-01-18T06:21:48\"/></saml:SubjectConfirmation>",
    );
    let mut validation =
        SamlValidationContext::new(instant("2020-01-01T00:00:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict());
    let session = SsoSession::try_from_with_verified_xml_signatures(
        parse_response_at(&xml, &validation)?,
        Vec::new(),
        None,
    )?;
    session.check_and_store_replay(&mut validation, XmlLimits::default())?;

    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2020-01-01T00:00:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::strict());
    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    assert_eq!(
        cache
            .seen
            .get("assertion_id:_d71a3a8e9fcc45c9e9d248ef7049393fc8f04e5f75"),
        Some(&instant("2024-01-18T06:21:48Z")?)
    );
    Ok(())
}

#[test]
fn no_cache_accepts_the_same_session_twice() -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(
        &mut flow,
        &["conditions", "sessionIndex", "subjectConfirmation"],
    );
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut validation =
        SamlValidationContext::new(instant("2026-07-04T12:05:00Z")?, ReplayPolicy::NoCache);

    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    session.check_and_store_replay(&mut validation, XmlLimits::default())?;
    Ok(())
}

#[test]
fn typed_validation_context_replay_without_expiration_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut flow = session_flow();
    remove_extract_keys(
        &mut flow,
        &["conditions", "sessionIndex", "subjectConfirmation"],
    );
    let session = SsoSession::try_from_with_verified_xml_signatures(flow, Vec::new(), None)?;
    let mut cache = RecordingReplayCache::default();
    let mut validation = SamlValidationContext::new(
        instant("2026-07-04T12:05:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    );

    match session.check_and_store_replay(&mut validation, XmlLimits::default()) {
        Err(SamlError::TimeWindowInvalid { field, .. }) => {
            assert_eq!(field, TimeWindowField::ReplayExpiration);
            Ok(())
        }
        other => Err(format!("expected ReplayExpiration failure, got {other:?}").into()),
    }
}

#[test]
fn shared_cache_refuses_a_session_without_reserving_either_key(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{InMemoryReplayCache, ReplayCache};
    use std::sync::{Arc, Mutex};
    let now = instant("2026-07-04T12:05:00Z")?;
    let mut cache = Arc::new(Mutex::new(
        InMemoryReplayCache::with_clock(move || now).with_max_entries(1),
    ));
    let session = sso_session()?;
    let mut validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache));
    assert!(matches!(
        session.check_and_store_replay(&mut validation, XmlLimits::default()),
        Err(SamlError::ReplayCacheUnavailable { .. })
    ));
    cache.check_and_store(
        ReplayKey::SsoResponse(session.response_id().clone()),
        now + Duration::from_secs(60),
    )?;
    Ok(())
}
