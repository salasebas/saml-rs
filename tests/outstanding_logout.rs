//! Outstanding logout is a caller argument on typed SSO acceptance.
//! Core §3.7.3.1 requires a session participant to apply an accepted
//! LogoutRequest to a later assertion for the same principal and session
//! while that request is still before NotOnOrAfter.
#![cfg(crypto)]

mod common;

use common::signing_credentials;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use saml_rs::{
    AcsEndpoint, ClockSkew, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, InMemoryReplayCache, Inbound, LogoutSubject, MetadataTrustPolicy, NameId,
    NameIdFormat, OutstandingLogout, PendingAuthnRequest, RelayState, ReplayPolicy, RespondSso,
    SamlError, SamlInstant, SamlValidationContext, ServiceProvider, SessionIndex, SloEndpoint,
    SpConfig, SpDescriptor, SpValidationPolicy, SsoAssertion, SsoEndpoint, SsoSession, StartSlo,
    StartSso,
};
use time::OffsetDateTime;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const IDP_SSO: &str = "https://idp.example.com/sso";

const ISSUED_AT: i64 = 1_800_000_000;

fn principal() -> NameId {
    NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress)
}

struct IssuedSso {
    sp: saml_rs::ServiceProvider,
    sp_descriptor: SpDescriptor,
    idp: IdentityProvider,
    idp_descriptor: IdpDescriptor,
    pending: PendingAuthnRequest,
    fields: Vec<FormField>,
    unsolicited_fields: Vec<FormField>,
}

fn issued_sso() -> Result<IssuedSso, Box<dyn std::error::Error>> {
    issued_sso_for(principal())
}

fn issued_sso_for(name_id: NameId) -> Result<IssuedSso, Box<dyn std::error::Error>> {
    let sp_config = SpConfig::builder(
        EntityId::try_new(SP_ENTITY_ID)?,
        AcsEndpoint::post(SP_ACS)?.with_default(),
    )
    .credentials(signing_credentials())
    .slo_endpoint(SloEndpoint::post("https://sp.example.com/slo")?)
    .name_id_format(NameIdFormat::Unspecified)
    .validation(SpValidationPolicy::default())
    .build()?;
    let idp_config = IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::post(IDP_SSO)?,
    )
    .slo_endpoint(SloEndpoint::redirect("https://idp.example.com/slo")?)
    .credentials(signing_credentials())
    .validation(IdpValidationPolicy::default())
    .build()?;
    let now = system_time_at(ISSUED_AT)?;
    let sp = ServiceProvider::new(sp_config).with_clock(move || now);
    let idp = IdentityProvider::new(idp_config).with_clock(move || now);
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let relay_state = RelayState::try_new("return")?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post().relay_state(relay_state))?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        SamlValidationContext::new(now, ReplayPolicy::NoCache).with_clock_skew(ClockSkew::strict()),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(name_id.clone(), now),
        RespondSso::post(),
    )?;
    let unsolicited = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(name_id, now),
        RespondSso::post(),
    )?;
    Ok(IssuedSso {
        sp,
        sp_descriptor,
        idp,
        idp_descriptor,
        pending: started.pending,
        fields: response.post_form()?.fields().to_vec(),
        unsolicited_fields: unsolicited.post_form()?.fields().to_vec(),
    })
}

fn time_invalid(message: &str) -> SamlError {
    SamlError::Invalid(message.into())
}

fn fixture_replay_cache() -> InMemoryReplayCache {
    InMemoryReplayCache::with_clock(|| UNIX_EPOCH + Duration::from_secs(ISSUED_AT.unsigned_abs()))
}

fn system_time_at(seconds: i64) -> Result<SystemTime, SamlError> {
    let seconds =
        u64::try_from(seconds).map_err(|_| time_invalid("validation instant is negative"))?;
    Ok(UNIX_EPOCH + Duration::from_secs(seconds))
}

fn instant_at(seconds: i64) -> Result<SamlInstant, SamlError> {
    let offset = OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| time_invalid("validation instant cannot be represented as UTC"))?;
    SamlInstant::try_new(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        offset.year(),
        u8::from(offset.month()),
        offset.day(),
        offset.hour(),
        offset.minute(),
        offset.second(),
    ))
}

fn validation_at(
    seconds: i64,
    skew: ClockSkew,
    cache: &mut InMemoryReplayCache,
) -> Result<SamlValidationContext<'_>, SamlError> {
    Ok(
        SamlValidationContext::new(system_time_at(seconds)?, ReplayPolicy::RequireCache(cache))
            .with_clock_skew(skew),
    )
}

fn logout(
    principal: NameId,
    sessions: Vec<SessionIndex>,
    not_on_or_after_seconds: i64,
) -> Result<OutstandingLogout, SamlError> {
    OutstandingLogout::try_new(
        EntityId::try_new(IDP_ENTITY_ID)?,
        principal,
        sessions,
        instant_at(not_on_or_after_seconds)?,
    )
}

fn session_index(session: &SsoSession) -> Result<SessionIndex, Box<dyn std::error::Error>> {
    session
        .session_indexes()
        .next()
        .cloned()
        .ok_or_else(|| "expected the assertion to carry a SessionIndex".into())
}

fn finish(
    issued: &IssuedSso,
    seconds: i64,
    skew: ClockSkew,
    outstanding: Option<&OutstandingLogout>,
) -> Result<SsoSession, SamlError> {
    let mut cache = fixture_replay_cache();
    let validation = validation_at(seconds, skew, &mut cache)?;
    let input = Inbound::post(issued.fields.clone());
    match outstanding {
        Some(outstanding) => issued.sp.finish_sso_with_outstanding_logout(
            &issued.idp_descriptor,
            &issued.pending,
            input,
            validation,
            std::slice::from_ref(outstanding),
        ),
        None => issued
            .sp
            .finish_sso(&issued.idp_descriptor, &issued.pending, input, validation),
    }
}

fn accept_unsolicited(
    issued: &IssuedSso,
    seconds: i64,
    skew: ClockSkew,
    outstanding: Option<&OutstandingLogout>,
) -> Result<SsoSession, SamlError> {
    let mut cache = fixture_replay_cache();
    let validation = validation_at(seconds, skew, &mut cache)?;
    let input = Inbound::post(issued.unsolicited_fields.clone());
    match outstanding {
        Some(outstanding) => issued.sp.accept_unsolicited_sso_with_outstanding_logout(
            &issued.idp_descriptor,
            input,
            validation,
            std::slice::from_ref(outstanding),
        ),
        None => issued
            .sp
            .accept_unsolicited_sso(&issued.idp_descriptor, input, validation),
    }
}

#[test]
fn finish_sso_rejects_a_later_assertion_for_the_same_principal_and_session(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let accepted = finish(&issued, now, ClockSkew::strict(), None)?;
    assert_eq!(accepted.name_id(), Some(&principal()));
    let index = session_index(&accepted)?;

    let outstanding = logout(principal(), vec![index], now + 120)?;
    match finish(&issued, now, ClockSkew::strict(), Some(&outstanding)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!(
            "expected the outstanding logout to reject finish_sso, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn accept_unsolicited_sso_rejects_a_later_assertion_for_the_same_principal_and_session(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let accepted = accept_unsolicited(&issued, now, ClockSkew::strict(), None)?;
    assert_eq!(accepted.in_response_to(), None);
    let index = session_index(&accepted)?;

    let outstanding = logout(
        principal(),
        vec![index.clone(), SessionIndex::try_new("_other")?],
        now + 120,
    )?;
    match accept_unsolicited(&issued, now, ClockSkew::strict(), Some(&outstanding)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!(
            "expected the outstanding logout to reject accept_unsolicited_sso, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn outstanding_logout_at_or_after_not_on_or_after_does_not_reject(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let accepted = finish(&issued, now, ClockSkew::strict(), None)?;
    let index = session_index(&accepted)?;
    let at_deadline = logout(principal(), vec![index.clone()], now)?;
    let expired = logout(principal(), vec![index], now - 60)?;

    let at_deadline = finish(&issued, now, ClockSkew::strict(), Some(&at_deadline))?;
    assert_eq!(
        at_deadline.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    let expired = finish(&issued, now, ClockSkew::strict(), Some(&expired))?;
    assert_eq!(
        expired.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn outstanding_logout_uses_the_not_on_or_after_clock_skew() -> Result<(), Box<dyn std::error::Error>>
{
    let issued = issued_sso()?;
    let now = ISSUED_AT + 120;
    let accepted = finish(&issued, now, ClockSkew::strict(), None)?;
    let index = session_index(&accepted)?;
    let thirty_seconds_ago = logout(principal(), vec![index.clone()], now - 30)?;
    let one_minute_ago = logout(principal(), vec![index.clone()], now - 60)?;
    let at_now = logout(principal(), vec![index], now)?;
    let minute = ClockSkew::from_millis(0, 60_000);

    assert_eq!(
        at_now.expires_at(ClockSkew::strict())?,
        system_time_at(now)?
    );
    assert_eq!(
        at_now.expires_at(ClockSkew::five_minutes())?,
        system_time_at(now + 300)?
    );
    assert_eq!(one_minute_ago.expires_at(minute)?, system_time_at(now)?);
    assert!(matches!(
        finish(&issued, now - 1, minute, Some(&one_minute_ago)),
        Err(SamlError::AssertionMatchesOutstandingLogout)
    ));
    finish(&issued, now + 1, minute, Some(&one_minute_ago))?;

    match finish(&issued, now, minute, Some(&thirty_seconds_ago)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => {}
        other => {
            return Err(format!(
                "expected 60s of NotOnOrAfter skew to keep a 30s-old logout in force, got {other:?}"
            )
            .into());
        }
    }
    let accepted = finish(&issued, now, minute, Some(&one_minute_ago))?;
    assert_eq!(
        accepted.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );

    let not_before_only = ClockSkew::from_millis(60_000, 0);
    let accepted = finish(&issued, now, not_before_only, Some(&at_now))?;
    assert_eq!(
        accepted.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );

    match finish(&issued, now, minute, Some(&at_now)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!(
            "expected NotOnOrAfter skew to keep a logout at the validation instant in force, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn outstanding_logout_does_not_reject_a_different_principal_or_session(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let accepted = finish(&issued, now, ClockSkew::strict(), None)?;
    let index = session_index(&accepted)?;
    let other_principal = logout(
        NameId::new("bob@example.com").with_format(NameIdFormat::EmailAddress),
        vec![index.clone()],
        now + 120,
    )?;
    let other_session = logout(
        principal(),
        vec![SessionIndex::try_new("_other-session")?],
        now + 120,
    )?;
    let other_format = logout(
        NameId::new("alice@example.com").with_format(NameIdFormat::Persistent),
        vec![index],
        now + 120,
    )?;

    assert_eq!(
        finish(&issued, now, ClockSkew::strict(), Some(&other_principal))?
            .name_id()
            .ok_or("missing NameID")?
            .value(),
        "alice@example.com"
    );
    assert_eq!(
        finish(&issued, now, ClockSkew::strict(), Some(&other_session))?
            .name_id()
            .ok_or("missing NameID")?
            .value(),
        "alice@example.com"
    );
    assert_eq!(
        finish(&issued, now, ClockSkew::strict(), Some(&other_format))?
            .name_id()
            .ok_or("missing NameID")?
            .value(),
        "alice@example.com"
    );
    for name_id in [
        NameId::new("alice@example.com"),
        NameId::new("alice@example.com").with_format(NameIdFormat::Unspecified),
    ] {
        let outstanding = logout(name_id, Vec::new(), now + 120)?;
        assert_eq!(
            finish(&issued, now, ClockSkew::strict(), Some(&outstanding))?.name_id(),
            Some(&principal()),
        );
    }
    Ok(())
}

#[test]
fn sso_accepts_later_assertions_for_a_different_name_id_namespace(
) -> Result<(), Box<dyn std::error::Error>> {
    let sign_in = NameId::new("alice").with_name_qualifier("https://staff.example.com");
    let sign_out = NameId::new("alice").with_name_qualifier("https://alumni.example.com");
    let issued = issued_sso_for(sign_in.clone())?;
    let started = issued.idp.start_slo(
        &issued.sp_descriptor,
        &LogoutSubject::new(sign_out),
        StartSlo::post(),
    )?;
    let now = ISSUED_AT + 2;
    let received = issued.sp.receive_slo(
        &issued.idp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation_at(now, ClockSkew::strict(), &mut fixture_replay_cache())?,
    )?;
    let request = received.message();
    let outstanding = OutstandingLogout::try_new(
        request.issuer().clone(),
        request.name_id().ok_or("expected a NameID")?.clone(),
        request.session_indexes().to_vec(),
        request
            .not_on_or_after()
            .ok_or("expected a deadline")?
            .clone(),
    )?;

    let unsolicited = accept_unsolicited(&issued, now, ClockSkew::strict(), Some(&outstanding))?;
    assert_eq!(unsolicited.name_id(), Some(&sign_in));
    let solicited = finish(&issued, now, ClockSkew::strict(), Some(&outstanding))?;
    assert_eq!(solicited.name_id(), Some(&sign_in));
    Ok(())
}

#[test]
fn outstanding_logout_with_unspecified_format_rejects_an_assertion_without_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso_for(NameId::new("alice@example.com"))?;
    let now = ISSUED_AT + 2;
    let accepted = finish(&issued, now, ClockSkew::strict(), None)?;
    assert_eq!(accepted.name_id().ok_or("missing NameID")?.format(), None);

    let outstanding = logout(
        NameId::new("alice@example.com").with_format(NameIdFormat::Unspecified),
        Vec::new(),
        now + 120,
    )?;
    match finish(&issued, now, ClockSkew::strict(), Some(&outstanding)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!(
            "expected an unspecified-format logout to reject an assertion without Format, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn outstanding_logout_with_a_custom_spelling_of_the_format_rejects_the_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let email = NameIdFormat::EmailAddress.as_uri();
    for spelling in [email.to_string(), format!(" {email} ")] {
        let outstanding = logout(
            NameId::new("alice@example.com").with_format(NameIdFormat::Custom(spelling.clone())),
            Vec::new(),
            now + 120,
        )?;
        match finish(&issued, now, ClockSkew::strict(), Some(&outstanding)) {
            Err(SamlError::AssertionMatchesOutstandingLogout) => {}
            other => {
                return Err(format!("Format {spelling:?} should reject, got {other:?}").into());
            }
        }
    }
    Ok(())
}

#[test]
fn outstanding_logout_without_a_session_index_rejects_every_session_of_the_principal(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let outstanding = logout(principal(), Vec::new(), now + 120)?;
    match finish(&issued, now, ClockSkew::strict(), Some(&outstanding)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!(
            "expected a logout with no SessionIndex to reject the principal, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn rejected_outstanding_logout_still_records_the_bearer_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let accepted = finish(&issued, now, ClockSkew::strict(), None)?;
    let outstanding = logout(principal(), vec![session_index(&accepted)?], now + 120)?;
    let mut cache = InMemoryReplayCache::with_clock(|| SystemTime::UNIX_EPOCH);
    let validation =
        SamlValidationContext::new(system_time_at(now)?, ReplayPolicy::RequireCache(&mut cache));
    match issued.sp.finish_sso_with_outstanding_logout(
        &issued.idp_descriptor,
        &issued.pending,
        Inbound::post(issued.fields.clone()),
        validation,
        &[outstanding],
    ) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => {}
        other => {
            return Err(format!(
                "expected the outstanding logout to reject before reuse, got {other:?}"
            )
            .into());
        }
    }

    match issued.sp.finish_sso(
        &issued.idp_descriptor,
        &issued.pending,
        Inbound::post(issued.fields.clone()),
        SamlValidationContext::new(system_time_at(now)?, ReplayPolicy::RequireCache(&mut cache)),
    ) {
        Err(SamlError::ReplayDetected { .. }) => Ok(()),
        other => Err(format!(
            "expected the rejected assertion identifier to stay in the caller cache, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn outstanding_logout_from_receive_slo_applies_to_a_name_id_of_non_breaking_space(
) -> Result<(), Box<dyn std::error::Error>> {
    let principal = NameId::new("\u{a0}");
    let issued = issued_sso_for(principal.clone())?;
    let started = issued.idp.start_slo(
        &issued.sp_descriptor,
        &LogoutSubject::new(principal.clone()),
        StartSlo::post(),
    )?;
    let now = ISSUED_AT + 2;
    let received = issued.sp.receive_slo(
        &issued.idp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation_at(now, ClockSkew::strict(), &mut fixture_replay_cache())?,
    )?;
    let request = received.message();
    assert_eq!(request.name_id(), Some(&principal));
    let outstanding = OutstandingLogout::try_new(
        request.issuer().clone(),
        principal,
        request.session_indexes().to_vec(),
        request
            .not_on_or_after()
            .ok_or("expected a deadline")?
            .clone(),
    )?;
    assert_eq!(received.outstanding_logout()?.as_ref(), Some(&outstanding));
    match finish(&issued, now, ClockSkew::strict(), Some(&outstanding)) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!(
            "expected the logout for a U+00A0 NameID to reject the later assertion, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn both_sso_flows_apply_any_matching_logout_before_replay_storage(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = issued_sso()?;
    let now = ISSUED_AT + 2;
    let carol = logout(
        NameId::new("carol@example.com").with_format(NameIdFormat::EmailAddress),
        vec![],
        now + 120,
    )?;
    let expired = logout(principal(), vec![], now)?;
    let alice = logout(principal(), vec![], now + 120)?;
    let nonmatching = [carol.clone(), expired.clone()];
    let logouts = [carol, alice, expired];
    let peer = issued.sp.identity_provider(&issued.idp_descriptor);
    for (login, fields) in [
        (peer.finish_login(&issued.pending), &issued.fields),
        (peer.accept_unsolicited_login(), &issued.unsolicited_fields),
    ] {
        assert!(matches!(
            login
                .outstanding_logouts(&logouts)
                .post(fields.clone(), &mut fixture_replay_cache()),
            Err(SamlError::AssertionMatchesOutstandingLogout)
        ));
    }

    for unsolicited in [false, true] {
        let accept = |records: &[OutstandingLogout], cache: &mut InMemoryReplayCache| {
            let validation = validation_at(now, ClockSkew::strict(), cache)?;
            if unsolicited {
                issued.sp.accept_unsolicited_sso_with_outstanding_logout(
                    &issued.idp_descriptor,
                    Inbound::post(issued.unsolicited_fields.clone()),
                    validation,
                    records,
                )
            } else {
                issued.sp.finish_sso_with_outstanding_logout(
                    &issued.idp_descriptor,
                    &issued.pending,
                    Inbound::post(issued.fields.clone()),
                    validation,
                    records,
                )
            }
        };
        let mut cache = fixture_replay_cache();
        assert_eq!(
            accept(&nonmatching, &mut cache)?.name_id(),
            Some(&principal())
        );
        let mut cache = fixture_replay_cache();
        assert!(matches!(
            accept(&logouts, &mut cache),
            Err(SamlError::AssertionMatchesOutstandingLogout)
        ));
        assert!(matches!(
            accept(&[], &mut cache),
            Err(SamlError::ReplayDetected { .. })
        ));
    }
    Ok(())
}

#[test]
fn outstanding_logout_expiry_rejects_overflow() -> Result<(), Box<dyn std::error::Error>> {
    let record = OutstandingLogout::try_new(
        EntityId::try_new(IDP_ENTITY_ID)?,
        principal(),
        vec![],
        SamlInstant::try_new("9999-12-31T23:59:59Z")?,
    )?;
    assert!(matches!(
        record.expires_at(ClockSkew::five_minutes()),
        Err(SamlError::TimeWindowInvalid {
            field: saml_rs::TimeWindowField::LogoutRequestNotOnOrAfter,
            ..
        })
    ));
    Ok(())
}

#[test]
fn outstanding_logout_expiry_never_truncates_fractional_seconds(
) -> Result<(), Box<dyn std::error::Error>> {
    let record = OutstandingLogout::try_new(
        EntityId::try_new(IDP_ENTITY_ID)?,
        principal(),
        vec![],
        SamlInstant::try_new("1970-01-01T00:00:00.000000001Z")?,
    )?;
    let tick = Duration::from_nanos(1);
    let expiry = record.expires_at(ClockSkew::strict());
    if UNIX_EPOCH + tick == UNIX_EPOCH {
        assert!(matches!(
            expiry,
            Err(SamlError::TimeWindowInvalid {
                field: saml_rs::TimeWindowField::LogoutRequestNotOnOrAfter,
                ..
            })
        ));
    } else {
        assert_eq!(expiry?.duration_since(UNIX_EPOCH)?, tick);
    }
    Ok(())
}
