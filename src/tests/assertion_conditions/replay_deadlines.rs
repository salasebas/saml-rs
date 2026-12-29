use super::*;
use crate::entity::format_saml_utc_date_time;
use saml_rs::error::{ResourceLimit, SubjectConfirmationReason, TimeWindowField};
use saml_rs::{ClockSkew, InMemoryReplayCache};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

const FAR_FUTURE: &str = "9998-12-31T23:59:59Z";

fn set_attribute(xml: &str, name: &str, value: &str) -> Result<String, Box<dyn std::error::Error>> {
    let assertion = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let (before, mut rest) = xml.split_at(assertion);
    let needle = format!(" {name}=\"");
    let mut altered = before.to_string();
    while let Some(at) = rest.find(&needle) {
        let (kept, after) = rest.split_at(at + needle.len());
        altered.push_str(kept);
        altered.push_str(value);
        rest = &after[after.find('"').ok_or("unterminated attribute")?..];
    }
    altered.push_str(rest);
    Ok(altered)
}

fn dated(
    exchange: &Exchange,
    issue_instant: &str,
    not_on_or_after: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let xml = set_attribute(
        &response_xml(&exchange.response_fields)?,
        "IssueInstant",
        issue_instant,
    )?;
    set_attribute(&xml, "NotOnOrAfter", not_on_or_after)
}

fn issued(exchange: &Exchange) -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    let xml = response_xml(&exchange.response_fields)?;
    let (_, value) = xml
        .split_once(" IssueInstant=\"")
        .ok_or("missing IssueInstant")?;
    let (value, _) = value.split_once('"').ok_or("unterminated IssueInstant")?;
    Ok(OffsetDateTime::parse(value, &Rfc3339)?.replace_nanosecond(0)?)
}

fn expect_expired(
    result: Result<SsoSession, Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    expect_error(result, |error| {
        matches!(
            error,
            SamlError::SubjectConfirmationInvalid {
                reason: SubjectConfirmationReason::TimeWindowInvalid
            }
        )
    })
}

#[test]
fn a_far_deadline_keeps_every_record_for_one_day_after_issue(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let now = issued(&exchange)?;
    let xml = dated(&exchange, &format_saml_utc_date_time(now), FAR_FUTURE)?;
    let xml = resigned(&duplicate_assertion(&xml, "_second_assertion")?)?;
    let mut cache = RecordingReplayCache::default();

    let session = accept_with(
        &exchange,
        &xml,
        SamlValidationContext::new(now.into(), ReplayPolicy::RequireCache(&mut cache)),
    )?;

    let deadline = SystemTime::from(now + Duration::hours(24) + Duration::minutes(5));
    let expected = [
        ReplayKey::SsoResponse(session.response_id().clone()).cache_key(),
        ReplayKey::Assertion(session.assertion_id().clone()).cache_key(),
        "assertion_id:_second_assertion".into(),
    ]
    .map(|key| (key, deadline));
    assert_eq!(cache.seen, expected.into_iter().collect());
    Ok(())
}

#[test]
fn a_far_deadline_leaves_no_instant_at_which_a_replay_is_accepted(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), true)?;
    let start = issued(&exchange)?;
    let xml = resigned(&dated(
        &exchange,
        &format_saml_utc_date_time(start),
        FAR_FUTURE,
    )?)?;
    const DAY: u64 = 24 * 60 * 60;
    for (skew_ms, end) in [(-10_000, DAY - 10), (0, DAY), (10_000, DAY + 10)] {
        let elapsed = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&elapsed);
        let mut cache = InMemoryReplayCache::with_clock(move || {
            SystemTime::from(start) + std::time::Duration::from_secs(clock.load(Ordering::Relaxed))
        });
        let mut accept_after = |seconds| {
            elapsed.store(seconds, Ordering::Relaxed);
            accept_with(
                &exchange,
                &xml,
                SamlValidationContext::new(
                    SystemTime::from(start) + std::time::Duration::from_secs(seconds),
                    ReplayPolicy::RequireCache(&mut cache),
                )
                .with_clock_skew(ClockSkew::from_millis(0, skew_ms)),
            )
        };
        accept_after(0)?;
        expect_error(accept_after(end - 1), |error| {
            matches!(error, SamlError::ReplayDetected { .. })
        })?;
        expect_expired(accept_after(end))?;
    }
    Ok(())
}

#[test]
fn an_assertion_with_a_far_deadline_expires_without_a_cache(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_simple_sign(SpValidationPolicy::default())?;
    let start = issued(&exchange)?;
    let xml = strip_embedded_signatures(&dated(
        &exchange,
        &format_saml_utc_date_time(start),
        FAR_FUTURE,
    )?)?;
    let fields = simple_sign_fields(&exchange.response_fields, &xml)?;
    let accept_at = |now: OffsetDateTime| {
        exchange.sp.accept_unsolicited_sso(
            &exchange.idp_descriptor,
            Inbound::simple_sign(fields.clone()),
            SamlValidationContext::new(now.into(), ReplayPolicy::NoCache)
                .with_clock_skew(ClockSkew::strict()),
        )
    };
    accept_at(start + Duration::hours(23))?;
    expect_expired(accept_at(start + Duration::hours(24)).map_err(Into::into))
}

#[test]
fn a_fast_identity_provider_clock_does_not_refuse_a_far_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let now = issued(&exchange)?;
    let ahead = |by| format_saml_utc_date_time(now + by);
    let accept_issued = |issue_instant: &str| {
        accept_with(
            &exchange,
            &resigned(&dated(&exchange, issue_instant, FAR_FUTURE)?)?,
            SamlValidationContext::new(
                now.into(),
                ReplayPolicy::RequireCache(&mut RecordingReplayCache::default()),
            )
            .with_clock_skew(ClockSkew::strict()),
        )
    };
    accept_issued(&ahead(Duration::seconds(1)))?;
    accept_issued(&ahead(Duration::hours(24)))?;
    expect_expired(accept_issued(&ahead(
        Duration::hours(24) + Duration::seconds(1),
    )))
}

#[test]
fn a_future_issue_instant_cannot_choose_a_far_record() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let now = issued(&exchange)?;
    let mut cache = RecordingReplayCache::default();
    for issue_instant in ["9998-12-31T23:55:00Z", "9998-12-31T24:00:00Z"] {
        expect_expired(accept_with(
            &exchange,
            &resigned(&dated(&exchange, issue_instant, FAR_FUTURE)?)?,
            SamlValidationContext::new(now.into(), ReplayPolicy::RequireCache(&mut cache)),
        ))?;
    }

    let sibling = duplicate_assertion(
        &response_xml(&exchange.response_fields)?,
        "_second_assertion",
    )?;
    let at = sibling
        .rfind("<saml:Assertion")
        .ok_or("missing second assertion")?;
    let (first, second) = sibling.split_at(at);
    let second = set_attribute(second, "IssueInstant", "9998-12-31T23:55:00Z")?;
    let second = set_attribute(&second, "NotOnOrAfter", FAR_FUTURE)?;
    expect_error(
        accept_with(
            &exchange,
            &resigned(&format!("{first}{second}"))?,
            SamlValidationContext::new(now.into(), ReplayPolicy::RequireCache(&mut cache)),
        ),
        |error| {
            matches!(
                error,
                SamlError::TimeWindowInvalid {
                    field: TimeWindowField::ReplayExpiration
                }
            )
        },
    )?;
    assert!(cache.seen.is_empty());
    Ok(())
}

#[test]
fn a_response_holds_at_most_sixteen_assertions() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let mut xml = response_xml(&exchange.response_fields)?;
    for index in 1..16 {
        xml = duplicate_assertion(&xml, &format!("_sibling{index}"))?;
    }
    let now = issued(&exchange)?.into();
    let mut cache = RecordingReplayCache::default();
    let one_more = resigned(&duplicate_assertion(&xml, "_sibling16")?)?;
    expect_error(
        accept_with(
            &exchange,
            &one_more,
            SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
        ),
        |error| {
            matches!(
                error,
                SamlError::LimitExceeded {
                    limit: ResourceLimit::ResponseAssertions,
                    maximum: 16
                }
            )
        },
    )?;
    assert!(cache.seen.is_empty());
    accept_with(
        &exchange,
        &resigned(&xml)?,
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?;
    assert_eq!(cache.seen.len(), 17);
    Ok(())
}
