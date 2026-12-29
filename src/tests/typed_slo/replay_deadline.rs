use super::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const FAR_FUTURE: &str = "9998-12-31T23:59:59Z";
const DAY: u64 = 24 * 60 * 60;

#[test]
fn a_far_logout_deadline_is_stored_and_accepted_for_one_day_after_issue(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = system_time(DATED_REQUEST_ISSUED)?;
    let elapsed = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&elapsed);
    let mut cache =
        RecordingReplayCache::new(saml_rs::InMemoryReplayCache::with_clock(move || {
            issued + Duration::from_secs(clock.load(Ordering::Relaxed))
        }));
    let mut receive_after = |seconds| {
        elapsed.store(seconds, Ordering::Relaxed);
        receive_signed_logout_request_with_expiration(
            LogoutBinding::Post,
            FAR_FUTURE,
            SamlValidationContext::new(
                issued + Duration::from_secs(seconds),
                ReplayPolicy::RequireCache(&mut cache),
            )
            .with_clock_skew(ClockSkew::from_millis(0, 30_000)),
        )
    };

    receive_after(0)?;
    assert!(matches!(
        receive_after(DAY + 29),
        Err(SamlError::ReplayDetected { .. })
    ));
    let Err(SamlError::LogoutRequestRefused { refusal }) = receive_after(DAY + 30) else {
        return Err("a request older than one day must carry a refusal".into());
    };
    assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
    assert_eq!(
        cache.seen.get("logout_request_id:_fixture"),
        Some(&(issued + Duration::from_secs(DAY + 30)))
    );
    Ok(())
}

#[test]
fn a_future_dated_logout_request_cannot_choose_a_far_record(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = system_time(DATED_REQUEST_ISSUED)?;
    let mut cache = RecordingReplayCache::default();
    let mut receive_before_issue = |seconds| {
        receive_signed_logout_request_with_expiration(
            LogoutBinding::Post,
            FAR_FUTURE,
            SamlValidationContext::new(
                issued - Duration::from_secs(seconds),
                ReplayPolicy::RequireCache(&mut cache),
            )
            .with_clock_skew(ClockSkew::strict()),
        )
    };

    assert!(matches!(
        receive_before_issue(DAY + 1),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::LogoutRequestIssueInstant
        })
    ));
    receive_before_issue(DAY)?;
    assert_eq!(
        cache.seen.get("logout_request_id:_fixture"),
        Some(&(issued + Duration::from_secs(DAY)))
    );
    Ok(())
}

#[test]
fn a_logout_request_without_a_cache_keeps_its_own_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let received = receive_signed_logout_request_with_expiration(
        LogoutBinding::Post,
        FAR_FUTURE,
        SamlValidationContext::new(
            system_time(DATED_REQUEST_ISSUED)? + Duration::from_secs(365 * DAY),
            ReplayPolicy::NoCache,
        ),
    )?;
    assert_eq!(received.message().id().as_str(), "_fixture");
    Ok(())
}
