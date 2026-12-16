use super::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

fn receive(validation: SamlValidationContext<'_>) -> Result<Received<LogoutRequest>, SamlError> {
    let binding = LogoutBinding::Post;
    receive_crafted_logout_request(
        &logout_request_xml(
            "_age",
            SP_ENTITY_ID,
            Some(LocalSloRole::Idp.endpoint(binding)),
        ),
        binding,
        LocalSloRole::Idp,
        RequestProtection::Signed,
        validation,
    )
}

#[test]
fn fallback_age_rejects_old_and_future_requests_before_storage(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = system_time("2000-01-01T00:00:00Z")?;
    for now in [
        issued + Duration::from_secs(71),
        issued - Duration::from_secs(6),
    ] {
        let mut cache = RecordingReplayCache::default();
        let validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache))
            .with_clock_skew(ClockSkew::from_millis(-5_000, 10_000))
            .with_replay_retention(Duration::from_secs(1))
            .with_logout_request_fallback_max_age(Duration::from_secs(60));
        assert!(matches!(
            receive(validation),
            Err(SamlError::TimeWindowInvalid {
                field: TimeWindowField::LogoutRequestIssueInstant
            })
        ));
        assert!(cache.seen.is_empty());
    }
    Ok(())
}

#[test]
fn fallback_age_refuses_a_cache_without_live_storage() -> Result<(), Box<dyn std::error::Error>> {
    let mut cache = RecordingReplayCache::default();
    let validation = SamlValidationContext::new(
        system_time("2000-01-01T00:00:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_logout_request_fallback_max_age(Duration::from_secs(60));
    assert!(matches!(
        receive(validation),
        Err(SamlError::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn fallback_age_covers_the_last_accepted_instant_in_the_cache(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = system_time("1999-12-31T23:59:55Z")?;
    let clock = Arc::new(AtomicU64::new(0));
    let cache_clock = clock.clone();
    let mut cache = Arc::new(Mutex::new(saml_rs::InMemoryReplayCache::with_clock(
        move || now + Duration::from_secs(cache_clock.load(Ordering::Relaxed)),
    )));
    let mut check = |seconds, storage_time| {
        clock.store(storage_time, Ordering::Relaxed);
        receive(
            SamlValidationContext::new(
                now + Duration::from_secs(seconds),
                ReplayPolicy::RequireCache(&mut cache),
            )
            .with_clock_skew(ClockSkew::from_millis(-5_000, 10_000))
            .with_replay_retention(Duration::from_secs(1))
            .with_logout_request_fallback_max_age(Duration::from_secs(60)),
        )
    };
    check(0, 0)?;
    assert!(matches!(
        check(75, 75),
        Err(SamlError::ReplayDetected { .. })
    ));
    assert!(matches!(
        check(75, 76),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::ReplayExpiration
        })
    ));
    assert!(matches!(
        check(76, 76),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::LogoutRequestIssueInstant
        })
    ));
    Ok(())
}

#[test]
fn fallback_age_applies_without_storage_or_a_cache_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let issued = "9999-12-31T23:59:59Z";
    let validation = SamlValidationContext::new(system_time(issued)?, ReplayPolicy::NoCache)
        .with_clock_skew(ClockSkew::strict())
        .with_logout_request_fallback_max_age(Duration::from_secs(1));
    let binding = LogoutBinding::Post;
    receive_crafted_logout_request(
        &logout_request_xml(
            "_last",
            IDP_ENTITY_ID,
            Some(LocalSloRole::Sp.endpoint(binding)),
        )
        .replace("2000-01-01T00:00:00Z", issued),
        binding,
        LocalSloRole::Sp,
        RequestProtection::Signed,
        validation,
    )?;

    let stale =
        SamlValidationContext::new(system_time("2000-01-01T00:00:02Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict())
            .with_logout_request_fallback_max_age(Duration::from_secs(1));
    assert!(matches!(
        receive(stale),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::LogoutRequestIssueInstant
        })
    ));
    Ok(())
}
