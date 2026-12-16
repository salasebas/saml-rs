use super::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

#[test]
fn fallback_age_refuses_a_cache_without_live_storage() -> Result<(), Box<dyn std::error::Error>> {
    let issued = "2026-07-15T12:00:00Z";
    let mut cache = RecordingReplayCache::default();
    let validation =
        SamlValidationContext::new(system_time(issued)?, ReplayPolicy::RequireCache(&mut cache))
            .with_logout_request_fallback_max_age(Duration::from_secs(60));
    let result = receive_custom_logout_request(
        &logout_request_template(issued, None),
        LogoutBinding::Post,
        LocalSloRole::Idp,
        RequestProtection::Signed,
        validation,
    );
    assert!(matches!(result, Err(SamlError::Unsupported(_))));
    Ok(())
}

#[test]
fn fallback_age_rejects_old_and_future_requests_before_storage(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = system_time("2026-07-15T12:00:00Z")?;
    for issued in ["2026-07-15T11:58:49Z", "2026-07-15T12:00:06Z"] {
        let mut cache = RecordingReplayCache::default();
        let validation = SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache))
            .with_clock_skew(ClockSkew::from_millis(-5_000, 10_000))
            .with_replay_retention(Duration::from_secs(1))
            .with_logout_request_fallback_max_age(Duration::from_secs(60));
        let result = receive_custom_logout_request(
            &logout_request_template(issued, None),
            LogoutBinding::Post,
            LocalSloRole::Idp,
            RequestProtection::Signed,
            validation,
        );
        assert!(
            matches!(
                result,
                Err(SamlError::TimeWindowInvalid {
                    field: TimeWindowField::LogoutRequestIssueInstant
                })
            ),
            "{issued}: {result:?}"
        );
        assert!(cache.seen.is_empty());
    }
    Ok(())
}

#[test]
fn fallback_age_covers_the_last_accepted_instant_in_the_cache(
) -> Result<(), Box<dyn std::error::Error>> {
    let template = logout_request_template("2026-07-15T12:00:05Z", None);
    let sp = Saml::sp(sp_config_with_logout_request_template(&template)?)?;
    let idp = Saml::idp(idp_config()?)?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, subject()?, StartSlo::post())?;
    let fields = post_fields(&started.outbound)?;
    let now = system_time("2026-07-15T12:00:00Z")?;
    let clock = Arc::new(AtomicU64::new(0));
    let cache_clock = clock.clone();
    let mut cache = saml_rs::InMemoryReplayCache::with_clock(move || {
        now + Duration::from_secs(cache_clock.load(Ordering::Relaxed))
    });
    let mut receive = |seconds, storage_time| {
        clock.store(storage_time, Ordering::Relaxed);
        idp.receive_slo(
            &sp_descriptor,
            BrowserInput::<LogoutRequest>::post(fields.clone()),
            SamlValidationContext::new(
                now + Duration::from_secs(seconds),
                ReplayPolicy::RequireCache(&mut cache),
            )
            .with_clock_skew(ClockSkew::from_millis(-5_000, 10_000))
            .with_replay_retention(Duration::from_secs(1))
            .with_logout_request_fallback_max_age(Duration::from_secs(60)),
        )
    };
    receive(0, 0)?;
    assert!(matches!(
        receive(75, 75),
        Err(SamlError::ReplayDetected { .. })
    ));
    assert!(matches!(
        receive(75, 76),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::ReplayExpiration
        })
    ));
    assert!(matches!(
        receive(76, 76),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::LogoutRequestIssueInstant
        })
    ));
    Ok(())
}

#[test]
fn fallback_age_needs_no_cache_deadline_without_storage() -> Result<(), Box<dyn std::error::Error>>
{
    let issued = "9999-12-31T23:59:59Z";
    let validation =
        SamlValidationContext::new(system_time(issued)?, ReplayPolicy::DisabledForCompatibility)
            .with_clock_skew(ClockSkew::strict())
            .with_logout_request_fallback_max_age(Duration::from_secs(1));
    receive_custom_logout_request(
        &logout_request_template(issued, None),
        LogoutBinding::Post,
        LocalSloRole::Idp,
        RequestProtection::Signed,
        validation,
    )?;
    Ok(())
}
