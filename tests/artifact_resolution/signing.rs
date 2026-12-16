use super::*;

#[path = "../common/replay_cache.rs"]
mod replay_cache;

#[test]
fn artifact_replay_retention_starts_at_the_request_issue_instant(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicU64, Ordering};

    let parties = parties()?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let artifact = issue(&parties, &web_sso_response(), &mut issued)?;
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800);
    let elapsed = AtomicU64::new(0);
    let sp = parties
        .sp
        .with_clock(move || start + Duration::from_secs(elapsed.fetch_add(1, Ordering::Relaxed)));
    let provider = sp.identity_provider(&parties.idp_metadata);
    let mut cache = replay_cache::RecordingReplayCache::default();
    let resolution = provider
        .resolve_artifact(&artifact, BLOCKED_FOR)
        .soap(confidential(), &mut cache)?;
    assert!(resolution
        .request()
        .envelope()
        .contains(r#"IssueInstant="2040-01-01T00:00:00Z""#));
    let key = ReplayKey::Artifact(artifact.clone());
    assert_eq!(
        cache.seen.get(&key.cache_key()),
        Some(&(start + BLOCKED_FOR))
    );
    assert!(matches!(
        provider.resolve_artifact(&artifact, BLOCKED_FOR).soap(confidential(), &mut cache),
        Err(SamlError::ReplayDetected { key: repeated }) if repeated == key
    ));
    Ok(())
}

#[test]
fn signing_failure_leaves_the_artifact_available_to_retry() -> Result<(), Box<dyn std::error::Error>>
{
    let parties = parties()?;
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let artifact = issue(&parties, &web_sso_response(), &mut issued)?;
    let channel = confidential();
    let mut used = InMemoryReplayCache::new();
    let failed = parties.sp.resolve_artifact_with_signed_request(
        &parties.idp_metadata,
        &artifact,
        channel,
        single_use(&mut used),
    );
    if cfg!(crypto) {
        assert!(
            matches!(failed, Err(SamlError::MissingKey(ref key)) if key == "private_key"),
            "{failed:?}"
        );
    } else {
        assert!(
            matches!(failed, Err(SamlError::Unsupported(_))),
            "{failed:?}"
        );
    }

    let retry = parties.sp.resolve_artifact(
        &parties.idp_metadata,
        &artifact,
        channel,
        single_use(&mut used),
    )?;
    let answer = parties.idp.answer_artifact_resolve(
        &parties.sp_metadata,
        retry.request().envelope(),
        retry.request().endpoint(),
        &mut issued,
        channel,
    )?;
    assert!(retry
        .finish(answer.response().envelope())?
        .xml()
        .contains(WEB_SSO_MARKER));
    Ok(())
}
