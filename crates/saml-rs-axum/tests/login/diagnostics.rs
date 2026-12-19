use super::*;
use saml_rs::{IdpConfig, MetadataLifetime, SsoEndpoint};
use saml_rs_axum::{Deployment::*, DiagnosticField::*, DiagnosticKind::*};

pub(super) fn peer() -> TestResult<IdpDescriptor> {
    let idp = IdpConfig::builder(
        EntityId::try_new(IDP)?,
        SsoEndpoint::redirect("https://idp.example.test/redirect")?,
    )
    .credentials(idp_credentials())
    .metadata_lifetime(MetadataLifetime::ValidUntilAndCacheDuration {
        valid_until: now() + Duration::from_secs(120),
        cache_duration: Duration::from_secs(60),
    })
    .build()?;
    descriptor(&IdentityProvider::new(idp))
}

#[test]
fn refresh_precedes_expiry_and_uses_original_retrieval_time() -> TestResult {
    let saml = Saml::builder(MOUNT, peer()?).clock(now).in_memory()?;
    let retrieved_at = now() - Duration::from_secs(30);
    let check = |seconds| {
        saml.diagnostics(
            SingleProcess,
            Duration::from_secs(seconds),
            Some(retrieved_at),
        )
    };
    let metadata = |seconds| {
        check(seconds)
            .into_iter()
            .filter(|d| matches!(d.field, MetadataExpiry | MetadataRefresh))
            .map(|d| (d.kind, d.field))
            .collect::<Vec<_>>()
    };
    assert!(metadata(29).is_empty());
    assert_eq!(metadata(30), [(Approaching, MetadataRefresh)]);
    assert!(metadata(120).contains(&(Approaching, MetadataExpiry)));
    let later = Saml::builder(MOUNT, peer()?)
        .clock(|| now() + REQUEST_AGE)
        .in_memory()?;
    let findings = later.diagnostics(SingleProcess, Duration::ZERO, None);
    assert!(findings
        .iter()
        .any(|d| d.field == MetadataExpiry && d.kind == Due));
    assert!(findings
        .iter()
        .any(|d| d.field == MetadataRefresh && d.kind == Unknown));
    Ok(())
}

#[test]
fn certificate_boundary_and_replica_risks_use_the_built_connection() -> TestResult {
    let expiry = UNIX_EPOCH + Duration::from_secs(2_110_954_071);
    let at = expiry - Duration::from_secs(60);
    let config = ServiceProvider::builder(SP)
        .acs_post(format!("{MOUNT}/acs"))
        .credentials(idp_credentials())
        .build_config()?;
    let saml = Saml::from_config(MOUNT, config, descriptor(&identity_provider()?)?)
        .connection("private-label")
        .clock(move || at)
        .in_memory()?;
    assert!(saml
        .diagnostics(SingleProcess, Duration::from_secs(59), Some(at))
        .is_empty());
    let findings = saml.diagnostics(Replicated, Duration::from_secs(60), Some(at));
    for field in [SpSigning, IdpSigning(0)] {
        assert!(findings
            .iter()
            .any(|d| d.field == field && d.kind == Approaching && d.deadline == Some(expiry)));
    }
    for field in [PendingStore, ReplayStore] {
        assert!(findings
            .iter()
            .any(|d| d.field == field && d.kind == ProcessLocal));
    }
    assert!(!format!("{findings:?}").contains("private-label"));
    let messages = findings.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(messages.iter().any(|line| line.contains("ReplayStore")
        && line.contains("ProcessLocal")
        && line.contains("shared by all replicas")));
    assert!(messages.iter().all(|line| !line.contains("private-label")));
    assert!(matches!(
        Saml::builder(MOUNT, peer()?).body_limit(0).in_memory(),
        Err(saml_rs_axum::Error::Configuration(_))
    ));
    Ok(())
}

#[cfg(feature = "redis")]
#[test]
fn mixed_stores_only_flag_the_local_store_without_contacting_redis() -> TestResult {
    let replay = saml_rs_axum::RedisStore::new("redis://127.0.0.1:1", "startup", 10)?;
    let saml = Saml::builder(MOUNT, descriptor(&identity_provider()?)?)
        .clock(|| UNIX_EPOCH)
        .stores(MemoryStore::new(10), replay)?;
    let findings = saml.diagnostics(Replicated, Duration::ZERO, Some(UNIX_EPOCH));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].field, PendingStore);
    assert_eq!(findings[0].kind, ProcessLocal);
    Ok(())
}
