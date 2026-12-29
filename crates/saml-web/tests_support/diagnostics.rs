use super::{
    adapter::{Deployment::*, DiagnosticField::*, DiagnosticKind::*, SpArtifacts, SpSetup},
    mount,
};
use saml_rs::{
    CertificatePem, Credentials, EndpointUrl, EntityId, IdentityProvider, IdpConfig, IdpDescriptor,
    MetadataLifetime, MetadataTrustPolicy, PrivateKeyPem, SsoEndpoint, X509Credential,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const MINUTE: Duration = Duration::from_secs(60);

fn key() -> X509Credential {
    X509Credential::new(
        CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
        PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
    )
}

fn peer(end: SystemTime) -> TestResult<IdpDescriptor> {
    let entity = EntityId::try_new("urn:private:peer")?;
    let config = IdpConfig::builder(
        entity.clone(),
        SsoEndpoint::redirect("https://idp.example/login")?,
    )
    .credentials(
        Credentials::default()
            .with_signing_credential(key())
            .with_decryption_credential(key()),
    )
    .metadata_lifetime(MetadataLifetime::ValidUntilAndCacheDuration {
        valid_until: end,
        cache_duration: MINUTE,
    })
    .build()?;
    Ok(IdpDescriptor::from_metadata_xml(
        entity,
        IdentityProvider::new(config).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?)
}

#[test]
fn rotation_and_active_metadata_use_the_connection_clock() -> TestResult {
    let expiry = UNIX_EPOCH + Duration::from_secs(2_110_954_071);
    let now = expiry - MINUTE;
    let credentials = Credentials::default()
        .with_signing_credential(key())
        .with_additional_signing_certificate(CertificatePem::new(include_str!(
            "../../../tests/fixtures/interop/shibboleth-idp-5.2.3/idp-signing-cert.pem"
        )))
        .with_local_decryption_credential(key());
    let sp = mount(
        peer(now)?,
        SpSetup::new(credentials)
            .sign_metadata(key())
            .clock(move || now),
    )?;
    let due = sp.diagnostics(SingleProcess, Duration::ZERO, None);
    assert!(due
        .iter()
        .any(|d| d.field == MetadataExpiry && d.kind == Due));
    assert!(due
        .iter()
        .any(|d| d.field == MetadataRefresh && d.kind == Unknown));
    assert!(sp.replace_identity_provider(1, peer(expiry + MINUTE)?)?);
    assert!(matches!(
        sp.replace_identity_provider(2, peer(now)?),
        Err(saml_rs::SamlError::Invalid(_))
    ));
    assert!(sp
        .diagnostics(SingleProcess, MINUTE - Duration::from_secs(1), Some(now))
        .is_empty());
    let warnings = sp.diagnostics(SingleProcess, MINUTE, Some(now));
    for field in [
        SpSigning,
        Decryption(0),
        MetadataSigning,
        IdpSigning(0),
        IdpEncryption(0),
        MetadataRefresh,
    ] {
        assert!(
            warnings
                .iter()
                .any(|d| d.field == field && d.kind == Approaching && d.deadline == Some(expiry)),
            "{field:?}: {warnings:?}"
        );
    }
    assert!(!warnings.iter().any(|d| d.field == AdditionalSigning(0)));
    let next = UNIX_EPOCH + Duration::from_secs(2_416_030_708);
    assert!(sp
        .diagnostics(SingleProcess, next.duration_since(now)?, Some(now))
        .iter()
        .any(|d| d.field == AdditionalSigning(0)
            && d.kind == Approaching
            && d.deadline == Some(next)));
    for warning in warnings {
        let text = format!("{warning} {warning:?}");
        assert!(
            !text.contains("urn:private")
                && !text.contains("BEGIN")
                && !text.contains("idp.example")
        );
    }
    Ok(())
}

#[test]
fn replicated_storage_and_expired_certificate() -> TestResult {
    let now = UNIX_EPOCH + Duration::from_secs(2_110_954_072);
    let artifacts = SpArtifacts::default()
        .issue_requests(
            1,
            EndpointUrl::try_new("https://sp.example/auth/resolve")?,
            MINUTE,
        )
        .resolve_responses(|_| Err(saml_rs::SamlError::SoapChannelProtection));
    let sp = mount(
        peer(now + MINUTE)?,
        SpSetup::new(Credentials::default().with_signing_credential(key()))
            .artifacts(artifacts)
            .clock(move || now),
    )?;
    let findings = sp.diagnostics(Replicated, Duration::ZERO, Some(now));
    assert!(findings
        .iter()
        .any(|d| d.field == SpSigning && d.kind == Due));
    for field in [
        PendingStore,
        ReplayStore,
        RequestArtifactStore,
        ArtifactReplayStore,
    ] {
        assert!(findings.iter().any(|d| d.field == field
            && d.kind == ProcessLocal
            && d.to_string().contains("shared by all replicas")));
    }
    #[derive(Clone, Default)]
    struct HostCache(std::sync::Arc<std::sync::Mutex<saml_rs::InMemoryReplayCache>>);

    impl saml_rs::ReplayCache for HostCache {
        fn check_and_store(
            &mut self,
            key: saml_rs::ReplayKey,
            end: SystemTime,
        ) -> Result<(), saml_rs::SamlError> {
            self.0.check_and_store(key, end)
        }
    }
    let sp = sp.with_stores(super::adapter::MemoryStore::new(10), HostCache::default());
    let custom = sp.diagnostics(Replicated, Duration::ZERO, Some(now));
    assert!(custom
        .iter()
        .any(|d| d.field == ReplayStore && d.kind == Unknown));
    assert!(!custom
        .iter()
        .any(|d| d.field == ReplayStore && d.kind == ProcessLocal));
    #[cfg(feature = "redis")]
    {
        let redis = super::adapter::RedisStore::new("redis://127.0.0.1:1", "startup", 10)?;
        let sp = sp.with_stores(redis.clone(), redis);
        let fields: Vec<_> = sp
            .diagnostics(Replicated, Duration::ZERO, Some(now))
            .into_iter()
            .filter(|d| d.deadline.is_none())
            .map(|d| d.field)
            .collect();
        assert_eq!(fields, [RequestArtifactStore, ArtifactReplayStore]);
    }
    Ok(())
}
