use crate::{execution::Limits, Execution};
use crate::{LoginOptions, Replay, SpArtifacts, ARTIFACT_REPLAY_LIMIT};
use saml_rs::{SamlError, ServiceProvider, SpConfig, StartSso, X509Credential};
use std::{
    panic::RefUnwindSafe,
    sync::Arc,
    time::{Duration, SystemTime},
};

enum Source {
    Registered(Box<SpConfig>),
    Derived(saml_rs::Credentials),
}

/// The time source of a mounted SP.
pub type Clock = Arc<dyn Fn() -> SystemTime + RefUnwindSafe + Send + Sync>;

/// Browser settings for a derived or registered SP.
/// Use `SpSetup::from(config)` to keep the entity ID, keys and policies in [SpConfig].
pub struct SpSetup {
    limits: Limits,
    source: Source,
    options: LoginOptions,
    artifacts: SpArtifacts,
    publisher: Option<X509Credential>,
    clock: Option<Clock>,
}

impl From<SpConfig> for SpSetup {
    fn from(config: SpConfig) -> Self {
        Self {
            source: Source::Registered(Box::new(config)),
            limits: Limits::default(),
            options: LoginOptions::default(),
            artifacts: SpArtifacts::default(),
            publisher: None,
            clock: None,
        }
    }
}

impl SpSetup {
    /// Set the maximum number of concurrent SAML jobs per connection.
    /// Callbacks that resolve an artifact have the same number of separate slots.
    /// By default the host controls concurrency.
    #[must_use]
    pub fn concurrency(mut self, limit: usize) -> Self {
        self.limits.concurrency = Some(limit);
        self
    }

    /// Set the time allowed for a browser to return, in positive whole seconds.
    /// The default is five minutes.
    #[must_use]
    pub fn pending_lifetime(mut self, lifetime: Duration) -> Self {
        self.limits.pending = lifetime;
        self
    }

    /// Set the retention period for artifact and logout response claims. Default one hour.
    /// Choose a duration longer than the IdP's artifact lifetime. A shorter
    /// one lets a full artifact cache accept logins again sooner.
    #[must_use]
    pub fn replay_retention(mut self, retention: Duration) -> Self {
        self.limits.retention = retention;
        self
    }

    /// Set the tolerance for received SAML timestamps. Default five minutes.
    #[must_use]
    pub fn clock_skew(mut self, skew: saml_rs::ClockSkew) -> Self {
        self.limits.skew = skew;
        self
    }

    /// Derive the entity ID and callbacks from the mount.
    pub fn new(credentials: saml_rs::Credentials) -> Self {
        Self {
            source: Source::Derived(credentials),
            limits: Limits::default(),
            options: LoginOptions::default(),
            artifacts: SpArtifacts::default(),
            publisher: None,
            clock: None,
        }
    }

    /// Set the browser callbacks registered in the configuration.
    #[must_use]
    pub fn login_options(mut self, options: LoginOptions) -> Self {
        self.options = options;
        self
    }

    /// Set the stores and transport for the registered artifact services.
    #[must_use]
    pub fn artifacts(mut self, artifacts: SpArtifacts) -> Self {
        self.artifacts = artifacts;
        self
    }

    /// Set the publisher that signs the served metadata once at startup.
    #[must_use]
    pub fn sign_metadata(mut self, publisher: X509Credential) -> Self {
        self.publisher = Some(publisher);
        self
    }

    /// Set the time source for the provider, pending attempts and local replay cache.
    /// Give application-supplied replay caches the same clock.
    #[must_use]
    pub fn clock(
        mut self,
        clock: impl Fn() -> SystemTime + RefUnwindSafe + Send + Sync + 'static,
    ) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }
}

impl MountedSp {
    /// Validate the mounted callbacks and prepare the adapter's state.
    ///
    /// # Errors
    /// Rejects conflicting callbacks, invalid artifact settings and signing failures.
    pub fn new(base: &str, setup: SpSetup, limit: usize) -> Result<Self, SamlError> {
        let SpSetup {
            limits,
            source,
            options,
            mut artifacts,
            publisher,
            clock,
        } = setup;
        artifacts.retention = Some(limits.retention);
        let injected_clock = clock.is_some();
        let config = match source {
            Source::Derived(keys) => artifacts.config(options, base, keys)?,
            Source::Registered(config) => {
                if !artifacts.callbacks(options, base)?.matches(&config) {
                    return Err(SamlError::Invalid(
                        "SP callbacks do not match the mount".into(),
                    ));
                }
                *config
            }
        };
        let entity = config.entity_id().as_str();
        let custom_entity = (entity != format!("{base}/metadata")).then(|| entity.to_owned());
        let mut diagnostics = crate::SpDiagnostics::new(
            config.credentials(),
            publisher.as_ref(),
            artifacts.request_store_scope(),
        );
        diagnostics.set_artifact_replay(artifacts.replay_scope());
        let mut sp = artifacts.checked_provider(config)?;
        options.check_acs(
            base,
            &sp.selected_acs(&StartSso::redirect())?,
            artifacts.responses(),
        )?;
        let replay = Replay::local(limit, clock.clone());
        let artifact_replay = artifacts
            .replay
            .clone()
            .unwrap_or_else(|| Replay::local(ARTIFACT_REPLAY_LIMIT, clock.clone()));
        if let Some(clock) = clock {
            sp = sp.with_clock(move || clock());
        }
        let execution = Execution::new(limits, sp.now())?;
        let signed = publisher
            .as_ref()
            .map(|key| sp.signed_metadata_xml(key))
            .transpose()?;
        Ok(MountedSp {
            execution,
            diagnostics,
            injected_clock,
            sp,
            options,
            artifacts,
            signed,
            replay,
            artifact_replay,
            custom_entity,
        })
    }
}

/// Validated settings for the framework's HTTP state.
#[non_exhaustive]
pub struct MountedSp {
    /// Admission and timing for this connection.
    pub execution: Execution,
    /// Certificate and storage inputs for startup checks.
    pub diagnostics: crate::SpDiagnostics,
    /// Whether local expiry should follow the host clock.
    pub injected_clock: bool,
    /// Configured provider.
    pub sp: ServiceProvider,
    /// Enabled browser callbacks.
    pub options: LoginOptions,
    /// Artifact transport and storage.
    pub artifacts: SpArtifacts,
    /// Cached metadata when the publisher signed it.
    pub signed: Option<String>,
    /// Local replay claims.
    pub replay: Replay,
    /// Claims of received artifacts, which the issuer has not confirmed yet.
    pub artifact_replay: Replay,
    /// Extra pending-store scope for an independently registered entity.
    pub custom_entity: Option<String>,
}

#[cfg(test)]
#[path = "../../../tests/common/policies_without_crypto.rs"]
mod policies_without_crypto;

#[cfg(test)]
mod tests {
    use super::*;
    use saml_rs::{AcsEndpoint, AssertionId, InMemoryReplayCache, ReplayKey};
    use std::{sync::Mutex, time::Duration};

    const BASE: &str = "https://sp.example.org/auth";

    #[test]
    fn execution_limits_are_validated_before_mounting() -> Result<(), SamlError> {
        let config = builder()
            .acs_post(format!("{BASE}/acs"))
            .slo_redirect(format!("{BASE}/slo"))
            .build_config()?;
        let setup = || SpSetup::from(config.clone());
        for invalid in [
            setup().concurrency(0),
            setup().concurrency(usize::MAX),
            setup().pending_lifetime(Duration::ZERO),
            setup().pending_lifetime(Duration::from_millis(1500)),
            setup().pending_lifetime(Duration::MAX),
            setup().replay_retention(Duration::ZERO),
            setup().replay_retention(Duration::MAX),
        ] {
            assert!(matches!(
                MountedSp::new(BASE, invalid, 1),
                Err(SamlError::Invalid(_))
            ));
        }
        let execution = MountedSp::new(
            BASE,
            setup()
                .concurrency(1)
                .clock_skew(saml_rs::ClockSkew::strict())
                .pending_lifetime(Duration::from_secs(20))
                .replay_retention(Duration::from_secs(60)),
            1,
        )?
        .execution;
        let permit = execution
            .try_acquire()
            .ok_or_else(|| SamlError::Invalid("first job refused".into()))?;
        assert!(execution.clone().try_acquire().is_none());
        assert!(execution.fork().try_acquire().is_some());
        drop(permit);
        assert!(execution.try_acquire().is_some());
        Ok(())
    }

    fn builder() -> saml_rs::ServiceProviderBuilder {
        ServiceProvider::builder("urn:test:registered")
            .validation(policies_without_crypto::sp_validation_without_crypto())
    }

    #[test]
    fn callbacks_must_match_the_mount_and_selected_post_consumer() -> Result<(), SamlError> {
        let primary = format!("{BASE}/acs");
        let logout = format!("{BASE}/slo");
        for config in [
            builder()
                .acs_post("https://other.example.org/auth/acs")
                .slo_redirect(&logout)
                .build_config()?,
            builder()
                .acs_post(&primary)
                .slo_redirect("https://sp.example.org/other/slo")
                .build_config()?,
            builder()
                .acs_post(&primary)
                .slo_redirect(&logout)
                .acs_endpoint(AcsEndpoint::simple_sign(format!("{BASE}/simple-sign"))?)
                .build_config()?,
        ] {
            assert!(matches!(
                MountedSp::new(BASE, SpSetup::from(config), 1),
                Err(SamlError::Invalid(_))
            ));
        }
        let config = builder()
            .acs_post(&primary)
            .slo_redirect(&logout)
            .acs_endpoint(AcsEndpoint::post(format!("{BASE}/unsolicited"))?.with_default())
            .build_config()?;
        assert!(matches!(
            MountedSp::new(
                BASE,
                SpSetup::from(config)
                    .login_options(LoginOptions::default().allow_unsolicited_login()),
                1
            ),
            Err(SamlError::Invalid(_))
        ));
        Ok(())
    }

    #[test]
    fn local_replay_retains_live_claims_on_the_host_clock() -> Result<(), SamlError> {
        let now = SystemTime::UNIX_EPOCH;
        let config = builder()
            .acs_post(format!("{BASE}/acs"))
            .slo_redirect(format!("{BASE}/slo"))
            .build_config()?;
        let mounted = MountedSp::new(BASE, SpSetup::from(config).clock(move || now), 1)?;
        let key = ReplayKey::Assertion(AssertionId::try_new("_claim")?);
        let end = now + Duration::from_secs(1);
        mounted.replay.cache().check_and_store(key.clone(), end)?;
        assert!(matches!(
            mounted.replay.cache().check_and_store(key, end),
            Err(SamlError::ReplayDetected { .. })
        ));
        Ok(())
    }

    #[test]
    fn the_default_artifact_cache_takes_no_entry_from_the_login_cache() -> Result<(), SamlError> {
        let now = SystemTime::UNIX_EPOCH;
        let config = builder()
            .acs_post(format!("{BASE}/acs"))
            .slo_redirect(format!("{BASE}/slo"))
            .build_config()?;
        let mounted = MountedSp::new(BASE, SpSetup::from(config).clock(move || now), 1)?;
        let key = |id| AssertionId::try_new(id).map(ReplayKey::Assertion);
        let end = now + Duration::from_secs(1);
        let mut artifacts = mounted.artifact_replay.cache();
        artifacts.check_and_store(key("_artifact")?, end)?;
        let mut logins = mounted.replay.cache();
        logins.check_and_store(key("_login")?, end)?;
        assert!(matches!(
            logins.check_and_store(key("_second_login")?, end),
            Err(SamlError::ReplayCacheUnavailable { .. })
        ));
        Ok(())
    }

    #[test]
    fn a_remount_keeps_the_supplied_artifact_cache() -> Result<(), SamlError> {
        let now = SystemTime::UNIX_EPOCH;
        let config = builder()
            .acs_post(format!("{BASE}/acs"))
            .slo_redirect(format!("{BASE}/slo"))
            .build_config()?;
        let mount = |artifacts| {
            let setup = SpSetup::from(config.clone()).artifacts(artifacts);
            MountedSp::new(BASE, setup.clock(move || now), 1)
        };
        let supplied = InMemoryReplayCache::with_clock(move || now);
        let first = mount(SpArtifacts::default().replay_cache(Arc::new(Mutex::new(supplied))))?;
        let second = mount(first.artifacts.clone())?;
        let key = ReplayKey::Assertion(AssertionId::try_new("_artifact")?);
        let end = now + Duration::from_secs(1);
        first
            .artifact_replay
            .cache()
            .check_and_store(key.clone(), end)?;
        assert!(matches!(
            second.artifact_replay.cache().check_and_store(key, end),
            Err(SamlError::ReplayDetected { .. })
        ));
        Ok(())
    }
}
