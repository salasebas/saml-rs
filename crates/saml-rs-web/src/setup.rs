use crate::{LoginOptions, Replay, SpArtifacts};
use saml_rs::{
    InMemoryReplayCache, SamlError, ServiceProvider, SpConfig, StartSso, X509Credential,
};
use std::{
    panic::RefUnwindSafe,
    sync::{Arc, Mutex},
    time::SystemTime,
};

enum Source {
    Registered(Box<SpConfig>),
    Derived(saml_rs::Credentials),
}

type Clock = Arc<dyn Fn() -> SystemTime + RefUnwindSafe + Send + Sync>;

/// Browser settings for a derived or registered SP.
/// Use `SpSetup::from(config)` to keep the entity ID, keys and policies in [SpConfig].
pub struct SpSetup {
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
            options: LoginOptions::default(),
            artifacts: SpArtifacts::default(),
            publisher: None,
            clock: None,
        }
    }
}

impl SpSetup {
    /// Derive the entity ID and callbacks from the mount.
    pub fn new(credentials: saml_rs::Credentials) -> Self {
        Self {
            source: Source::Derived(credentials),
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
            source,
            options,
            artifacts,
            publisher,
            clock,
        } = setup;
        let injected_clock = clock.is_some();
        let config = match source {
            Source::Derived(keys) => artifacts.config(options, base, keys)?,
            Source::Registered(config) => {
                let expected = artifacts.config(options, base, Default::default())?;
                let routes = expected.metadata();
                let published = config.metadata();
                let acs = published.acs_endpoints();
                if routes.slo_endpoints() != published.slo_endpoints()
                    || routes.artifact_resolution_services()
                        != published.artifact_resolution_services()
                    || routes.acs_endpoints().len() != acs.len()
                    || !routes.acs_endpoints().iter().all(|route| {
                        acs.iter().any(|a| {
                            a.binding() == route.binding() && a.location() == route.location()
                        })
                    })
                {
                    return Err(SamlError::Invalid(
                        "SP callbacks do not match the mount".into(),
                    ));
                }
                *config
            }
        };
        let entity = config.entity_id().as_str();
        let custom_entity = (entity != format!("{base}/metadata")).then(|| entity.to_owned());
        let mut sp = artifacts.checked_provider(config)?;
        options.check_acs(
            base,
            &sp.selected_acs(&StartSso::redirect())?,
            artifacts.responses(),
        )?;
        let replay = if let Some(clock) = clock {
            let provider_clock = clock.clone();
            sp = sp.with_clock(move || provider_clock());
            Replay::new(Arc::new(Mutex::new(
                InMemoryReplayCache::with_clock(move || clock()).with_max_entries(limit),
            )))
        } else {
            Replay::memory(limit)
        };
        let signed = publisher
            .as_ref()
            .map(|key| sp.signed_metadata_xml(key))
            .transpose()?;
        Ok(MountedSp {
            injected_clock,
            sp,
            options,
            artifacts,
            signed,
            replay,
            custom_entity,
        })
    }
}

/// Validated settings for the framework's HTTP state.
#[non_exhaustive]
pub struct MountedSp {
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
    /// Extra pending-store scope for an independently registered entity.
    pub custom_entity: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use saml_rs::{AcsEndpoint, AssertionId, ReplayKey};
    use std::time::Duration;

    const BASE: &str = "https://sp.example.org/auth";

    #[test]
    fn callbacks_must_match_the_mount_and_selected_post_consumer() -> Result<(), SamlError> {
        let builder = || ServiceProvider::builder("urn:test:registered");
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
        let mounted = MountedSp::new(BASE, SpSetup::new(Default::default()).clock(move || now), 1)?;
        let key = ReplayKey::Assertion(AssertionId::try_new("_claim")?);
        let end = now + Duration::from_secs(1);
        mounted.replay.cache().check_and_store(key.clone(), end)?;
        assert!(matches!(
            mounted.replay.cache().check_and_store(key, end),
            Err(SamlError::ReplayDetected { .. })
        ));
        Ok(())
    }
}
