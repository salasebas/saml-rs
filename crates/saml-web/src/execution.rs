use saml_rs::{
    ClockSkew, EndpointUrl, ReplayCache, SamlError, SamlValidationContext, ServiceProvider,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const PENDING: Duration = Duration::from_secs(300);
pub(crate) const RETENTION: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub concurrency: Option<usize>,
    pub pending: Duration,
    pub retention: Duration,
    pub skew: ClockSkew,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            concurrency: None,
            pending: PENDING,
            retention: RETENTION,
            skew: ClockSkew::five_minutes(),
        }
    }
}

/// One connection's admission and validation policy. Clones share the same slots.
#[derive(Clone, Default)]
pub struct Execution {
    limits: Limits,
    slots: Option<Arc<Semaphore>>,
    artifact_slots: Option<Arc<Semaphore>>,
}

/// Hold this guard inside the blocking job until it finishes.
#[must_use]
pub struct Permit {
    _slot: Option<OwnedSemaphorePermit>,
}

impl Execution {
    pub(crate) fn new(limits: Limits, now: SystemTime) -> Result<Self, SamlError> {
        if limits
            .concurrency
            .is_some_and(|n| !(1..=Semaphore::MAX_PERMITS).contains(&n))
        {
            return Err(SamlError::Invalid("invalid SAML concurrency limit".into()));
        }
        if limits.pending.is_zero()
            || limits.pending.subsec_nanos() != 0
            || limits.pending.as_secs() > i64::MAX as u64
            || now.checked_add(limits.pending).is_none()
        {
            return Err(SamlError::Invalid(
                "expected a positive pending lifetime in whole seconds".into(),
            ));
        }
        if limits.retention.is_zero() || now.checked_add(limits.retention).is_none() {
            return Err(SamlError::Invalid("invalid replay retention".into()));
        }
        Ok(Self {
            limits,
            slots: None,
            artifact_slots: None,
        }
        .fork())
    }

    /// Start a separate budget for a new connection with the same settings.
    pub fn fork(&self) -> Self {
        let slots = || self.limits.concurrency.map(|n| Arc::new(Semaphore::new(n)));
        Self {
            limits: self.limits,
            slots: slots(),
            artifact_slots: slots(),
        }
    }

    /// Return immediately with no permit when the connection is busy.
    pub fn try_acquire(&self) -> Option<Permit> {
        Self::admit(&self.slots)
    }

    /// Admit a callback that waits for the peer to resolve an artifact.
    /// These callbacks have as many slots as all other jobs together, and
    /// cannot take a slot from a login by another binding.
    pub fn try_acquire_artifact(&self) -> Option<Permit> {
        Self::admit(&self.artifact_slots)
    }

    fn admit(slots: &Option<Arc<Semaphore>>) -> Option<Permit> {
        let slot = slots
            .as_ref()
            .map(|s| s.clone().try_acquire_owned())
            .transpose()
            .ok()?;
        Some(Permit { _slot: slot })
    }

    /// Lifetime for both pending stores and browser cookies.
    pub fn pending_lifetime(&self) -> Duration {
        self.limits.pending
    }

    /// Apply the connection's timing policy to this callback.
    pub fn validation<'a>(
        &self,
        sp: &ServiceProvider,
        cache: &'a mut dyn ReplayCache,
        endpoint: EndpointUrl,
    ) -> SamlValidationContext<'a> {
        sp.validation_with_cache(cache)
            .with_clock_skew(self.limits.skew)
            .with_recipient_endpoint(endpoint)
            .with_replay_retention(self.limits.retention)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{artifact_query, LoginInput};
    use saml_rs::{Inbound, SsoResponse};

    #[test]
    fn artifact_callbacks_take_no_slot_from_other_logins() -> Result<(), Box<dyn std::error::Error>>
    {
        let limits = Limits {
            concurrency: Some(1),
            ..Limits::default()
        };
        let execution = Execution::new(limits, SystemTime::UNIX_EPOCH)?;
        let artifact = LoginInput::Artifact(artifact_query(
            "SAMLart=AAQAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJyg=",
        )?);
        let message = LoginInput::Message(Inbound::<SsoResponse>::post(Vec::new()));

        let waiting = artifact.admit(&execution).ok_or("expected a slot")?;
        assert!(artifact.admit(&execution).is_none());
        let _login = message.admit(&execution).ok_or("expected a slot")?;
        assert!(message.admit(&execution).is_none());
        drop(waiting);
        assert!(artifact.admit(&execution).is_some());
        Ok(())
    }
}
