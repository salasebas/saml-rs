use crate::{Clock, PendingStore, StoreError};
use saml_rs::{InMemoryReplayCache, ReplayCache};
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

/// Clones a handle to the same replay cache for each blocking operation.
#[derive(Clone)]
pub struct Replay(Arc<dyn Fn() -> Box<dyn ReplayCache + Send> + Send + Sync>);

impl Replay {
    /// Clones of the cache must share claims.
    pub fn new(cache: impl ReplayCache + Clone + Send + Sync + 'static) -> Self {
        Self(Arc::new(move || Box::new(cache.clone())))
    }

    /// Bound the number of live claims in this process.
    pub fn memory(limit: usize) -> Self {
        Self::local(limit, None)
    }

    /// Bound the number of live claims in this process and expire them by `clock`.
    pub fn local(limit: usize, clock: Option<Clock>) -> Self {
        let cache = match clock {
            Some(clock) => InMemoryReplayCache::with_clock(move || clock()),
            None => InMemoryReplayCache::new(),
        };
        Self::new(Arc::new(Mutex::new(cache.with_max_entries(limit))))
    }

    /// Get a handle for one verification.
    pub fn cache(&self) -> Box<dyn ReplayCache + Send> {
        (self.0)()
    }
}

/// The request snapshot, local path and optional private operation ID.
/// Keep writing the original pair for logins without a context.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct LoginAttempt<T>(
    pub T,
    pub String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub Option<String>,
);

/// A host may attach up to 1024 bytes to a pending login.
pub fn valid_context_id(id: &str) -> bool {
    (1..=1024).contains(&id.len())
}

/// Pending attempts scoped to one adapter, SP mount, peer and callback.
#[derive(Clone)]
pub struct Attempts {
    scope: Sha256,
    lifetime: Duration,
    connection: Option<String>,
    store: Arc<dyn PendingStore>,
}

impl Attempts {
    /// Scope a store to one callback.
    pub fn new(
        adapter: &str,
        base: &str,
        peer: &str,
        callback: &str,
        store: Arc<dyn PendingStore>,
    ) -> Self {
        let mut scope = Sha256::new();
        for part in [adapter, base, peer, callback] {
            scope.update((part.len() as u64).to_be_bytes());
            scope.update(part.as_bytes());
        }
        Self {
            scope,
            lifetime: crate::execution::PENDING,
            store,
            connection: None,
        }
    }

    /// Set the lifetime for newly stored attempts.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Use the same lifetime for the browser cookie.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// Separate registered entities that share a mount. Preserve derived keys.
    #[must_use]
    pub fn for_entity(mut self, entity: Option<&str>) -> Self {
        if let Some(entity) = entity {
            self.scope.update(b"registered SP");
            self.scope.update((entity.len() as u64).to_be_bytes());
            self.scope.update(entity.as_bytes());
        }
        self
    }

    /// Replace local storage before mounting the adapter.
    pub fn use_store(&mut self, store: Arc<dyn PendingStore>) {
        self.store = store;
    }

    /// Distinguish successive owners of the same mount and peer.
    pub fn set_connection(&mut self, connection: &str) {
        self.connection = Some(connection.to_owned());
    }

    fn key(&self, relay: &str, secret: &str) -> String {
        let mut hash = self.scope.clone();
        for part in self
            .connection
            .as_deref()
            .into_iter()
            .chain([relay, secret])
        {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        crate::hex(&hash.finalize())
    }

    /// Save a snapshot before sending the browser to the peer.
    pub async fn save(
        &self,
        now: SystemTime,
        relay: &str,
        secret: &str,
        value: &impl serde::Serialize,
    ) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(value).map_err(StoreError::unavailable)?;
        self.store
            .insert(
                &self.key(relay, secret),
                bytes,
                now,
                now.checked_add(self.lifetime)
                    .ok_or_else(|| StoreError::unavailable("pending deadline overflow"))?,
            )
            .await
    }

    /// Consume the matching snapshot at most once.
    pub async fn take<T: serde::de::DeserializeOwned>(
        &self,
        now: SystemTime,
        relay: &str,
        secret: &str,
    ) -> Result<Option<T>, StoreError> {
        self.store
            .take(&self.key(relay, secret), now)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(StoreError::unavailable))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryStore;

    #[test]
    fn context_free_logins_keep_the_original_pair() -> serde_json::Result<()> {
        let pair = br#"["snapshot","/orders"]"#;
        let attempt: LoginAttempt<String> = serde_json::from_slice(pair)?;
        assert_eq!(attempt.2, None);
        assert_eq!(serde_json::to_vec(&attempt)?, pair);
        Ok(())
    }

    #[test]
    fn context_limit_counts_bytes() {
        assert!(!valid_context_id(""));
        assert!(valid_context_id(&"é".repeat(512)));
        assert!(!valid_context_id(&"é".repeat(513)));
    }

    #[tokio::test]
    async fn only_the_original_callback_can_consume_a_live_attempt() -> Result<(), StoreError> {
        let store = Arc::new(MemoryStore::new(1));
        let attempts = |adapter, base, peer, callback| {
            Attempts::new(adapter, base, peer, callback, store.clone())
        };
        let original = attempts("warp", "/a", "idp", "acs");
        let now = SystemTime::UNIX_EPOCH;
        original.save(now, "relay", "secret", &1).await?;
        for other in [
            attempts("warp", "/a", "idp", "acs").for_entity(Some("urn:registered")),
            attempts("actix", "/a", "idp", "acs"),
            attempts("warp", "/b", "idp", "acs"),
            attempts("warp", "/a", "other", "acs"),
            attempts("warp", "/a", "idp", "slo"),
        ] {
            assert_eq!(other.take::<u8>(now, "relay", "secret").await?, None);
        }
        assert_eq!(original.take::<u8>(now, "relay", "wrong").await?, None);
        assert_eq!(original.take::<u8>(now, "wrong", "secret").await?, None);
        assert_eq!(
            original
                .take::<u8>(now + Duration::from_secs(299), "relay", "secret")
                .await?,
            Some(1)
        );
        Ok(())
    }

    #[tokio::test]
    async fn attempts_expire_at_five_minutes() -> Result<(), StoreError> {
        let now = SystemTime::UNIX_EPOCH;
        let attempts = Attempts::new("rocket", "/a", "idp", "acs", Arc::new(MemoryStore::new(1)));
        attempts.save(now, "relay", "secret", &1).await?;
        assert_eq!(
            attempts
                .take::<u8>(now + Duration::from_secs(300), "relay", "secret")
                .await?,
            None
        );
        Ok(())
    }
}
