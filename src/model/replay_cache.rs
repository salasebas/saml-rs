use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use super::{ReplayCache, ReplayKey};
use crate::entity::system_time;
use crate::error::SamlError;

/// In-memory replay protection for a single process.
///
/// Each call drops expired entries before checking the key and the optional
/// entry limit. Live keys are never evicted. Entries expire at `expires_at`,
/// including equality. There is no background cleanup while the cache is idle.
///
/// Share one cache across the request handlers of one peer connection, and
/// give each peer its own, because a full cache refuses every message that
/// uses it. State is lost on restart;
/// multiple processes or protection across restarts require shared durable
/// storage implementing [`ReplayCache`]. Use the same time source as your
/// [`super::SamlValidationContext`].
///
/// `Debug` reports the stored entry count and capacity without identifiers.
/// Formatting does not read the caller's clock.
///
/// # Examples
///
/// An `Arc<Mutex<InMemoryReplayCache>>` implements [`ReplayCache`], locking only
/// during each check and store. A poisoned lock fails closed with
/// [`SamlError::ReplayCacheUnavailable`]; it does not reset the cache.
///
/// ```
/// use std::{sync::{Arc, Mutex}, time::SystemTime};
/// use saml_rs::{InMemoryReplayCache, ReplayPolicy, SamlValidationContext};
///
/// let mut cache = Arc::new(Mutex::new(
///     InMemoryReplayCache::new().with_max_entries(10_000),
/// ));
/// let validation = SamlValidationContext::new(
///     SystemTime::now(), ReplayPolicy::RequireCache(&mut cache),
/// );
/// # let _ = validation;
/// ```
pub struct InMemoryReplayCache {
    entries: HashSet<ReplayKey>,
    expirations: BTreeMap<SystemTime, Vec<ReplayKey>>,
    max_entries: Option<usize>,
    clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
}

impl fmt::Debug for InMemoryReplayCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryReplayCache")
            .field("stored_entries", &self.entries.len())
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl InMemoryReplayCache {
    /// Create an empty cache using [`SystemTime::now`] with no entry limit.
    pub fn new() -> Self {
        Self::with_clock(system_time)
    }

    /// Create an empty cache with a caller-controlled time source and no limit.
    ///
    /// The clock is read once per check. It must agree with the time source
    /// used for validation, or entries could expire before messages stop being
    /// accepted. A closure can read a shared test clock without sleeps.
    pub fn with_clock(clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        Self {
            entries: HashSet::new(),
            expirations: BTreeMap::new(),
            max_entries: None,
            clock: Box::new(clock),
        }
    }

    /// Limit the number of live entries. Zero refuses every new live key.
    ///
    /// A full cache returns [`SamlError::ReplayCacheUnavailable`] instead of
    /// evicting a live key. Duplicate keys still return [`SamlError::ReplayDetected`].
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = Some(max_entries);
        self
    }
}

impl Default for InMemoryReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache for InMemoryReplayCache {
    /// Reject a live duplicate, otherwise store the key until `expires_at`.
    ///
    /// A new key whose deadline has already passed is not stored.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::ReplayDetected`] for a live duplicate, even if the
    /// supplied deadline has passed. Returns
    /// [`SamlError::ReplayCacheUnavailable`] when a new assertion key's
    /// deadline has passed by the cache clock, or when the entry limit
    /// prevents storage. Neither error removes a live key or changes its
    /// deadline.
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
        self.store_at((key, expires_at), Vec::new(), (self.clock)())
    }

    fn check_and_store_sso(
        &mut self,
        response: (ReplayKey, SystemTime),
        assertions: Vec<(ReplayKey, SystemTime)>,
    ) -> Result<(), SamlError> {
        self.store_at(response, assertions, (self.clock)())
    }

    fn check_and_store_live(
        &mut self,
        key: ReplayKey,
        expires_at: SystemTime,
    ) -> Result<(), SamlError> {
        let now = (self.clock)();
        if expires_at <= now {
            return Err(SamlError::replay_expired());
        }
        self.store_at((key, expires_at), Vec::new(), now)
    }
}

impl InMemoryReplayCache {
    fn store_at(
        &mut self,
        first: (ReplayKey, SystemTime),
        rest: Vec<(ReplayKey, SystemTime)>,
        now: SystemTime,
    ) -> Result<(), SamlError> {
        while let Some(entry) = self.expirations.first_entry() {
            if *entry.key() > now {
                break;
            }
            for expired in entry.remove() {
                self.entries.remove(&expired);
            }
        }
        let mut pending = HashSet::new();
        let mut live = 0;
        for (key, expires_at) in std::iter::once(&first).chain(&rest) {
            let mut duplicate_in_batch = || {
                if rest.len() > 1 {
                    !pending.insert(key)
                } else {
                    live == 1 && key == &first.0
                }
            };
            if self.entries.contains(key) || (*expires_at > now && duplicate_in_batch()) {
                return Err(SamlError::ReplayDetected { key: key.clone() });
            }
            if *expires_at <= now && matches!(key, ReplayKey::Assertion(_)) {
                return Err(SamlError::replay_cache_unavailable(
                    InMemoryReplayCacheError::Expired,
                ));
            }
            live += usize::from(*expires_at > now);
        }
        if let Some(max_entries) = self
            .max_entries
            .filter(|limit| live > limit.saturating_sub(self.entries.len()))
        {
            return Err(SamlError::replay_cache_unavailable(
                InMemoryReplayCacheError::Full { max_entries },
            ));
        }
        for (key, expires_at) in std::iter::once(first).chain(rest) {
            if expires_at > now {
                self.entries.insert(key.clone());
                self.expirations.entry(expires_at).or_default().push(key);
            }
        }

        Ok(())
    }
}

impl ReplayCache for &Mutex<InMemoryReplayCache> {
    /// Check and store with the lock held only for this call.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::ReplayCacheUnavailable`] if the mutex is poisoned,
    /// or the error [`InMemoryReplayCache`] returns for the key.
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
        self.lock()
            .map_err(|_| poisoned())?
            .check_and_store(key, expires_at)
    }

    fn check_and_store_sso(
        &mut self,
        response: (ReplayKey, SystemTime),
        assertions: Vec<(ReplayKey, SystemTime)>,
    ) -> Result<(), SamlError> {
        self.lock()
            .map_err(|_| poisoned())?
            .check_and_store_sso(response, assertions)
    }

    fn check_and_store_live(
        &mut self,
        key: ReplayKey,
        expires_at: SystemTime,
    ) -> Result<(), SamlError> {
        self.lock()
            .map_err(|_| poisoned())?
            .check_and_store_live(key, expires_at)
    }
}

fn poisoned() -> SamlError {
    SamlError::replay_cache_unavailable(InMemoryReplayCacheError::Poisoned)
}

#[derive(Debug, thiserror::Error)]
enum InMemoryReplayCacheError {
    #[error("in-memory replay cache holds its maximum of {max_entries} entries")]
    Full { max_entries: usize },
    #[error("assertion replay deadline passed before the in-memory cache stored the key")]
    Expired,
    #[error("in-memory replay cache lock is poisoned")]
    Poisoned,
}

impl ReplayCache for Arc<Mutex<InMemoryReplayCache>> {
    /// Check and store with the lock held only for this call.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::ReplayCacheUnavailable`] if the mutex is poisoned,
    /// or the error [`InMemoryReplayCache`] returns for the key.
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
        self.as_ref().check_and_store(key, expires_at)
    }

    fn check_and_store_sso(
        &mut self,
        response: (ReplayKey, SystemTime),
        assertions: Vec<(ReplayKey, SystemTime)>,
    ) -> Result<(), SamlError> {
        self.as_ref().check_and_store_sso(response, assertions)
    }

    fn check_and_store_live(
        &mut self,
        key: ReplayKey,
        expires_at: SystemTime,
    ) -> Result<(), SamlError> {
        self.as_ref().check_and_store_live(key, expires_at)
    }
}
