use std::{
    collections::{BTreeSet, HashMap},
    error::Error,
    fmt,
    sync::{Arc, Mutex},
    time::SystemTime,
};

/// A failure to save or consume a pending SAML exchange.
///
/// `Display` and `Debug` omit the underlying error. Its [source](Error::source)
/// can contain sensitive data and is for controlled diagnostics only.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The store cannot accept another entry without evicting a live one.
    #[error("pending store is full")]
    Full,
    /// A live entry already uses this key.
    #[error("pending key already exists")]
    Conflict,
    /// The store could not complete the operation.
    #[error("pending store unavailable")]
    Unavailable(#[source] Box<dyn Error + Send + Sync>),
}

impl StoreError {
    pub(crate) fn unavailable(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Unavailable(source.into())
    }
}

impl fmt::Debug for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Shared storage for short-lived, single-use SAML exchanges.
///
/// Protect keys and values against disclosure and modification. Every process
/// that handles a callback must share the same store. An entry expires when
/// `now >= expires_at`.
#[async_trait::async_trait]
pub trait PendingStore: Send + Sync {
    /// Atomically save the value only if the key has no live entry.
    ///
    /// # Errors
    ///
    /// Return [`StoreError::Conflict`] for a live duplicate and [`StoreError::Full`]
    /// at capacity. Preserve live entries in both cases. Return
    /// [`StoreError::Unavailable`] if the deadline has passed or the write fails.
    async fn insert(
        &self,
        key: &str,
        value: Vec<u8>,
        now: SystemTime,
        expires_at: SystemTime,
    ) -> Result<(), StoreError>;

    /// Atomically remove a value and return it to at most one caller.
    ///
    /// Return `None` for a missing or expired entry.
    ///
    /// # Errors
    ///
    /// Return [`StoreError::Unavailable`] if the store cannot confirm consumption.
    async fn take(&self, key: &str, now: SystemTime) -> Result<Option<Vec<u8>>, StoreError>;
}

/// A bounded pending store for one process. Clones share all entries.
///
/// A restart loses outstanding exchanges. Inserts reclaim expired entries.
/// No background task runs while the store is idle.
#[derive(Clone)]
pub struct MemoryStore {
    capacity: usize,
    entries: Arc<Mutex<Entries>>,
}

#[derive(Default)]
struct Entries {
    values: HashMap<Arc<str>, Entry>,
    expirations: BTreeSet<(SystemTime, Arc<str>)>,
}

struct Entry {
    expires_at: SystemTime,
    value: Vec<u8>,
}

impl MemoryStore {
    /// Allow up to `capacity` live entries. Zero refuses all inserts.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Arc::default(),
        }
    }
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl PendingStore for MemoryStore {
    async fn insert(
        &self,
        key: &str,
        value: Vec<u8>,
        now: SystemTime,
        expires_at: SystemTime,
    ) -> Result<(), StoreError> {
        if expires_at <= now {
            return Err(StoreError::unavailable("pending deadline has passed"));
        }
        let mut entries = self.entries.lock().map_err(|_| poisoned())?;
        while entries
            .expirations
            .first()
            .is_some_and(|(at, _)| *at <= now)
        {
            if let Some((_, expired)) = entries.expirations.pop_first() {
                entries.values.remove(&expired);
            }
        }
        if entries.values.contains_key(key) {
            return Err(StoreError::Conflict);
        }
        if entries.values.len() >= self.capacity {
            return Err(StoreError::Full);
        }
        let key: Arc<str> = key.into();
        entries.expirations.insert((expires_at, Arc::clone(&key)));
        entries.values.insert(key, Entry { expires_at, value });
        Ok(())
    }

    async fn take(&self, key: &str, now: SystemTime) -> Result<Option<Vec<u8>>, StoreError> {
        let mut entries = self.entries.lock().map_err(|_| poisoned())?;
        let Some((key, entry)) = entries.values.remove_entry(key) else {
            return Ok(None);
        };
        entries.expirations.remove(&(entry.expires_at, key));
        Ok((now < entry.expires_at).then_some(entry.value))
    }
}

fn poisoned() -> StoreError {
    StoreError::unavailable("pending store lock is poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn Error>>;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[tokio::test]
    async fn full_store_preserves_the_original_until_one_clone_takes_it() -> TestResult {
        let first = MemoryStore::new(1);
        let second = first.clone();
        first.insert("a", vec![1], at(0), at(10)).await?;
        assert!(matches!(
            second.insert("a", vec![2], at(1), at(5)).await,
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            second.insert("b", vec![3], at(1), at(10)).await,
            Err(StoreError::Full)
        ));
        assert_eq!(second.take("a", at(9)).await?, Some(vec![1]));
        assert_eq!(first.take("a", at(9)).await?, None);
        second.insert("a", vec![4], at(9), at(20)).await?;
        assert!(matches!(
            first.insert("b", vec![5], at(10), at(20)).await,
            Err(StoreError::Full)
        ));
        assert_eq!(first.take("a", at(10)).await?, Some(vec![4]));
        Ok(())
    }

    #[tokio::test]
    async fn deadline_excludes_the_value_and_releases_capacity() -> TestResult {
        let store = MemoryStore::new(2);
        store.insert("long", vec![1], at(0), at(30)).await?;
        store.insert("short", vec![2], at(0), at(10)).await?;
        store.insert("new", vec![3], at(10), at(20)).await?;
        assert_eq!(store.take("short", at(10)).await?, None);
        assert_eq!(store.take("new", at(20)).await?, None);
        assert_eq!(store.take("long", at(20)).await?, Some(vec![1]));
        assert!(matches!(
            store.insert("late", vec![4], at(30), at(30)).await,
            Err(StoreError::Unavailable(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn diagnostics_omit_the_key_value_and_source() -> TestResult {
        let store = MemoryStore::new(1);
        store
            .insert("private-key", vec![121, 122], at(0), at(1))
            .await?;
        let debug = format!("{store:?}");
        assert!(!debug.contains("private-key"));
        assert!(!debug.contains("121"));
        let error = StoreError::unavailable("private source");
        assert!(!format!("{error:?} {error}").contains("private source"));
        assert_eq!(
            error.source().ok_or("missing cause")?.to_string(),
            "private source"
        );
        Ok(())
    }
}
