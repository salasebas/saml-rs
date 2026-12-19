use saml_rs::{IdpDescriptor, SamlError};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::SystemTime,
};

/// A failed lookup. Return `Ok(None)` for a missing or disabled tenant.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("tenant lookup unavailable")]
pub struct Unavailable;

type Lookup<T> = Result<Option<Arc<T>>, Unavailable>;
type LookupFuture<T> = Pin<Box<dyn Future<Output = Lookup<T>> + Send>>;

/// Resolve a raw request path against trusted application configuration.
/// Never derive trust from a SAML field, return URL or forwarded header.
pub struct TenantResolver<T>(Arc<dyn Fn(String) -> LookupFuture<T> + Send + Sync>);

impl<T> TenantResolver<T> {
    /// Supply an async lookup. A listener can capture its own trusted key.
    pub fn new<F, Fut>(lookup: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Lookup<T>> + Send + 'static,
    {
        Self(Arc::new(move |path| Box::pin(lookup(path))))
    }

    /// Select the prepared connection or routes for this request.
    ///
    /// # Errors
    /// Returns the application's lookup failure.
    pub async fn resolve(&self, path: &str) -> Lookup<T> {
        (self.0)(path.to_owned()).await
    }
}

/// Process-local connections or routes indexed by exact public mount path.
pub struct TenantRegistry<T>(Arc<Mutex<HashMap<String, Arc<T>>>>);

impl<T> Clone for TenantRegistry<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Default for TenantRegistry<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<T> TenantRegistry<T> {
    /// Enable or replace a mount. Requests already dispatched keep their handle.
    ///
    /// # Errors
    /// Returns an error if the registry lock is poisoned.
    pub fn insert(&self, mount: &str, value: Arc<T>) -> Result<Option<Arc<T>>, Unavailable> {
        Ok(self
            .0
            .lock()
            .map_err(|_| Unavailable)?
            .insert(mount.to_owned(), value))
    }

    /// Disable a mount for subsequent requests.
    ///
    /// # Errors
    /// Returns an error if the registry lock is poisoned.
    pub fn remove(&self, mount: &str) -> Lookup<T> {
        Ok(self.0.lock().map_err(|_| Unavailable)?.remove(mount))
    }

    /// Look up an exact trusted key.
    ///
    /// # Errors
    /// Returns an error if the registry lock is poisoned.
    pub fn get(&self, mount: &str) -> Lookup<T> {
        Ok(self.0.lock().map_err(|_| Unavailable)?.get(mount).cloned())
    }

    /// Resolve `/team/saml/login` and `/team/saml/acs` under `/team/saml`.
    pub fn resolver(&self) -> TenantResolver<T>
    where
        T: Send + Sync + 'static,
    {
        let registry = self.clone();
        TenantResolver::new(move |path| {
            std::future::ready(match path.rsplit_once('/') {
                Some((mount, _)) if !mount.is_empty() => registry.get(mount),
                _ => Ok(None),
            })
        })
    }
}

/// One authenticated peer shared by the mounted handlers.
#[derive(Clone)]
pub struct TrustedIdp(Arc<Mutex<(u64, Arc<IdpDescriptor>)>>);

impl TrustedIdp {
    /// Start at revision zero.
    pub fn new(idp: IdpDescriptor) -> Self {
        Self(Arc::new(Mutex::new((0, Arc::new(idp)))))
    }

    /// Keep the current revision but isolate future updates on a new connection.
    pub fn fork(&self) -> Self {
        let snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Self(Arc::new(Mutex::new(snapshot)))
    }

    /// Take a snapshot for one protocol operation.
    pub fn current(&self) -> Arc<IdpDescriptor> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .clone()
    }

    /// Install a newer authenticated snapshot for the same entity.
    ///
    /// # Errors
    /// Rejects an entity change or expired or malformed validity bounds.
    pub fn replace(
        &self,
        revision: u64,
        idp: IdpDescriptor,
        now: SystemTime,
    ) -> Result<bool, SamlError> {
        if idp.entity_id() != self.current().entity_id() {
            return Err(SamlError::Invalid("unexpected IdP entity ID".into()));
        }
        if idp.effective_valid_until()?.is_some_and(|end| now >= end) {
            return Err(SamlError::Invalid("expired IdP metadata".into()));
        }
        let mut current = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if revision <= current.0 {
            return Ok(false);
        }
        *current = (revision, Arc::new(idp));
        Ok(true)
    }
}
