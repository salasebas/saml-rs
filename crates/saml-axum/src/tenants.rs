use std::{
    borrow::Borrow,
    collections::{hash_map::Entry, HashMap},
    future::{ready, Future},
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard},
};

use axum::{extract::Request, http::StatusCode, response::IntoResponse, Extension, Router};
use tower::ServiceExt;

use crate::Error;

/// Dispatch each request to the trusted routes for one tenant.
///
/// Set an [`Extension<K>`](Extension) from a trusted listener or a validated
/// route key. Never select a tenant from an assertion, a forwarded header,
/// or a return URL. Return a clone of the tenant's prepared router, including
/// its account routes, [`Saml::routes`](crate::Saml::routes) and logout routes.
/// A missing key or `Ok(None)` returns 404. Resolver errors return 503.
///
/// Requests already dispatched can finish. When reassigning a key, use a new
/// [connection ID](crate::SamlBuilder::connection) and session namespace.
/// Share that ID across replicas. The default mount URL cannot distinguish
/// successive owners of the same URL.
pub fn tenant_routes<K, F, Fut>(resolve: F) -> Router
where
    K: Clone + Send + Sync + 'static,
    F: Fn(K) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<Router>, Error>> + Send,
{
    Router::new().fallback(
        move |key: Option<Extension<K>>, request: Request| async move {
            let Some(Extension(key)) = key else {
                return StatusCode::NOT_FOUND.into_response();
            };
            match resolve(key).await {
                Ok(Some(routes)) => {
                    let Ok(response) = routes.oneshot(request).await;
                    response
                }
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
        },
    )
}

/// A process-local map of tenant keys to prepared routers.
///
/// Clones and mounted routes see the same changes. Use [`tenant_routes`]
/// directly when your application already has a resolver.
#[derive(Clone)]
pub struct TenantRegistry<K> {
    entries: Arc<Mutex<HashMap<K, Router>>>,
}

impl<K> Default for TenantRegistry<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> TenantRegistry<K> {
    /// Start with no active tenants.
    pub fn new() -> Self {
        Self {
            entries: Arc::default(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<K, Router>>, Error> {
        self.entries.lock().map_err(|_| Error::Unavailable)
    }
}

impl<K: Eq + Hash> TenantRegistry<K> {
    /// Enable a tenant. Return `false` and keep the existing routes if the key is active.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unavailable`] if the registry lock is poisoned.
    pub fn insert(&self, key: K, routes: Router) -> Result<bool, Error> {
        let mut entries = self.lock()?;
        match entries.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(routes);
                Ok(true)
            }
            Entry::Occupied(_) => Ok(false),
        }
    }

    /// Disable a tenant for new requests. Return whether the key was active.
    ///
    /// Requests in progress can finish. Before reusing a key, follow the
    /// [connection and session isolation rules](tenant_routes).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unavailable`] if the registry lock is poisoned.
    pub fn remove<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Result<bool, Error>
    where
        K: Borrow<Q>,
    {
        let removed = self.lock()?.remove(key);
        Ok(removed.is_some())
    }

    /// Look up the trusted [`Extension<K>`](Extension) on each request.
    /// See [`tenant_routes`] for the routing and failure behaviour.
    pub fn routes(&self) -> Router
    where
        K: Clone + Send + Sync + 'static,
    {
        let registry = self.clone();
        tenant_routes(move |key: K| {
            ready(registry.lock().map(|entries| entries.get(&key).cloned()))
        })
    }
}
