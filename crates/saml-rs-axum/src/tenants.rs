use std::future::Future;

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
