use crate::TenantResolver;
use tower_service::Service;
use warp::{
    filters::BoxedFilter,
    http::{Request, StatusCode},
    reply::Response,
    Reply,
};

/// Dispatch the original HTTP request to a tenant's complete Warp filter.
/// Include account and logout routes in that filter. Resolve before reading
/// the body so a failed lookup cannot fall through to another handler.
pub async fn tenant_routes<B>(
    resolver: &TenantResolver<BoxedFilter<(Response,)>>,
    request: Request<B>,
) -> Response
where
    B: http_body::Body + Send + Sync + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match resolver.resolve(request.uri().path()).await {
        Ok(Some(routes)) => {
            let Ok(response) = warp::service((*routes).clone()).call(request).await;
            response
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
