use crate::{Result, TenantResolver};
use rocket::{
    http::Status,
    request::{FromRequest, Outcome},
    Request,
};
use std::sync::Arc;

/// The connection selected for this request. Manage a `TenantResolver<T>`
/// for dynamic routes or a single `T` for fixed routes.
pub struct Tenant<'r, T>(pub &'r T);

struct Selection<T>(Result<Arc<T>>);

pub(super) async fn resolve<'r, T: Send + Sync + 'static>(req: &'r Request<'_>) -> Result<&'r T> {
    let Some(resolver) = req.rocket().state::<TenantResolver<T>>() else {
        return req.rocket().state::<T>().ok_or(Status::InternalServerError);
    };
    let selected = req
        .local_cache_async(async {
            Selection(
                resolver
                    .resolve(req.uri().path().as_str())
                    .await
                    .map_err(|_| Status::ServiceUnavailable)
                    .and_then(|value| value.ok_or(Status::NotFound)),
            )
        })
        .await;
    selected.0.as_deref().map_err(|status| *status)
}

#[rocket::async_trait]
impl<'r, T: Send + Sync + 'static> FromRequest<'r> for Tenant<'r, T> {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, ()> {
        match resolve(req).await {
            Ok(value) => Outcome::Success(Self(value)),
            Err(status) => Outcome::Error((status, ())),
        }
    }
}
