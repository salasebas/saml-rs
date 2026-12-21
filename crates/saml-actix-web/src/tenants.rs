use crate::TenantResolver;
use actix_web::{dev::Payload, error, web, FromRequest, HttpRequest};
use std::{future::Future, pin::Pin};

/// Extract a prepared SP, IdP or host context from `Data<TenantResolver<T>>`.
/// Pass the inner handle to the usual handlers. Extract once per request.
/// Actix polls tuple extractors concurrently. Take `web::Payload` and call
/// `web::Form::from_request` inside the handler so lookup failures take
/// precedence over malformed forms.
pub struct Tenant<T>(pub web::Data<T>);

impl<T: 'static> FromRequest for Tenant<T> {
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let req = req.clone();
        Box::pin(async move {
            let resolver = req
                .app_data::<web::Data<TenantResolver<T>>>()
                .ok_or_else(|| error::ErrorInternalServerError("missing tenant resolver"))?;
            match resolver.resolve(req.path()).await {
                Ok(Some(value)) => Ok(Self(web::Data::from(value))),
                Ok(None) => Err(error::ErrorNotFound("unknown tenant")),
                Err(_) => Err(error::ErrorServiceUnavailable("tenant lookup failed")),
            }
        })
    }
}
