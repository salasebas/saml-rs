use std::sync::{Arc, Mutex};

use axum::{routing::get, Router};
use saml_rs::{
    metadata::{AttributeConsumingService, RequestedAttribute},
    AcsEndpoint, Attribute, EndpointUrl, InMemoryReplayCache, LocalizedValue, SamlError,
    ServiceProvider, ServiceProviderBuilder,
};

use crate::{handlers, paths, shared_routes, AppState, Clock, Config};

const POST_ACS: u16 = 0;
const EMAIL_SERVICE: u16 = 1;

/// Build the local public SPID test fixture with POST login only.
///
/// # Errors
///
/// Returns an error for invalid SP or IdP configuration.
pub fn spid_router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    _level: &str,
) -> Result<Router, SamlError> {
    let state = AppState::new(config, clock, replay_cache, Arc::default(), provider)?;
    let login = get(|state, query| {
        handlers::login(state, query, |login| {
            login
                .acs_index(POST_ACS)
                .attribute_consuming_service_index(EMAIL_SERVICE)
                .post()
        })
    });
    Ok(shared_routes()
        .route("/", get(handlers::home))
        .route(paths::METADATA, get(handlers::metadata))
        .route(paths::LOGIN, login.clone())
        .route(paths::LOGIN_POST, login)
        .with_state(Arc::new(state)))
}

fn provider(
    builder: ServiceProviderBuilder,
    acs: &EndpointUrl,
) -> Result<ServiceProvider, SamlError> {
    builder
        .acs_endpoint(
            AcsEndpoint::post(acs.as_str())?
                .with_index(POST_ACS)
                .with_default(),
        )
        .attribute_consuming_service(AttributeConsumingService::new(
            EMAIL_SERVICE,
            LocalizedValue::new("it", "Posta elettronica"),
            RequestedAttribute::new(Attribute::new("email", [])),
        ))
        .build()
}
