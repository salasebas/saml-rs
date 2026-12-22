//! An Axum service provider that signs users in through SAML Web Browser SSO.
//!
//! [`router`] serves SP metadata, SP-initiated login, the assertion consumer
//! service, a protected page, and SP-initiated Single Logout. Pending
//! requests and sessions stay in server memory; cookies carry only random IDs.

#[cfg(feature = "adapter")]
pub mod accounts;
#[cfg(feature = "adapter")]
mod adapter;
#[cfg(feature = "adapter")]
pub use adapter::prelinked_router;
#[cfg(feature = "adapter")]
pub use adapter::router as adapter_router;
mod cookie;
mod handlers;
mod return_url;
#[cfg(feature = "shared")]
pub mod shared;
mod spid;
mod store;

pub use spid::{spid_router, strict_spid_router};

use std::{
    panic::RefUnwindSafe,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use axum::{
    routing::{get, post},
    Router,
};
use saml_rs::{
    AcsEndpoint, AuthnRequestSigningPolicy, Credentials, EndpointUrl, EntityId, IdpDescriptor,
    InMemoryReplayCache, LogoutSubject, MetadataTrustPolicy, PendingLogoutRequest, SamlError,
    ServiceProvider, SloEndpoint, SpConfig, SpConfigBuilder, SpValidationPolicy, X509Credential,
};
use url::Url;

use crate::store::Store;

/// The time source of the request handlers.
///
/// Pending-request expiry, session deadlines, the messages the service
/// provider sends, and SAML validation all read it.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync + RefUnwindSafe>;

/// What the service provider needs to run.
#[derive(Debug, Clone)]
pub struct Config {
    /// The URL the browser uses to reach this service provider.
    ///
    /// The entity ID, the assertion consumer service, and the logout endpoint
    /// are paths below it.
    pub public_base_url: Url,
    /// The entity ID of the identity provider in [`Self::idp_metadata_xml`].
    pub idp_entity_id: String,
    /// The identity provider's SAML metadata, trusted as given.
    pub idp_metadata_xml: String,
    /// The key that signs `AuthnRequest` and `LogoutRequest`, and the
    /// certificate SP metadata publishes for it.
    pub sp_signing_credential: X509Credential,
    /// The session limit must be at least one second and fit on the clock.
    /// An earlier `SessionNotOnOrAfter` takes precedence.
    pub max_session_lifetime: Duration,
}

impl Config {
    fn validate_session_lifetime(&self, now: SystemTime) -> Result<(), &'static str> {
        if self.max_session_lifetime.as_secs() == 0 {
            return Err("the maximum session lifetime must be at least one second (SESSION_MAX_LIFETIME_SECONDS)");
        }
        handlers::session_deadline(now, self.max_session_lifetime, None)?;
        Ok(())
    }
}

/// The SP's own URLs below [`Config::public_base_url`].
pub mod paths {
    /// SP metadata, and the SP entity ID.
    pub const METADATA: &str = "/saml/metadata";
    /// The HTTP-POST assertion consumer service.
    pub const ACS: &str = "/saml/acs";
    /// The HTTP-Redirect Single Logout endpoint.
    pub const SLO: &str = "/saml/slo";
    /// Starts SP-initiated login.
    pub const LOGIN: &str = "/login";
    /// Starts login with an HTTP-POST AuthnRequest.
    pub const LOGIN_POST: &str = "/login/post";
    /// Ends the local session and starts SP-initiated logout.
    pub const LOGOUT: &str = "/logout";
}

/// How long a started login or logout waits for the identity provider.
pub const PENDING_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Build the application.
///
/// `replay_cache` is the one cache every assertion consumer request checks.
/// Build it once at start-up with the same time source as `clock`.
///
/// # Errors
///
/// Returns [`SamlError`] when a URL, key, session lifetime, or the identity provider metadata
/// is invalid.
pub fn router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
) -> Result<Router, SamlError> {
    router_with_stores(config, clock, replay_cache, Arc::default())
}

/// Build another instance with the same in-process pending requests and sessions.
/// Use the same configuration, clock and replay cache on every instance.
///
/// # Errors
///
/// Returns the same configuration errors as [`router`].
pub fn router_with_stores(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    stores: Arc<Stores>,
) -> Result<Router, SamlError> {
    let state = AppState::new(config, clock, replay_cache, stores, sp_builder)?;
    let app = Router::new().route("/", get(handlers::home));
    Ok(app.merge(saml_routes()).with_state(Arc::new(state)))
}

fn saml_routes() -> Router<Arc<AppState>> {
    shared_routes()
        .route(paths::METADATA, get(handlers::metadata))
        .route(
            paths::LOGIN,
            get(|state, query| handlers::login(state, query, None, |login| login.redirect())),
        )
        .route(
            paths::LOGIN_POST,
            get(|state, query| handlers::login(state, query, None, |login| login.post())),
        )
}

fn shared_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(paths::ACS, post(handlers::acs))
        .route(paths::LOGOUT, post(handlers::logout))
        .route(paths::SLO, get(handlers::slo))
}

#[derive(Clone)]
struct Session {
    account: Account,
    logout_subject: LogoutSubject,
    mail: Vec<String>,
}

struct AppState {
    logins: saml_web::Attempts,
    sp: ServiceProvider,
    acs: EndpointUrl,
    idp: IdpDescriptor,
    public_base_url: Url,
    max_session_lifetime: Duration,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    stores: Arc<Stores>,
}

/// Pending requests and application sessions for one SP.
pub struct Stores {
    pending_logins: Arc<saml_web::MemoryStore>,
    signing: Arc<tokio::sync::Semaphore>,
    pending_logouts: Store<PendingLogoutRequest>,
    sessions: Store<Session>,
}

impl Default for Stores {
    fn default() -> Self {
        Self {
            pending_logins: Arc::new(saml_web::MemoryStore::new(4096)),
            signing: Arc::new(tokio::sync::Semaphore::new(8)),
            pending_logouts: Store::default(),
            sessions: Store::default(),
        }
    }
}

fn sp_url(base: &Url, path: &str) -> Result<String, SamlError> {
    base.join(path)
        .map(String::from)
        .map_err(|error| SamlError::Invalid(format!("public base URL: {error}")))
}

fn sp_builder(
    base: &Url,
    credential: X509Credential,
    acs: AcsEndpoint,
) -> Result<SpConfigBuilder, SamlError> {
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    Ok(
        SpConfig::builder(EntityId::try_new(sp_url(base, paths::METADATA)?)?, acs)
            .slo_endpoint(SloEndpoint::redirect(sp_url(base, paths::SLO)?)?)
            .credentials(Credentials::default().with_signing_credential(credential))
            .validation(validation),
    )
}

fn idp_descriptor(entity_id: String, xml: &str) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_metadata_xml(
        EntityId::try_new(entity_id)?,
        xml,
        MetadataTrustPolicy::Unverified,
    )
}

impl AppState {
    fn new(
        config: Config,
        clock: Clock,
        replay_cache: Arc<Mutex<InMemoryReplayCache>>,
        stores: Arc<Stores>,
        build: impl FnOnce(&Url, X509Credential, AcsEndpoint) -> Result<SpConfigBuilder, SamlError>,
    ) -> Result<Self, SamlError> {
        config
            .validate_session_lifetime(clock())
            .map_err(|message| SamlError::Invalid(message.into()))?;
        let endpoint = AcsEndpoint::post(sp_url(&config.public_base_url, paths::ACS)?)?;
        let acs = endpoint.location().clone();
        let builder = build(
            &config.public_base_url,
            config.sp_signing_credential,
            endpoint,
        )?;
        let sp = ServiceProvider::new(builder.build()?).with_clock({
            let clock = Arc::clone(&clock);
            move || clock()
        });
        let idp = idp_descriptor(config.idp_entity_id, &config.idp_metadata_xml)?;
        let logins = saml_web::Attempts::new(
            env!("CARGO_PKG_NAME"),
            config.public_base_url.as_str(),
            idp.entity_id().as_str(),
            paths::ACS,
            stores.pending_logins.clone(),
        )
        .with_lifetime(PENDING_LIFETIME);
        Ok(Self {
            logins,
            sp,
            acs,
            idp,
            public_base_url: config.public_base_url,
            max_session_lifetime: config.max_session_lifetime,
            clock,
            replay_cache,
            stores,
        })
    }

    fn now(&self) -> SystemTime {
        (self.clock)()
    }
}

/// The fixed tenant attached to a router by the two-realm example.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tenant(pub &'static str);

#[derive(Clone)]
enum Account {
    Unlinked,
    #[cfg(feature = "adapter")]
    Demo {
        tenant: Tenant,
        issuer: EntityId,
        subject: String,
    },
    #[cfg(feature = "adapter")]
    Linked(u64),
}
