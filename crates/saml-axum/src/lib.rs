//! SAML browser login and logout for Axum.
//!
//! Give [`Saml::builder`] a public mount URL and trusted IdP metadata.
//! Merge [`Saml::routes`] into the application. Its completion handler
//! receives a [`VerifiedLogin`] and decides whether to issue a local session.
//! Use [`Idp`] to respond to sign-in requests as an identity provider.
//!
//! Use one shared pending store and replay cache for every replica.
//! Replicas that receive artifacts also share an artifact cache, through
//! [`SamlBuilder::artifact_replay_cache`] or [`Idp::with_artifact_replay_cache`].
//! An [in-memory connection](SamlBuilder::in_memory) loses state on restart.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), warn(clippy::disallowed_methods))]
#![warn(missing_docs)]

mod artifact;
mod config;
mod error;
mod event;
mod http;
mod idp;
mod login;
mod logout;
mod pending;

mod request_artifact;
mod runtime;
mod tenants;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

pub use artifact::ArtifactResolver;
pub use config::SamlBuilder;
pub use error::Error;
pub use event::Event;
pub use http::BrowserDelivery;
pub use idp::{Idp, IdpLogin};
pub use login::{Login, VerifiedLogin};
pub use logout::{LocalLogout, VerifiedLogout};
pub use request_artifact::AuthenticatedSoapPeer;
#[cfg(feature = "redis")]
pub use saml_web::RedisStore;
pub use saml_web::{Deployment, Diagnostic, DiagnosticField, DiagnosticKind};
pub use saml_web::{MemoryStore, PendingStore, StoreError};
pub use saml_web::{Outcome, Stage};
pub use tenants::{tenant_routes, TenantRegistry};

use std::{
    future::Future,
    panic::RefUnwindSafe,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::response::{Redirect, Response};
use saml_rs::{
    ClockSkew, EndpointUrl, IdpDescriptor, LogoutBinding, OutstandingLogout, ReplayCache,
    SamlValidationContext, ServiceProvider, SsoRequestBinding,
};
use url::Url;

use runtime::Runtime;

const DEFAULT_BODY_LIMIT: usize = 2 * 1024 * 1024;
const DEFAULT_CONCURRENCY: usize = 8;
type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync + RefUnwindSafe>;
type FailurePage = dyn Fn(&Error) -> Response + Send + Sync;
type LogoutPage = dyn Fn(Redirect) -> Response + Send + Sync;
type Logouts = Pin<Box<dyn Future<Output = Result<Vec<OutstandingLogout>, Error>> + Send>>;

/// An SP connection to one trusted IdP. Clones share storage and concurrency limits.
#[derive(Clone)]
pub struct Saml(Arc<Inner>);

struct Snapshot {
    revision: u64,
    descriptor: Arc<IdpDescriptor>,
}

struct Inner {
    diagnostics: saml_web::SpDiagnostics,
    sp: ServiceProvider,
    initial_idp: Arc<IdpDescriptor>,
    trusted: tokio::sync::watch::Sender<Snapshot>,
    signed_metadata: Option<String>,
    runtime: Runtime,
    connection: String,
    base: Url,
    body_limit: usize,
    allow_loopback_http: bool,
    skew: ClockSkew,
    pending: Arc<dyn PendingStore>,
    pending_lifetime: Duration,
    replay_retention: Duration,
    slo: Option<LogoutBinding>,
    artifact: Option<Arc<dyn ArtifactResolver>>,
    artifact_replay: saml_web::Replay,
    unsolicited: bool,
    simple_sign: bool,
    requests: Option<request_artifact::Requests>,
    request_binding: SsoRequestBinding,
    logouts: Option<Box<dyn Fn() -> Logouts + Send + Sync>>,
    observer: Option<Box<dyn Fn(Event) + Send + Sync>>,
    failure_page: Option<Box<FailurePage>>,
    logout_page: Option<Box<LogoutPage>>,
}

impl Inner {
    fn idp(&self) -> Arc<IdpDescriptor> {
        self.trusted.borrow().descriptor.clone()
    }

    fn url(&self, leaf: &str) -> String {
        format!("{}{leaf}", self.base)
    }

    fn path(&self, leaf: &str) -> String {
        format!("{}{leaf}", self.base.path())
    }

    fn validation<'a>(
        &self,
        cache: &'a mut dyn ReplayCache,
        leaf: &str,
    ) -> Result<SamlValidationContext<'a>, Error> {
        Ok(self
            .sp
            .validation_with_cache(cache)
            .with_clock_skew(self.skew)
            .with_recipient_endpoint(EndpointUrl::try_new(self.url(leaf))?)
            .with_replay_retention(self.replay_retention))
    }
}

impl Saml {
    /// The application key for this configured connection.
    pub fn connection(&self) -> &str {
        &self.0.connection
    }

    /// The original descriptor supplied to the builder. For live keys and
    /// deadlines use [Self::current_identity_provider].
    pub fn identity_provider(&self) -> &IdpDescriptor {
        &self.0.initial_idp
    }

    /// Snapshot of the trusted peer, shared across all mounted routes.
    pub fn current_identity_provider(&self) -> Arc<IdpDescriptor> {
        self.0.idp()
    }

    /// Inspect a built connection locally using one reading of its configured clock.
    ///
    /// Include deadlines at either edge of the warning window and any already due.
    /// Supply the original IdP metadata retrieval time to check cache durations.
    /// Without it, refresh timing is unknown. A known expiry still applies.
    /// Certificate dates help plan rotation and do not determine SAML trust.
    /// No network, storage or validation policy changes occur.
    #[must_use]
    pub fn diagnostics(
        &self,
        deployment: Deployment,
        warning_window: Duration,
        retrieved_at: Option<SystemTime>,
    ) -> Vec<Diagnostic> {
        self.0.diagnostics.check(
            &self.0.idp(),
            self.0.sp.now(),
            deployment,
            warning_window,
            retrieved_at,
        )
    }

    /// Atomically replace the metadata for this connection and all its clones.
    ///
    /// Authenticate the descriptor against this tenant's publisher first.
    /// Assign increasing revisions before starting each fetch. The initial
    /// revision is zero. A valid descriptor with an equal or older revision
    /// returns false.
    /// Pending logins use the keys selected at callback verification.
    ///
    /// # Errors
    ///
    /// Rejects a different entity, expired or unreadable validity bounds,
    /// or an invalid login endpoint for configured request artifacts.
    pub fn replace_identity_provider(
        &self,
        revision: u64,
        descriptor: IdpDescriptor,
    ) -> Result<bool, Error> {
        let inner = &self.0;
        if descriptor.entity_id() != inner.initial_idp.entity_id() {
            return Err(Error::Configuration("unexpected IdP entity ID"));
        }
        if inner.requests.is_some() {
            request_artifact::check_login(&descriptor, inner.allow_loopback_http)?;
        }
        if descriptor
            .effective_valid_until()?
            .is_some_and(|end| inner.sp.now() >= end)
        {
            return Err(Error::Configuration("expired IdP metadata"));
        }
        let descriptor = Arc::new(descriptor);
        Ok(inner.trusted.send_if_modified(|current| {
            if revision <= current.revision {
                return false;
            }
            *current = Snapshot {
                revision,
                descriptor,
            };
            true
        }))
    }

    /// SP metadata, signed when a publisher credential was configured.
    pub fn metadata_xml(&self) -> &str {
        self.0
            .signed_metadata
            .as_deref()
            .unwrap_or_else(|| self.0.sp.metadata_xml())
    }

    /// Serve SP metadata from an application route.
    pub fn metadata(&self) -> Response {
        http::metadata(self.metadata_xml())
    }
}
