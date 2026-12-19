//! SAML browser login and logout for Axum.
//!
//! Give [`Saml::builder`] a public mount URL and trusted IdP metadata.
//! Merge [`Saml::routes`] into the application. Its completion handler
//! receives a [`VerifiedLogin`] and decides whether to issue a local session.
//! Use [`Idp`] to respond to sign-in requests as an identity provider.
//!
//! Use one shared pending store and replay cache for every replica.
//! An [in-memory connection](SamlBuilder::in_memory) loses state on restart.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), warn(clippy::disallowed_methods))]
#![warn(missing_docs)]

mod artifact;
mod config;
mod diagnostics;
mod error;
mod event;
mod http;
mod idp;
mod login;
mod logout;
mod pending;
#[cfg(feature = "redis")]
mod redis_store;
mod request_artifact;
mod runtime;
mod store;
mod tenants;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

pub use artifact::ArtifactResolver;
pub use config::SamlBuilder;
pub use diagnostics::{Deployment, Diagnostic, DiagnosticField, DiagnosticKind};
pub use error::Error;
pub use event::{Event, Outcome, Stage};
pub use idp::{Idp, IdpLogin};
pub use login::{Login, VerifiedLogin};
pub use logout::{LocalLogout, VerifiedLogout};
#[cfg(feature = "redis")]
pub use redis_store::RedisStore;
pub use request_artifact::AuthenticatedSoapPeer;
pub use store::{MemoryStore, PendingStore, StoreError};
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

struct Inner {
    diagnostics: diagnostics::Inputs,
    sp: ServiceProvider,
    idp: IdpDescriptor,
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

    /// The configured peer. Check its refresh and expiry dates when rotating metadata.
    pub fn identity_provider(&self) -> &IdpDescriptor {
        &self.0.idp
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
