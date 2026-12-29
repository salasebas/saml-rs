use std::{
    future::Future,
    panic::RefUnwindSafe,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use axum::response::{Redirect, Response};
use saml_rs::{
    AcsEndpoint, ArtifactDelivery, ClockSkew, Credentials, EndpointUrl, IdpDescriptor,
    InMemoryReplayCache, IssuedRequestArtifacts, LogoutBinding, OutstandingLogout, ReplayCache,
    ServiceProvider, SloEndpoint, SpConfig, SsoRequestBinding, X509Credential,
};
use saml_web::{Replay, StoreScope, ARTIFACT_REPLAY_LIMIT};
use url::Url;

use crate::{
    http, ArtifactResolver, Clock, Error, FailurePage, Inner, LogoutPage, Logouts, MemoryStore,
    PendingStore, Runtime, Saml, DEFAULT_BODY_LIMIT, DEFAULT_CONCURRENCY,
};

/// Select routes and state for one connection. Choose [shared](Self::stores)
/// or [process-local](Self::in_memory) storage to finish configuration.
#[must_use]
pub struct SamlBuilder {
    public_url: String,
    idp: IdpDescriptor,
    config: Option<SpConfig>,
    entity_id: Option<String>,
    connection: Option<String>,
    credentials: Option<Credentials>,
    publisher: Option<X509Credential>,
    body_limit: usize,
    concurrency: usize,
    allow_loopback_http: bool,
    skew: ClockSkew,
    pending_lifetime: Duration,
    replay_retention: Duration,
    clock: Option<Clock>,
    slo: Option<LogoutBinding>,
    artifact: Option<Arc<dyn ArtifactResolver>>,
    artifact_replay: Option<(Replay, Option<StoreScope>)>,
    unsolicited: bool,
    simple_sign: bool,
    requests: Option<(ArtifactDelivery, IssuedRequestArtifacts)>,
    request_binding: SsoRequestBinding,
    logouts: Option<Box<dyn Fn() -> Logouts + Send + Sync>>,
    observer: Option<Box<dyn Fn(crate::Event) + Send + Sync>>,
    failure_page: Option<Box<FailurePage>>,
    logout_page: Option<Box<LogoutPage>>,
}

impl Saml {
    /// Configure a public HTTPS mount such as `https://app.example.com/saml`.
    ///
    /// The mount supplies the metadata URL, entity ID and POST ACS. Choose
    /// credentials and an explicit storage strategy before serving requests.
    pub fn builder(public_url: impl Into<String>, idp: IdpDescriptor) -> SamlBuilder {
        SamlBuilder {
            public_url: public_url.into(),
            idp,
            config: None,
            entity_id: None,
            connection: None,
            credentials: None,
            publisher: None,
            body_limit: DEFAULT_BODY_LIMIT,
            concurrency: DEFAULT_CONCURRENCY,
            allow_loopback_http: false,
            skew: ClockSkew::five_minutes(),
            pending_lifetime: Duration::from_secs(600),
            replay_retention: Duration::from_secs(3600),
            clock: None,
            slo: None,
            artifact: None,
            artifact_replay: None,
            unsolicited: false,
            simple_sign: false,
            requests: None,
            request_binding: SsoRequestBinding::Redirect,
            logouts: None,
            observer: None,
            failure_page: None,
            logout_page: None,
        }
    }

    /// Reuse an SP configuration with its own entity ID, credentials and policies.
    ///
    /// The SP must select `{public_url}/acs` for POST and the corresponding
    /// mount path for each other enabled response binding. The unsolicited
    /// endpoint must be a separate, registered POST ACS.
    pub fn from_config(
        public_url: impl Into<String>,
        config: SpConfig,
        idp: IdpDescriptor,
    ) -> SamlBuilder {
        SamlBuilder {
            config: Some(config),
            ..Self::builder(public_url, idp)
        }
    }
}

impl SamlBuilder {
    /// Set a stable key for this connection. The default is the public mount URL.
    pub fn connection(mut self, name: impl Into<String>) -> Self {
        self.connection = Some(name.into());
        self
    }

    /// Replace the default entity ID when building a new SP.
    pub fn entity_id(mut self, id: impl Into<String>) -> Self {
        self.entity_id = Some(id.into());
        self
    }

    /// Set SP signing and decryption keys. The default signing policy signs
    /// only when the IdP requests it. Use [`Saml::from_config`] for other policies.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Sign the metadata once at startup with this separate publisher credential.
    pub fn sign_metadata(mut self, publisher: X509Credential) -> Self {
        self.publisher = Some(publisher);
        self
    }

    /// Select Redirect, POST or SimpleSign for the default login route.
    /// For Artifact, configure [request storage](Self::request_artifacts) first.
    pub fn login_binding(mut self, binding: SsoRequestBinding) -> Self {
        self.request_binding = binding;
        self
    }

    /// Publish a browser logout endpoint at `/slo`. Mount [`Saml::logout_routes`]
    /// separately with the application's session revocation handlers.
    pub fn slo(mut self, binding: LogoutBinding) -> Self {
        self.slo = Some(binding);
        self
    }

    /// Send request artifacts from the login route and serve the selected SOAP callback.
    ///
    /// Use [Saml::from_config] with a published HTTPS service for this index.
    /// Authenticate the IdP and attach [crate::AuthenticatedSoapPeer] to each callback.
    /// All replicas serving this index must share the same single-use store.
    pub fn request_artifacts(
        mut self,
        delivery: ArtifactDelivery,
        store: IssuedRequestArtifacts,
    ) -> Self {
        self.requests = Some((delivery, store));
        self.request_binding = SsoRequestBinding::Artifact;
        self
    }

    /// Add a dedicated HTTP-Artifact ACS at `/artifact` and resolve artifacts
    /// over the supplied confidential SOAP transport.
    ///
    /// Each received artifact is recorded in a separate cache of 65,536 entries
    /// in this process. Replicas must share one through
    /// [`Self::artifact_replay_cache`].
    pub fn artifact(mut self, resolver: impl ArtifactResolver + 'static) -> Self {
        self.artifact = Some(Arc::new(resolver));
        self
    }

    /// Record received response artifacts in this cache instead of the default one.
    ///
    /// Anyone who can start a login can add entries, so share no capacity with
    /// the replay cache given to [`Self::stores`]. Every clone must share the
    /// same live keys and follow the SP's clock. A full cache refuses further
    /// artifacts until an entry expires. Logins by other bindings continue.
    pub fn artifact_replay_cache<R>(mut self, cache: R) -> Self
    where
        R: ReplayCache + Clone + Send + Sync + 'static,
    {
        let scope = StoreScope::of(&cache);
        self.artifact_replay = Some((Replay::new(cache), scope));
        self
    }

    /// Publish and serve a SimpleSign ACS at `/simple-sign`.
    pub fn allow_simple_sign(mut self) -> Self {
        self.simple_sign = true;
        self
    }

    /// Publish a separate unsolicited POST ACS. Install an explicit account
    /// policy with [`Saml::unsolicited_acs`]. This flow lacks browser correlation.
    pub fn allow_unsolicited_login(mut self) -> Self {
        self.unsolicited = true;
        self
    }

    /// Allow HTTP only on localhost and loopback addresses for local trials.
    /// Cookies still require secure browser handling.
    pub fn allow_loopback_http(mut self) -> Self {
        self.allow_loopback_http = true;
        self
    }

    /// Set the maximum request body and SOAP response size in bytes. Default 2 MiB.
    pub fn body_limit(mut self, bytes: usize) -> Self {
        self.body_limit = bytes;
        self
    }

    /// Limit concurrent SAML operations on this connection. Default eight.
    /// An operation keeps its slot across blocking jobs and the callbacks between them.
    /// Artifact callbacks have the same number of separate slots, because they
    /// wait for the IdP.
    pub fn concurrency(mut self, limit: usize) -> Self {
        self.concurrency = limit;
        self
    }

    /// Set how long a browser may take to return. Default ten minutes.
    pub fn pending_lifetime(mut self, lifetime: Duration) -> Self {
        self.pending_lifetime = lifetime;
        self
    }

    /// Set retention for artifacts and messages without a derived deadline.
    /// Choose a duration longer than the IdP's artifact lifetime. A shorter one
    /// lets a full artifact cache accept logins again sooner. Default one hour.
    pub fn replay_retention(mut self, retention: Duration) -> Self {
        self.replay_retention = retention;
        self
    }

    /// Set the clock tolerance for received messages. Default five minutes.
    pub fn clock_skew(mut self, skew: ClockSkew) -> Self {
        self.skew = skew;
        self
    }

    /// Use the same time source for the SP, pending state and in-memory replay cache.
    pub fn clock(
        mut self,
        clock: impl Fn() -> SystemTime + RefUnwindSafe + Send + Sync + 'static,
    ) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Load active logout records for this connection before accepting each login.
    pub fn outstanding_logouts<F>(mut self, load: impl Fn() -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = Result<Vec<OutstandingLogout>, Error>> + Send + 'static,
    {
        self.logouts = Some(Box::new(move || Box::pin(load())));
        self
    }

    /// Observe each completed SP login and logout route synchronously.
    /// ACS verification precedes the host handler. Keep this callback short and panic-free.
    /// Direct calls to [`crate::Login`] bypass the built-in login route.
    pub fn on_event(mut self, observe: impl Fn(crate::Event) + Send + Sync + 'static) -> Self {
        self.observer = Some(Box::new(observe));
        self
    }

    /// Render a custom failure response. Use [`Error::status`] for the HTTP
    /// status. Keep error sources and SAML data off the page.
    pub fn on_error(mut self, render: impl Fn(&Error) -> Response + Send + Sync + 'static) -> Self {
        self.failure_page = Some(Box::new(render));
        self
    }

    /// Render a page after a verified, successful response to SP-initiated logout.
    /// By default the browser follows the validated return redirect.
    pub fn on_logout_complete(
        mut self,
        render: impl Fn(Redirect) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.logout_page = Some(Box::new(render));
        self
    }

    /// Use bounded in-process stores for 4096 pending attempts and 65536 replay keys.
    /// A restart loses all state. Use [`Self::stores`] across processes.
    ///
    /// # Errors
    ///
    /// Returns the configuration errors of [`Self::stores`].
    pub fn in_memory(self) -> Result<Saml, Error> {
        let replay = match self.clock.clone() {
            Some(clock) => InMemoryReplayCache::with_clock(move || clock()),
            None => InMemoryReplayCache::new(),
        }
        .with_max_entries(65536);
        self.stores(MemoryStore::new(4096), Arc::new(Mutex::new(replay)))
    }

    /// Install a pending store and replay cache. Every replay cache clone
    /// must share the same live keys. Use the same clock across all stores.
    /// Received artifacts use [`Self::artifact_replay_cache`] instead.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, keys, endpoints, bindings or metadata.
    pub fn stores<R>(
        mut self,
        pending: impl PendingStore + 'static,
        replay: R,
    ) -> Result<Saml, Error>
    where
        R: ReplayCache + Clone + Send + Sync + 'static,
    {
        let base = http::mount(&self.public_url, self.allow_loopback_http)?;
        let connection = self.connection.take().unwrap_or_else(|| base.to_string());
        if connection.trim().is_empty()
            || self.body_limit == 0
            || self.pending_lifetime.as_secs() == 0
            || self.replay_retention.is_zero()
        {
            return Err(Error::Configuration("empty connection or invalid limit"));
        }
        if !matches!(
            self.slo,
            None | Some(LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign)
        ) {
            return Err(Error::Configuration("expected a browser logout binding"));
        }
        if self.request_binding != SsoRequestBinding::Artifact || self.requests.is_none() {
            http::check_login_binding(self.request_binding)?;
        }
        let config = self.sp_config(&base)?;
        let mut diagnostics = saml_web::SpDiagnostics::new(
            config.credentials(),
            self.publisher.as_ref(),
            self.requests
                .as_ref()
                .map(|(_, store)| StoreScope::from(store)),
        );
        diagnostics.set_stores(&pending, &replay);
        let (artifact_replay, scope) = self.artifact_replay.unwrap_or_else(|| {
            (
                Replay::local(ARTIFACT_REPLAY_LIMIT, self.clock.clone()),
                Some(StoreScope::ProcessLocal),
            )
        });
        if self.artifact.is_some() {
            diagnostics.set_artifact_replay(scope);
        }
        let requests = self
            .requests
            .map(|(delivery, store)| {
                crate::request_artifact::Requests::new(
                    &base,
                    &config,
                    &self.idp,
                    delivery,
                    store,
                    self.allow_loopback_http,
                )
            })
            .transpose()?;
        if (self.slo.is_some() || self.artifact.is_some())
            && !config
                .credentials()
                .has_signing_key_for(&config.algorithms().signature)
        {
            return Err(Error::Configuration(
                "logout and artifact resolution require a signing credential",
            ));
        }
        let mut sp = ServiceProvider::new(config);
        if let Some(clock) = self.clock {
            sp = sp.with_clock(move || clock());
        }
        let signed_metadata = self
            .publisher
            .as_ref()
            .map(|key| sp.signed_metadata_xml(key))
            .transpose()?;
        let initial_idp = Arc::new(self.idp);
        Ok(Saml(Arc::new(Inner {
            diagnostics,
            sp,
            trusted: tokio::sync::watch::Sender::new(crate::Snapshot {
                revision: 0,
                descriptor: initial_idp.clone(),
            }),
            initial_idp,
            signed_metadata,
            runtime: Runtime::new(replay, self.concurrency)?,
            connection,
            base,
            body_limit: self.body_limit,
            allow_loopback_http: self.allow_loopback_http,
            skew: self.skew,
            pending: Arc::new(pending),
            pending_lifetime: self.pending_lifetime,
            replay_retention: self.replay_retention,
            slo: self.slo,
            artifact: self.artifact,
            artifact_replay,
            unsolicited: self.unsolicited,
            simple_sign: self.simple_sign,
            requests,
            request_binding: self.request_binding,
            logouts: self.logouts,
            observer: self.observer,
            failure_page: self.failure_page,
            logout_page: self.logout_page,
        })))
    }

    fn sp_config(&mut self, base: &Url) -> Result<SpConfig, Error> {
        let primary = AcsEndpoint::post(format!("{base}acs"))?;
        let mut additional = Vec::new();
        let unsolicited = self
            .unsolicited
            .then(|| AcsEndpoint::post(format!("{base}unsolicited")))
            .transpose()?;
        if self.simple_sign {
            additional.push(AcsEndpoint::simple_sign(format!("{base}simple-sign"))?);
        }
        if self.artifact.is_some() {
            additional.push(AcsEndpoint::artifact(format!("{base}artifact"))?);
        }
        let slo = self
            .slo
            .map(|binding| {
                EndpointUrl::try_new(format!("{base}slo")).map(|url| SloEndpoint::new(binding, url))
            })
            .transpose()?;
        if let Some(config) = self.config.take() {
            if self.entity_id.is_some() || self.credentials.is_some() {
                return Err(Error::Configuration(
                    "set entity ID and credentials in SpConfig",
                ));
            }
            let published = config.metadata();
            for expected in std::iter::once(&primary).chain(&additional) {
                let selected = published
                    .acs_endpoints()
                    .iter()
                    .filter(|actual| actual.binding() == expected.binding())
                    .min_by_key(|actual| !actual.is_default());
                if selected.map(AcsEndpoint::location) != Some(expected.location()) {
                    return Err(Error::Configuration(
                        "selected assertion consumer does not match the mount",
                    ));
                }
            }
            if unsolicited.is_some_and(|expected| {
                !published.acs_endpoints().iter().any(|actual| {
                    actual.binding() == expected.binding()
                        && actual.location() == expected.location()
                })
            }) {
                return Err(Error::Configuration(
                    "missing unsolicited assertion consumer",
                ));
            }
            if slo
                .as_ref()
                .is_some_and(|expected| !published.slo_endpoints().contains(expected))
            {
                return Err(Error::Configuration("missing registered logout endpoint"));
            }
            return Ok(config);
        }
        let entity_id = self
            .entity_id
            .take()
            .unwrap_or_else(|| format!("{base}metadata"));
        let mut builder = ServiceProvider::builder(entity_id)
            .acs_endpoint(primary)
            .credentials(self.credentials.take().unwrap_or_default());
        for endpoint in unsolicited.into_iter().chain(additional) {
            builder = builder.acs_endpoint(endpoint);
        }
        if let Some(endpoint) = slo {
            builder = builder.slo_endpoint(endpoint);
        }
        Ok(builder.build_config()?)
    }
}
