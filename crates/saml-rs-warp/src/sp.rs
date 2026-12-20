use super::{
    form::{form, Input, Login},
    LoginOptions, SpArtifacts,
};
use super::{
    internal, invalid, local_http, metadata, outbound,
    pending::{relay, save, take},
    Replay,
};
use super::{query, reply, Result};
use saml_rs::{
    constants::Binding, Credentials, EndpointUrl, IdpDescriptor, Inbound, LogoutBinding,
    LogoutSubject, PendingAuthnRequest, PendingAuthnRequestSnapshot, PendingLogoutRequest,
    PendingLogoutRequestSnapshot, ServiceProvider, SsoSession,
};
use saml_rs::{SamlError, SsoResponse, StartSso};
use saml_rs_web::{
    Attempts, Event, LogoutAttempt, LogoutHooks, LogoutMessage, Observer, Outcome, Stage,
};
use std::{convert::Infallible, future::Future, sync::Arc};
use tokio::task::spawn_blocking;
use url::{form_urlencoded, Url};
use warp::{
    filters::BoxedFilter,
    http::{header, HeaderMap, StatusCode},
    reply::Response,
    Filter, Reply,
};

/// A verified SAML session and its server-side return target.
pub struct VerifiedLogin {
    session: SsoSession,
    target: Url,
}

impl VerifiedLogin {
    /// Check local account access against this session before granting access.
    pub fn session(&self) -> &SsoSession {
        &self.session
    }

    /// Build a 303 response to the original local URL.
    pub fn redirect(&self) -> Response {
        warp::reply::with_header(
            StatusCode::SEE_OTHER,
            header::LOCATION,
            self.target.as_str(),
        )
        .into_response()
    }
}

/// A service provider with bounded, configurable pending and replay stores.
pub struct Sp {
    limits: crate::BodyLimits,
    execution: saml_rs_web::Execution,
    artifacts: SpArtifacts,
    base: Url,
    options: LoginOptions,
    sp: ServiceProvider,
    diagnostics: saml_rs_web::SpDiagnostics,
    signed: Option<String>,
    idp: saml_rs_web::TrustedIdp,
    connection: Option<String>,
    logins: Attempts,
    logouts: Attempts,
    replay: Replay,
    hooks: LogoutHooks,
    logout_page: Box<dyn Fn(Option<Url>) -> Response + Send + Sync>,
    observer: Observer,
}

pub(super) struct Failure {
    status: StatusCode,
    outcome: Outcome,
}

impl From<StatusCode> for Failure {
    fn from(status: StatusCode) -> Self {
        Self {
            status,
            outcome: Outcome::Failed,
        }
    }
}

impl Failure {
    fn validation(err: SamlError) -> Self {
        let outcome = Outcome::failure(&err);
        let status = if matches!(err, SamlError::ReplayCacheUnavailable { .. }) {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_REQUEST
        };
        Self { status, outcome }
    }

    fn start(err: SamlError) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            outcome: Outcome::failure(&err),
        }
    }

    pub(super) fn correlation(status: StatusCode) -> Self {
        Self {
            status,
            outcome: Outcome::CorrelationFailed,
        }
    }

    pub(super) fn storage() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            outcome: Outcome::StorageFailed,
        }
    }
}

pub(super) type Exchange<T> = std::result::Result<T, Failure>;

impl Sp {
    fn permit(&self) -> Result<saml_rs_web::Permit> {
        self.execution
            .try_acquire()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Set the limits for form and SOAP request bodies.
    #[must_use]
    pub fn with_body_limits(mut self, limits: crate::BodyLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Replace the observer for login, assertion consumption and logout.
    /// The callback runs synchronously. Verification precedes the host's sign-in decision.
    #[must_use]
    pub fn on_event(mut self, observe: impl Fn(Event) + Send + Sync + 'static) -> Self {
        self.observer = Observer::new(observe);
        self
    }

    fn recover(&self, stage: Stage) -> impl Fn(warp::Rejection) -> Recovery + Clone {
        let observer = self.observer.clone();
        move |err| {
            observer.emit(stage, Outcome::Failed);
            callback_error(err)
        }
    }

    fn complete<T>(&self, stage: Stage, result: Exchange<T>, success: Outcome) -> Result<T> {
        match result {
            Ok(value) => {
                self.observer.emit(stage, success);
                Ok(value)
            }
            Err(error) => {
                self.observer.emit(stage, error.outcome);
                Err(error.status)
            }
        }
    }

    /// Stable session and pending-state namespace. Defaults to the mount URL.
    pub fn connection(&self) -> &str {
        self.connection.as_deref().unwrap_or(self.base.as_str())
    }

    /// Choose a fresh ID when reassigning a mount. Use the same ID on all replicas.
    /// Build each tenant with its own replay cache and application sessions.
    ///
    /// # Errors
    /// Rejects blank IDs.
    pub fn with_connection(
        mut self,
        id: impl Into<String>,
    ) -> std::result::Result<Self, SamlError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(SamlError::Invalid("empty connection ID".into()));
        }
        let state = &mut self;
        state.execution = state.execution.fork();
        state.logins.set_connection(&id);
        state.logouts.set_connection(&id);
        state.connection = Some(id);
        Ok(self)
    }

    /// Snapshot the current trusted IdP metadata.
    pub fn current_identity_provider(&self) -> std::sync::Arc<IdpDescriptor> {
        self.idp.current()
    }

    /// Inspect a built connection locally using one reading of its configured clock.
    ///
    /// Include deadlines at either edge of the warning window and any already due.
    /// Supply the original IdP metadata retrieval time to check cache durations.
    /// Without it, refresh timing is unknown. A known expiry still applies.
    /// Certificate dates help plan rotation and do not determine SAML trust.
    /// No network, storage or validation policy changes occur.
    ///
    /// Before mounting the routes, send findings to the operator log.
    ///
    /// ```
    /// use saml_rs_warp::{Deployment, Sp};
    /// use std::time::{Duration, SystemTime};
    ///
    /// fn startup(sp: &Sp, retrieved_at: SystemTime) {
    ///     let week = Duration::from_secs(7 * 24 * 60 * 60);
    ///     for finding in sp.diagnostics(Deployment::Replicated, week, Some(retrieved_at)) {
    ///         eprintln!("{finding}");
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn diagnostics(
        &self,
        deployment: crate::Deployment,
        warning_window: std::time::Duration,
        retrieved_at: Option<std::time::SystemTime>,
    ) -> Vec<crate::Diagnostic> {
        self.diagnostics.check(
            &self.current_identity_provider(),
            self.sp.now(),
            deployment,
            warning_window,
            retrieved_at,
        )
    }

    /// Authenticate metadata first. Assign increasing revisions before fetching.
    /// Pending callbacks use the keys current at verification. Stale updates return false.
    ///
    /// # Errors
    /// Rejects another entity or expired or malformed validity bounds.
    pub fn replace_identity_provider(
        &self,
        revision: u64,
        idp: IdpDescriptor,
    ) -> std::result::Result<bool, SamlError> {
        self.idp.replace(revision, idp, self.sp.now())
    }

    /// Share one pending capacity across login and logout. Replay cache clones
    /// must share atomic claims. Configure every replica before mounting it.
    #[must_use]
    pub fn with_stores(
        mut self,
        pending: impl crate::PendingStore + 'static,
        replay: impl saml_rs::ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
        self.diagnostics.set_stores(&pending, &replay);
        let pending = std::sync::Arc::new(pending);
        let state = &mut self;
        state.logins.use_store(pending.clone());
        state.logouts.use_store(pending);
        state.replay = Replay::new(replay);
        self
    }

    /// Mount the SP at an HTTPS URL without a trailing slash. Loopback also accepts HTTP.
    ///
    /// # Errors
    /// Rejects invalid URLs and credentials.
    pub fn new(
        base: Url,
        idp: IdpDescriptor,
        credentials: Credentials,
    ) -> std::result::Result<Self, saml_rs::SamlError> {
        Self::with_login_options(base, idp, credentials, LoginOptions::default())
    }

    /// Publish the selected login callbacks under the public mount URL.
    ///
    /// # Errors
    /// Rejects invalid mount URLs and credentials.
    pub fn with_login_options(
        base: Url,
        idp: IdpDescriptor,
        credentials: Credentials,
        options: LoginOptions,
    ) -> std::result::Result<Self, SamlError> {
        Self::with_artifacts(base, idp, credentials, options, SpArtifacts::default())
    }

    /// Enable request or response artifacts at the public mount.
    ///
    /// # Errors
    /// Rejects invalid mounts, credentials or artifact settings.
    pub fn with_artifacts(
        base: Url,
        idp: IdpDescriptor,
        credentials: Credentials,
        options: LoginOptions,
        artifacts: SpArtifacts,
    ) -> std::result::Result<Self, SamlError> {
        Self::from_config(
            base,
            idp,
            crate::SpSetup::new(credentials)
                .login_options(options)
                .artifacts(artifacts),
        )
    }

    /// Mount an existing [saml_rs::SpConfig] or customize it with [crate::SpSetup].
    /// Register POST at /acs and Redirect logout at /slo by default.
    ///
    /// # Errors
    /// Rejects invalid mounts, conflicting callbacks and metadata signing failures.
    pub fn from_config(
        base: Url,
        idp: IdpDescriptor,
        setup: impl Into<crate::SpSetup>,
    ) -> std::result::Result<Self, SamlError> {
        if !(base.scheme() == "https" || local_http(&base))
            || base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(saml_rs::SamlError::Invalid("Invalid SP base URL".into()));
        }
        let saml_rs_web::MountedSp {
            sp,
            options,
            artifacts,
            diagnostics,
            signed,
            replay,
            custom_entity,
            execution,
            ..
        } = saml_rs_web::MountedSp::new(base.as_str(), setup.into(), crate::REPLAY_LIMIT)?;
        let attempts = |callback: &str| {
            Attempts::new(
                env!("CARGO_PKG_NAME"),
                base.as_str(),
                idp.entity_id().as_str(),
                callback,
                Arc::new(crate::MemoryStore::new(4096)),
            )
            .for_entity(custom_entity.as_deref())
            .with_lifetime(execution.pending_lifetime())
        };
        Ok(Self {
            options,
            artifacts,
            logins: attempts("acs"),
            logouts: attempts("slo"),
            base,
            sp,
            idp: saml_rs_web::TrustedIdp::new(idp),
            connection: None,
            limits: crate::BodyLimits::default(),
            execution,
            replay,
            diagnostics,
            signed,
            hooks: LogoutHooks::default(),
            logout_page: Box::new(signed_out),
            observer: Observer::default(),
        })
    }

    /// Mount metadata, Redirect login and POST ACS at the configured public path.
    /// For login only, use [LoginOptions::without_single_logout_service]. Otherwise,
    /// register logout separately or use [Self::routes_with_logout].
    ///
    /// # Errors
    /// Rejects a prefix with empty segments or characters outside the URL unreserved set.
    pub fn routes<F, Fut>(
        self: &Arc<Self>,
        sign_in: F,
    ) -> std::result::Result<BoxedFilter<(Response,)>, SamlError>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        self.mount(self.login_routes(sign_in))
    }

    fn login_routes<F, Fut>(self: &Arc<Self>, sign_in: F) -> BoxedFilter<(Response,)>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        self.metadata()
            .or(self.login())
            .unify()
            .or(self.acs(sign_in))
            .unify()
            .boxed()
    }

    /// Add the configured peer logout method to [Self::routes]. Register local logout separately.
    ///
    /// # Errors
    /// Rejects an omitted logout service or an invalid [Self::routes] prefix.
    pub fn routes_with_logout<F, Fut>(
        self: &Arc<Self>,
        sign_in: F,
    ) -> std::result::Result<BoxedFilter<(Response,)>, SamlError>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        if !self.options.publishes_single_logout_service() {
            return Err(SamlError::MissingMetadata("SingleLogoutService".into()));
        }
        self.mount(self.login_routes(sign_in).or(self.slo()).unify().boxed())
    }

    fn mount(
        &self,
        mut routes: BoxedFilter<(Response,)>,
    ) -> std::result::Result<BoxedFilter<(Response,)>, SamlError> {
        let path = saml_rs_web::route_prefix(&self.base)?;
        for segment in path[1..].rsplit('/') {
            routes = warp::path(segment.to_owned()).and(routes).boxed();
        }
        Ok(warp::path::full()
            .and(warp::path::peek())
            .and_then(
                |actual: warp::path::FullPath, remaining: warp::path::Peek| {
                    let matches = actual.as_str().strip_prefix('/') == Some(remaining.as_str());
                    async move { matches.then_some(()).ok_or_else(warp::reject::not_found) }
                },
            )
            .untuple_one()
            .and(routes)
            .boxed())
    }

    /// Publish SP metadata.
    pub fn metadata(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        warp::path!("metadata")
            .and(warp::get())
            .map(move || {
                metadata(
                    state
                        .signed
                        .as_deref()
                        .unwrap_or_else(|| state.sp.metadata_xml()),
                )
            })
            .boxed()
    }

    /// Start Redirect login with an optional local return_to path.
    pub fn login(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        self.login_with(StartSso::redirect())
    }

    /// Start a login with the host's authentication and binding options.
    /// A fresh correlation token replaces any supplied RelayState.
    pub fn login_with(self: &Arc<Self>, options: StartSso) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        warp::path!("login")
            .and(warp::get())
            .and(query())
            .then(move |raw| {
                let state = state.clone();
                let options = options.clone();
                async move {
                    let result = state.start(raw, options).await;
                    reply(state.complete(Stage::Login, result, Outcome::Started))
                }
            })
            .boxed()
    }

    async fn start(self: &Arc<Self>, raw: String, options: StartSso) -> Exchange<Response> {
        let mut paths = form_urlencoded::parse(raw.as_bytes())
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v);
        let path = paths.next().unwrap_or("/".into());
        if paths.next().is_some() || path.contains('\u{fffd}') || path.len() > 4096 {
            return Err(invalid(()).into());
        }
        saml_rs_web::local_return(&self.base, &path).map_err(invalid)?;
        let permit = self.permit()?;
        let key = relay()?;
        let app = self.clone();
        let nonce = key.clone();
        let started = spawn_blocking(move || {
            let _permit = permit;
            app.artifacts.start(
                app.options,
                app.base.as_str(),
                &app.sp,
                &app.idp.current(),
                options,
                nonce,
            )
        })
        .await
        .map_err(internal)?
        .map_err(Failure::start)?;
        save(
            self.sp.now(),
            &self.logins,
            key,
            (started.pending.into_snapshot(), path.into_owned()),
            outbound(&started.outbound, local_http(&self.base))?,
        )
        .await
    }

    /// Consume a correlated POST once and pass the verified session to the host.
    ///
    /// Mount at the configured prefix. Failures return replies and never reject into other routes.
    pub fn acs<F, Fut>(self: &Arc<Self>, sign_in: F) -> BoxedFilter<(Response,)>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        self.consumer("acs", Binding::Post, sign_in)
    }

    /// Receive a correlated SimpleSign response at `/simple-sign`.
    ///
    /// # Errors
    /// Fails unless SimpleSign is enabled.
    pub fn simple_sign_acs<F, Fut>(
        self: &Arc<Self>,
        sign_in: F,
    ) -> std::result::Result<BoxedFilter<(Response,)>, SamlError>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        if !self.options.simple_sign() {
            return Err(SamlError::Invalid("SimpleSign is disabled".into()));
        }
        Ok(self.consumer("simple-sign", Binding::SimpleSign, sign_in))
    }

    /// Answer request artifact resolution at `/resolve`. The host must insert an
    /// [`crate::AuthenticatedSoapPeer`] request extension after authenticating the TLS client.
    pub fn resolve(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        super::soap::filter(
            self.limits,
            Some(self.execution.clone()),
            move |path, peer, body| {
                let peer = peer
                    .ok_or_else(|| SamlError::Invalid("missing authenticated SOAP peer".into()))?;
                state
                    .artifacts
                    .answer(&state.sp, &state.idp.current(), path, peer, body)
            },
        )
    }

    /// Consume a correlated artifact by GET or POST at `/artifact`.
    ///
    /// # Errors
    /// Fails unless response artifacts are enabled.
    pub fn artifact_acs<F, Fut>(
        self: &Arc<Self>,
        sign_in: F,
    ) -> std::result::Result<BoxedFilter<(Response,)>, SamlError>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        if !self.artifacts.responses() {
            return Err(SamlError::Invalid("response artifacts are disabled".into()));
        }
        let input = super::form::artifact(format!("{}/artifact", self.base.path()), self.limits);
        Ok(self.callback("artifact", input, sign_in))
    }

    fn consumer<F, Fut>(
        self: &Arc<Self>,
        leaf: &'static str,
        binding: Binding,
        sign_in: F,
    ) -> BoxedFilter<(Response,)>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        let input = form(format!("{}/{leaf}", self.base.path()), binding, self.limits)
            .map(|input: Result<_>| {
                input.map(|(headers, message)| (headers, Login::Message(message)))
            })
            .boxed();
        self.callback(leaf, input, sign_in)
    }

    fn callback<F, Fut>(
        self: &Arc<Self>,
        leaf: &'static str,
        input: BoxedFilter<(Input<SsoResponse>,)>,
        sign_in: F,
    ) -> BoxedFilter<(Response,)>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        let state = self.clone();
        let callback = input
            .then(move |input| {
                let state = state.clone();
                let sign_in = sign_in.clone();
                async move {
                    let result = Self::consume(state.clone(), leaf, input).await;
                    match state.complete(Stage::Acs, result, Outcome::Verified) {
                        Ok((login, clear)) => {
                            let mut response = sign_in(login).await;
                            response.headers_mut().append(header::SET_COOKIE, clear);
                            response
                        }
                        Err(status) => status.into_response(),
                    }
                }
            })
            .recover(self.recover(Stage::Acs))
            .unify();
        warp::path(leaf)
            .and(warp::path::end())
            .and(callback)
            .boxed()
    }

    async fn consume(
        state: Arc<Self>,
        leaf: &str,
        input: Input<SsoResponse>,
    ) -> Exchange<(VerifiedLogin, header::HeaderValue)> {
        let (req, input) = input?;
        let permit = state.permit()?;
        let ((snapshot, path), clear): ((PendingAuthnRequestSnapshot, String), _) = take(
            state.sp.now(),
            &state.logins,
            &req,
            input.relay().map_err(invalid)?,
        )
        .await?;
        let pending = PendingAuthnRequest::from_snapshot(snapshot).map_err(invalid)?;
        let target = saml_rs_web::local_return(&state.base, &path).map_err(invalid)?;
        let endpoint = EndpointUrl::try_new(format!("{}/{leaf}", state.base)).map_err(internal)?;
        if pending.acs().location() != &endpoint {
            return Err(Failure::correlation(StatusCode::BAD_REQUEST));
        }
        let session = spawn_blocking(move || {
            let _permit = permit;
            let idp = state.idp.current();
            let mut cache = state.replay.cache();
            let input = input.inbound(&state.sp, &idp, &state.artifacts, cache.as_mut())?;
            let outstanding = state.hooks.outstanding()?;
            state.sp.finish_sso_with_outstanding_logout(
                &idp,
                &pending,
                input,
                state
                    .execution
                    .validation(&state.sp, cache.as_mut(), endpoint),
                &outstanding,
            )
        })
        .await
        .map_err(internal)?
        .map_err(|err| {
            if err.status().is_some() {
                Failure {
                    status: StatusCode::FORBIDDEN,
                    outcome: Outcome::failure(&err),
                }
            } else {
                Failure::validation(err)
            }
        })?;
        Ok((VerifiedLogin { session, target }, clear))
    }

    /// Receive IdP-initiated POSTs at `/unsolicited` under a separate account policy.
    /// This flow has no browser correlation. The host chooses the destination.
    ///
    /// # Errors
    /// Fails unless unsolicited login is enabled.
    pub fn unsolicited_acs<F, Fut>(
        self: &Arc<Self>,
        sign_in: F,
    ) -> std::result::Result<BoxedFilter<(Response,)>, SamlError>
    where
        F: Fn(SsoSession) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        if !self.options.unsolicited() {
            return Err(SamlError::Invalid("unsolicited login is disabled".into()));
        }
        let state = self.clone();
        let callback = form(
            format!("{}/unsolicited", self.base.path()),
            Binding::Post,
            self.limits,
        )
        .then(move |input: Result<(HeaderMap, Inbound<SsoResponse>)>| {
            let state = state.clone();
            let sign_in = sign_in.clone();
            async move {
                let (input, permit) =
                    match input.and_then(|(_, message)| Ok((message, state.permit()?))) {
                        Ok(pair) => pair,
                        Err(status) => {
                            state.observer.emit(Stage::Acs, Outcome::Failed);
                            return status.into_response();
                        }
                    };
                let observer = state.clone();
                let result = spawn_blocking(move || {
                    let _permit = permit;
                    let mut replay = state.replay.cache();
                    let endpoint = EndpointUrl::try_new(format!("{}/unsolicited", state.base))
                        .map_err(internal)?;
                    let outstanding = state.hooks.outstanding().map_err(Failure::validation)?;
                    let validation =
                        state
                            .execution
                            .validation(&state.sp, replay.as_mut(), endpoint);
                    state
                        .sp
                        .accept_unsolicited_sso_with_outstanding_logout(
                            &state.idp.current(),
                            input,
                            validation,
                            &outstanding,
                        )
                        .map_err(Failure::validation)
                })
                .await
                .map_err(|err| Failure::from(internal(err)))
                .and_then(std::convert::identity);
                match observer.complete(Stage::Acs, result, Outcome::Verified) {
                    Ok(session) => sign_in(session).await,
                    Err(status) => status.into_response(),
                }
            }
        })
        .recover(self.recover(Stage::Acs))
        .unify();
        Ok(warp::path!("unsolicited").and(callback).boxed())
    }

    /// Set the session store and completion callback for this connection.
    #[must_use]
    pub fn with_logout_hooks(mut self, hooks: LogoutHooks) -> Self {
        self.hooks = hooks;
        self
    }

    /// Render the response after verified, complete SP-initiated logout.
    ///
    /// The callback receives the validated local return URL, or `None` if the
    /// caller supplied no path. By default Warp redirects to that URL or
    /// returns `Signed out`. The adapter appends the attempt clearing cookie.
    #[must_use]
    pub fn on_logout_complete(
        mut self,
        render: impl Fn(Option<Url>) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.logout_page = Box::new(render);
        self
    }

    /// Mount a same-origin POST at `/logout`. Resolve and revoke the session
    /// from the headers on a blocking worker. Return its subject to start
    /// federated logout, or `None` for local logout. The adapter appends the
    /// clearing cookie after revocation even if the peer exchange cannot start.
    pub fn local_logout<F>(
        self: &Arc<Self>,
        clear: header::HeaderValue,
        revoke: F,
    ) -> BoxedFilter<(Response,)>
    where
        F: Fn(HeaderMap) -> std::result::Result<Option<LogoutSubject>, crate::StoreError>
            + Send
            + Sync
            + Clone
            + 'static,
    {
        let state = self.clone();
        let callback = warp::post()
            .and(warp::path::full())
            .and(query())
            .and(warp::header::headers_cloned())
            .then(
                move |path: warp::path::FullPath, raw: String, headers: HeaderMap| {
                    let state = state.clone();
                    let revoke = revoke.clone();
                    let clear = clear.clone();
                    async move {
                        let fail = |status: StatusCode, outcome| {
                            state.observer.emit(Stage::Logout, outcome);
                            status.into_response()
                        };
                        if path.as_str() != format!("{}/logout", state.base.path()) {
                            return fail(StatusCode::BAD_REQUEST, Outcome::Failed);
                        }
                        let origin = state.base.origin().ascii_serialization();
                        if !headers.get_all(header::ORIGIN).iter().eq([origin.as_str()]) {
                            return fail(StatusCode::FORBIDDEN, Outcome::Failed);
                        }
                        let Ok(target) = saml_rs_web::logout_return(&state.base, &raw) else {
                            return fail(StatusCode::BAD_REQUEST, Outcome::Failed);
                        };
                        let subject = match spawn_blocking(move || revoke(headers)).await {
                            Ok(Ok(subject)) => subject,
                            Ok(Err(_)) => {
                                return fail(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    Outcome::StorageFailed,
                                )
                            }
                            Err(_) => {
                                return fail(StatusCode::SERVICE_UNAVAILABLE, Outcome::Failed)
                            }
                        };
                        let (result, outcome) = match subject {
                            Some(subject) => {
                                (state.start_logout(subject, target).await, Outcome::Started)
                            }
                            None => (
                                saml_rs_web::local_return(
                                    &state.base,
                                    target.as_deref().unwrap_or("/"),
                                )
                                .map_err(invalid)
                                .map(|url| signed_out(Some(url)))
                                .map_err(Failure::from),
                                Outcome::LocalLogout,
                            ),
                        };
                        let mut response = reply(state.complete(Stage::Logout, result, outcome));
                        response.headers_mut().append(header::SET_COOKIE, clear);
                        response
                    }
                },
            )
            .recover(self.recover(Stage::Logout))
            .unify();
        warp::path!("logout").and(callback).boxed()
    }

    /// After revoking the local session, start federated logout for its subject.
    ///
    /// # Errors
    /// Returns an error if the request cannot be signed, delivered or stored.
    pub async fn logout(self: &Arc<Self>, subject: LogoutSubject) -> Result<Response> {
        self.complete(
            Stage::Logout,
            self.start_logout(subject, None).await,
            Outcome::Started,
        )
    }

    async fn start_logout(
        self: &Arc<Self>,
        subject: LogoutSubject,
        target: Option<String>,
    ) -> Exchange<Response> {
        let permit = self.permit()?;
        let key = relay()?;
        let app = self.clone();
        let nonce = key.clone();
        let started = spawn_blocking(move || {
            let _permit = permit;
            saml_rs_web::start_logout(
                &app.sp,
                &app.idp.current(),
                &subject,
                nonce,
                app.options.logout_binding(),
            )
        })
        .await
        .map_err(internal)?
        .map_err(Failure::start)?;
        save(
            self.sp.now(),
            &self.logouts,
            key,
            LogoutAttempt {
                snapshot: started.pending.into_snapshot(),
                path: target,
            },
            outbound(&started.outbound, local_http(&self.base))?,
        )
        .await
    }

    /// Verify logout responses and handle signed IdP requests at `/slo`.
    pub fn slo(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        let path = format!("{}/slo", state.base.path());
        let binding = self.options.logout_binding();
        let input = if binding == LogoutBinding::Redirect {
            warp::get()
                .and(warp::path::full())
                .and(query())
                .and(warp::header::headers_cloned())
                .map(move |actual: warp::path::FullPath, raw: String, req| {
                    if actual.as_str() != path {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    Ok((req, LogoutMessage::redirect(&raw).map_err(invalid)?))
                })
                .boxed()
        } else {
            super::form::fields(self.limits, path)
                .map(move |fields: Result<_>| {
                    let (req, fields) = fields?;
                    Ok((req, LogoutMessage::form(binding, fields).map_err(invalid)?))
                })
                .boxed()
        };
        let callback = input
            .then(move |input| {
                let state = state.clone();
                async move {
                    let (response, outcome) = state
                        .clone()
                        .receive_logout(input)
                        .await
                        .unwrap_or_else(|error| (error.status.into_response(), error.outcome));
                    state.observer.emit(Stage::Slo, outcome);
                    response
                }
            })
            .recover(self.recover(Stage::Slo))
            .unify();
        warp::path!("slo").and(callback).boxed()
    }

    async fn receive_logout(
        self: Arc<Self>,
        input: Result<(HeaderMap, LogoutMessage)>,
    ) -> Exchange<(Response, Outcome)> {
        let (req, message) = input?;
        let permit = self.permit()?;
        let endpoint = EndpointUrl::try_new(format!("{}/slo", self.base)).map_err(internal)?;
        let input = match message {
            LogoutMessage::Response(input) => input,
            LogoutMessage::Request(input) => {
                return spawn_blocking(move || {
                    let _permit = permit;
                    let (response, outcome) = self
                        .hooks
                        .answer(
                            self.sp.identity_provider(&self.idp.current()),
                            self.execution.validation(
                                &self.sp,
                                self.replay.cache().as_mut(),
                                endpoint,
                            ),
                            self.options.logout_binding(),
                            input,
                        )
                        .map_err(Failure::validation)?;
                    Ok((outbound(&response, local_http(&self.base))?, outcome))
                })
                .await
                .map_err(internal)?;
            }
        };
        let (pending, clear): (LogoutAttempt<PendingLogoutRequestSnapshot>, _) = take(
            self.sp.now(),
            &self.logouts,
            &req,
            input.unverified_relay_state().map_err(invalid)?,
        )
        .await?;
        let result = spawn_blocking(move || {
            let _permit = permit;
            let request = PendingLogoutRequest::from_snapshot(pending.snapshot).map_err(invalid)?;
            let partial = self
                .execution
                .finish_logout(
                    &self.sp,
                    &self.idp.current(),
                    self.replay.cache().as_mut(),
                    endpoint,
                    &request,
                    input,
                )
                .map_err(Failure::validation)?;
            if partial {
                return Err(Failure {
                    status: StatusCode::FORBIDDEN,
                    outcome: Outcome::PartialLogout,
                });
            }
            let target = pending
                .path
                .as_deref()
                .map(|path| saml_rs_web::local_return(&self.base, path))
                .transpose()
                .map_err(invalid)?;
            self.hooks.completed();
            Ok((self.logout_page)(target))
        })
        .await
        .map_err(internal)?;
        let (mut response, outcome) = match result {
            Ok(response) => (response, Outcome::Verified),
            Err(error) => (error.status.into_response(), error.outcome),
        };
        response.headers_mut().append(header::SET_COOKIE, clear);
        Ok((response, outcome))
    }
}

fn signed_out(target: Option<Url>) -> Response {
    match target {
        Some(url) => {
            warp::reply::with_header(StatusCode::SEE_OTHER, header::LOCATION, url.as_str())
                .into_response()
        }
        None => "Signed out".into_response(),
    }
}

type Recovery = std::future::Ready<std::result::Result<Response, Infallible>>;

pub(super) fn callback_error(err: warp::Rejection) -> Recovery {
    let status = if err.find::<warp::reject::MethodNotAllowed>().is_some() {
        StatusCode::METHOD_NOT_ALLOWED
    } else {
        StatusCode::BAD_REQUEST
    };
    std::future::ready(Ok(status.into_response()))
}
