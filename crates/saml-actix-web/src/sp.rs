use super::{
    artifact,
    event::{complete, Failure},
    form, internal, invalid, local_http, metadata, outbound,
    pending::{relay, save, take},
    storage_unavailable, AuthenticatedSoapPeer, Event, Input, LoginOptions, Outcome, Replay,
    SpArtifacts, Stage,
};
use actix_web::{
    error::{ErrorBadRequest, ErrorForbidden},
    http::header,
    web, HttpRequest, HttpResponse, HttpResponseBuilder, Result,
};
use saml_rs::{
    constants::Binding, Credentials, EndpointUrl, IdpDescriptor, LogoutBinding, LogoutSubject,
    PendingAuthnRequest, PendingLogoutRequest, PendingLogoutRequestSnapshot, SamlError,
    ServiceProvider, SsoSession, StartSso,
};
use saml_web::{
    Attempts, Execution, LoginAttempt, LogoutAttempt, LogoutHooks, LogoutMessage, Observer, Permit,
};
use url::{form_urlencoded, Url};

/// A verified SAML session and its server-side return target.
pub struct VerifiedLogin {
    context_id: Option<String>,
    session: SsoSession,
    target: Url,
}

impl VerifiedLogin {
    /// Private ID supplied at login. Check that the verified account still owns the operation.
    pub fn context_id(&self) -> Option<&str> {
        self.context_id.as_deref()
    }

    /// Check local account access against this session before granting access.
    pub fn session(&self) -> &SsoSession {
        &self.session
    }

    /// Build a 303 response to the original local URL.
    pub fn redirect(&self) -> HttpResponseBuilder {
        let mut response = HttpResponse::SeeOther();
        response.insert_header((header::LOCATION, self.target.as_str()));
        response
    }
}

/// A service provider with bounded, configurable pending and replay stores.
pub struct Sp {
    artifacts: SpArtifacts,
    base: Url,
    options: LoginOptions,
    sp: ServiceProvider,
    diagnostics: saml_web::SpDiagnostics,
    signed: Option<String>,
    idp: saml_web::TrustedIdp,
    connection: Option<String>,
    logins: Attempts,
    logouts: Attempts,
    replay: Replay,
    artifact_replay: Replay,
    execution: Execution,
    hooks: LogoutHooks,
    logout_page: Box<dyn Fn(Option<Url>) -> HttpResponse + Send + Sync>,
    observer: Observer,
}

impl Sp {
    fn acquire(&self) -> Result<Permit> {
        self.execution.try_acquire().ok_or_else(busy)
    }

    /// Observe each completed SP login and logout route synchronously.
    /// ACS verification precedes the host handler. Keep the callback short and panic-free.
    #[must_use]
    pub fn on_event(mut self, observe: impl Fn(Event) + Send + Sync + 'static) -> Self {
        self.observer = Observer::new(observe);
        self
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
    /// use saml_actix_web::{Deployment, Sp};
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
    /// Received artifacts use [`SpArtifacts::replay_cache`] instead.
    #[must_use]
    pub fn with_stores(
        mut self,
        pending: impl crate::PendingStore + 'static,
        replay: impl saml_rs::ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
        self.diagnostics.set_stores(&pending, &replay);
        let pending = std::sync::Arc::new(pending);
        self.logins.use_store(pending.clone());
        self.logouts.use_store(pending);
        self.replay = Replay::new(replay);
        self
    }

    /// Mount the SP at an HTTPS URL without a trailing slash. Loopback also accepts HTTP.
    ///
    /// # Errors
    /// Rejects invalid URLs and credentials.
    pub fn new(base: Url, idp: IdpDescriptor, credentials: Credentials) -> Result<Self> {
        Self::with_login_options(base, idp, credentials, LoginOptions::default())
    }

    /// Publish the additional callbacks selected by the host.
    ///
    /// # Errors
    /// Rejects invalid URLs and credentials.
    pub fn with_login_options(
        base: Url,
        idp: IdpDescriptor,
        credentials: Credentials,
        options: LoginOptions,
    ) -> Result<Self> {
        Self::with_artifacts(base, idp, credentials, options, SpArtifacts::default())
    }

    /// Enable HTTP-Artifact for requests or responses alongside the selected login options.
    ///
    /// # Errors
    /// Rejects invalid mount URLs, credentials and artifact settings.
    pub fn with_artifacts(
        base: Url,
        idp: IdpDescriptor,
        credentials: Credentials,
        options: LoginOptions,
        artifacts: SpArtifacts,
    ) -> Result<Self> {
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
    ) -> Result<Self> {
        if !(base.scheme() == "https" || local_http(&base))
            || base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(ErrorBadRequest("Invalid SP base URL"));
        }
        let saml_web::MountedSp {
            sp,
            options,
            artifacts,
            diagnostics,
            signed,
            replay,
            artifact_replay,
            execution,
            custom_entity,
            ..
        } = saml_web::MountedSp::new(base.as_str(), setup.into(), crate::REPLAY_LIMIT)
            .map_err(internal)?;
        Ok(Self {
            options,
            artifacts,
            logins: Attempts::new(
                env!("CARGO_PKG_NAME"),
                base.as_str(),
                idp.entity_id().as_str(),
                "acs",
                std::sync::Arc::new(crate::MemoryStore::new(4096)),
            )
            .for_entity(custom_entity.as_deref())
            .with_lifetime(execution.pending_lifetime()),
            logouts: Attempts::new(
                env!("CARGO_PKG_NAME"),
                base.as_str(),
                idp.entity_id().as_str(),
                "slo",
                std::sync::Arc::new(crate::MemoryStore::new(4096)),
            )
            .for_entity(custom_entity.as_deref())
            .with_lifetime(execution.pending_lifetime()),
            base,
            sp,
            idp: saml_web::TrustedIdp::new(idp),
            connection: None,
            execution,
            replay,
            artifact_replay,
            diagnostics,
            signed,
            hooks: LogoutHooks::default(),
            logout_page: Box::new(signed_out),
            observer: Observer::default(),
        })
    }

    /// Build a scope per worker with metadata, Redirect login and POST ACS.
    /// Mount at the app root. The host handler must call [Self::acs].
    /// For login only, use [LoginOptions::without_single_logout_service]. Otherwise,
    /// register logout separately or use [Self::routes_with_logout].
    ///
    /// # Errors
    /// Rejects a prefix with empty segments or characters outside the URL unreserved set.
    pub fn routes<H, Args>(
        state: web::Data<Self>,
        acs: H,
    ) -> Result<impl Fn() -> actix_web::Scope + Clone>
    where
        H: actix_web::Handler<Args>,
        Args: actix_web::FromRequest + 'static,
        H::Output: actix_web::Responder + 'static,
    {
        let path = saml_web::route_prefix(&state.base)
            .map_err(ErrorBadRequest)?
            .to_owned();
        Ok(move || {
            let prefix = path.clone();
            web::scope(&path)
                .guard(actix_web::guard::fn_guard(move |ctx| {
                    ctx.head()
                        .uri
                        .path()
                        .rsplit_once('/')
                        .is_some_and(|(parent, _)| parent == prefix)
                }))
                .app_data(state.clone())
                .route("/metadata", web::get().to(Self::metadata))
                .route("/login", web::get().to(Self::login))
                .route("/acs", web::post().to(acs.clone()))
        })
    }

    /// Add the configured peer logout method to [Self::routes]. Register local logout separately.
    ///
    /// # Errors
    /// Rejects an omitted logout service or an invalid [Self::routes] prefix.
    pub fn routes_with_logout<H, Args>(
        state: web::Data<Self>,
        acs: H,
    ) -> Result<impl Fn() -> actix_web::Scope + Clone>
    where
        H: actix_web::Handler<Args>,
        Args: actix_web::FromRequest + 'static,
        H::Output: actix_web::Responder + 'static,
    {
        if !state.options.publishes_single_logout_service() {
            return Err(ErrorBadRequest("SingleLogoutService is disabled"));
        }
        let binding = state.options.logout_binding();
        let routes = Self::routes(state, acs)?;
        Ok(move || {
            let slo = if binding == LogoutBinding::Redirect {
                web::get().to(Self::slo)
            } else {
                web::post().to(Self::slo_form)
            };
            routes().route("/slo", slo)
        })
    }

    /// Publish SP metadata.
    pub async fn metadata(state: web::Data<Self>) -> HttpResponse {
        metadata(
            state
                .signed
                .as_deref()
                .unwrap_or_else(|| state.sp.metadata_xml()),
        )
    }

    /// Start a Redirect login with an optional local return_to path.
    ///
    /// # Errors
    /// Rejects nonlocal paths, signing errors and store exhaustion.
    pub async fn login(state: web::Data<Self>, req: HttpRequest) -> Result<HttpResponse> {
        Self::login_with(state, req, StartSso::redirect()).await
    }

    /// Start a browser login with host-selected authentication and binding options.
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Rejects unsafe return paths, unsupported bindings and failures to sign or store the request.
    pub async fn login_with(
        state: web::Data<Self>,
        req: HttpRequest,
        options: StartSso,
    ) -> Result<HttpResponse> {
        Self::login_attempt(state, req, options, None).await
    }

    /// Start login with a private, host-selected operation ID of 1 to 1024 bytes.
    ///
    /// # Errors
    /// Rejects invalid IDs and the same failures as [Self::login_with].
    pub async fn login_with_context(
        state: web::Data<Self>,
        req: HttpRequest,
        options: StartSso,
        context_id: String,
    ) -> Result<HttpResponse> {
        Self::login_attempt(state, req, options, Some(context_id)).await
    }

    async fn login_attempt(
        state: web::Data<Self>,
        req: HttpRequest,
        options: StartSso,
        context_id: Option<String>,
    ) -> Result<HttpResponse> {
        let result = Self::start_login(&state, req, options, context_id).await;
        complete(
            &state.observer,
            Stage::Login,
            result.map(|response| (response, Outcome::Started)),
        )
    }

    async fn start_login(
        state: &web::Data<Self>,
        req: HttpRequest,
        options: StartSso,
        context_id: Option<String>,
    ) -> Result<HttpResponse, Failure> {
        if context_id
            .as_deref()
            .is_some_and(|id| !saml_web::valid_context_id(id))
        {
            return Err(invalid(()).into());
        }
        let query = form_urlencoded::parse(req.query_string().as_bytes());
        let path = query
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v)
            .next()
            .unwrap_or("/".into());
        if path.len() > 4096 {
            return Err(invalid(()).into());
        }
        saml_web::local_return(&state.base, &path).map_err(invalid)?;
        let permit = state.acquire()?;
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = web::block(move || {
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
        .map_err(|err| Failure::saml(err, login_start_error))?;
        save(
            state.sp.now(),
            &state.logins,
            key,
            LoginAttempt(
                started.pending.into_snapshot(),
                path.into_owned(),
                context_id,
            ),
            outbound(&started.outbound, local_http(&state.base))?,
        )
        .await
    }

    /// Consume a correlated POST once and pass the verified session to the host.
    ///
    /// # Errors
    /// Returns an error on missing correlation, invalid responses or host failure.
    pub async fn acs(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        Self::finish(
            state,
            req,
            form(req, fields, Binding::Post).map(Input::Message),
            "acs",
            sign_in,
        )
        .await
    }

    /// Consume a correlated SimpleSign response at the enabled `/simple-sign` endpoint.
    ///
    /// # Errors
    /// Rejects disabled or misrouted callbacks, missing correlation and invalid responses.
    pub async fn simple_sign_acs(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        let input = if state.options.simple_sign() {
            form(req, fields, Binding::SimpleSign).map(Input::Message)
        } else {
            Err(invalid(()))
        };
        Self::finish(state, req, input, "simple-sign", sign_in).await
    }

    /// Accept IdP-initiated POST at `/unsolicited` under a separate account policy.
    /// This flow lacks browser correlation. RelayState never selects a return target.
    ///
    /// # Errors
    /// Rejects disabled or misrouted callbacks, invalid responses and replays.
    pub async fn unsolicited_acs(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        decide: impl AsyncFnOnce(SsoSession) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        let observer = state.observer.clone();
        let result = async {
            if !state.options.unsolicited()
                || req.path() != format!("{}/unsolicited", state.base.path())
            {
                return Err(invalid(()).into());
            }
            let input = form(req, fields, Binding::Post)?;
            let permit = state.acquire()?;
            let session = web::block(move || {
                let _permit = permit;
                let idp = state.idp.current();
                let outstanding = state.hooks.outstanding()?;
                let endpoint = EndpointUrl::try_new(format!("{}/unsolicited", state.base))?;
                state.sp.accept_unsolicited_sso_with_outstanding_logout(
                    &idp,
                    input,
                    state
                        .execution
                        .validation(&state.sp, state.replay.cache().as_mut(), endpoint),
                    &outstanding,
                )
            })
            .await
            .map_err(internal)?
            .map_err(|err| Failure::saml(err, receive_error))?;
            Ok((session, Outcome::Verified))
        }
        .await;
        let session = complete(&observer, Stage::Acs, result)?;
        decide(session).await
    }

    /// Resolve a correlated GET or POST artifact before signing in.
    ///
    /// # Errors
    /// Rejects missing correlation, failed resolution and invalid responses.
    pub async fn artifact_acs(
        state: web::Data<Self>,
        req: &HttpRequest,
        payload: web::Payload,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        let input = if state.artifacts.responses() {
            artifact::read(req, payload).await.map(Input::Artifact)
        } else {
            Err(invalid(()))
        };
        Self::finish(state, req, input, "artifact", sign_in).await
    }

    /// Answer a SOAP request for a request artifact. Insert the authenticated
    /// peer into request extensions after verifying the transport identity.
    ///
    /// # Errors
    /// Rejects unauthenticated peers, invalid requests and resolution failures.
    pub async fn resolve(
        state: web::Data<Self>,
        req: HttpRequest,
        payload: web::Payload,
        peer: Option<web::ReqData<AuthenticatedSoapPeer>>,
    ) -> Result<HttpResponse> {
        let peer = peer
            .ok_or_else(|| ErrorForbidden("Missing SOAP peer"))?
            .into_inner();
        let body = artifact::soap_body(&req, payload).await?;
        let permit = state.acquire()?;
        artifact::answer(req, body, move |path, body| {
            let _permit = permit;
            state
                .artifacts
                .answer(&state.sp, &state.idp.current(), path, &peer, body)
        })
        .await
    }

    async fn finish(
        state: web::Data<Self>,
        req: &HttpRequest,
        input: Result<Input<saml_rs::SsoResponse>>,
        leaf: &str,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        let observer = state.observer.clone();
        let result = Self::verify(state, req, input, leaf).await;
        let (login, clear) = complete(
            &observer,
            Stage::Acs,
            result.map(|value| (value, Outcome::Verified)),
        )?;
        let mut response = sign_in(login).await?;
        response.headers_mut().append(header::SET_COOKIE, clear);
        Ok(response)
    }

    async fn verify(
        state: web::Data<Self>,
        req: &HttpRequest,
        input: Result<Input<saml_rs::SsoResponse>>,
        leaf: &str,
    ) -> Result<(VerifiedLogin, header::HeaderValue), Failure> {
        let input = input?;
        if req.path() != format!("{}/{leaf}", state.base.path()) {
            return Err(invalid(()).into());
        }
        let relay = input.relay().map_err(invalid)?;
        let endpoint = EndpointUrl::try_new(format!("{}/{leaf}", state.base)).map_err(internal)?;
        let permit = input.admit(&state.execution).ok_or_else(busy)?;
        let (LoginAttempt(snapshot, path, context_id), clear) =
            take(state.sp.now(), &state.logins, req, relay).await?;
        let pending = PendingAuthnRequest::from_snapshot(snapshot).map_err(invalid)?;
        let target = saml_web::local_return(&state.base, &path).map_err(invalid)?;
        if pending.acs().location() != &endpoint {
            return Err(Failure::correlation(invalid(())));
        }
        let session = web::block(move || {
            let _permit = permit;
            let idp = state.idp.current();
            let mut cache = state.replay.cache();
            let input = input.inbound(
                &state.sp,
                &idp,
                &state.artifacts,
                state.artifact_replay.cache().as_mut(),
            )?;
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
            Failure::saml(err, |err| {
                if err.status().is_some() {
                    ErrorForbidden("Login refused")
                } else {
                    receive_error(err)
                }
            })
        })?;
        Ok((
            VerifiedLogin {
                session,
                target,
                context_id,
            },
            clear,
        ))
    }

    /// Render the response after verified, complete SP-initiated logout.
    ///
    /// The callback receives the validated local return URL, or `None` without
    /// a return path. By default the browser follows that URL or sees `Signed out`.
    /// The adapter appends the cookie that clears the consumed attempt.
    #[must_use]
    pub fn on_logout_complete(
        mut self,
        render: impl Fn(Option<Url>) -> HttpResponse + Send + Sync + 'static,
    ) -> Self {
        self.logout_page = Box::new(render);
        self
    }

    /// Use the host's session store for this connection's logout and login checks.
    #[must_use]
    pub fn with_logout_hooks(mut self, hooks: LogoutHooks) -> Self {
        self.hooks = hooks;
        self
    }

    /// Revoke the local session on a same-origin POST to `/logout`.
    /// Return its subject to start federated logout or `None` to finish locally.
    /// Once revocation succeeds, even a failed start returns an HTTP response
    /// so the host can expire its session cookie.
    ///
    /// # Errors
    /// Rejects invalid requests and return paths before calling the host.
    /// Propagates errors from the host's revocation callback.
    pub async fn local_logout(
        state: web::Data<Self>,
        req: &HttpRequest,
        revoke: impl AsyncFnOnce() -> Result<Option<LogoutSubject>>,
    ) -> Result<HttpResponse> {
        let result = async {
            if req.method() != actix_web::http::Method::POST
                || req.path() != format!("{}/logout", state.base.path())
            {
                return Err(invalid(()).into());
            }
            let expected = state.base.origin().ascii_serialization();
            if !req
                .headers()
                .get_all(header::ORIGIN)
                .map(|v| v.as_bytes())
                .eq([expected.as_bytes()])
            {
                return Err(ErrorForbidden("Same-origin POST required").into());
            }
            let path = saml_web::logout_return(&state.base, req.query_string()).map_err(invalid)?;
            let Some(subject) = revoke().await? else {
                let target = saml_web::local_return(&state.base, path.as_deref().unwrap_or("/"))
                    .map_err(invalid)?;
                let response = HttpResponse::SeeOther()
                    .insert_header((header::LOCATION, target.as_str()))
                    .finish();
                return Ok((response, Outcome::LocalLogout));
            };
            Ok(Self::start_logout(&state, subject, path)
                .await
                .unwrap_or_else(Failure::into_response))
        }
        .await;
        complete(&state.observer, Stage::Logout, result)
    }

    /// After revoking the local session, start federated logout for its subject.
    ///
    /// # Errors
    /// Returns an error if the request cannot be signed, delivered or stored.
    pub async fn logout(state: web::Data<Self>, subject: LogoutSubject) -> Result<HttpResponse> {
        let result = Self::start_logout(&state, subject, None).await;
        complete(&state.observer, Stage::Logout, result)
    }

    async fn start_logout(
        state: &web::Data<Self>,
        subject: LogoutSubject,
        path: Option<String>,
    ) -> Result<(HttpResponse, Outcome), Failure> {
        let permit = state.acquire()?;
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = web::block(move || {
            let _permit = permit;
            saml_web::start_logout(
                &app.sp,
                &app.idp.current(),
                &subject,
                nonce,
                app.options.logout_binding(),
            )
        })
        .await
        .map_err(internal)?
        .map_err(|err| Failure::saml(err, internal))?;
        save(
            state.sp.now(),
            &state.logouts,
            key,
            LogoutAttempt {
                snapshot: started.pending.snapshot(),
                path,
            },
            outbound(&started.outbound, local_http(&state.base))?,
        )
        .await
        .map(|response| (response, Outcome::Started))
    }

    /// Handle a Redirect logout request or response at `/slo`.
    ///
    /// # Errors
    /// Rejects misrouted or invalid messages, missing correlation and partial logout.
    pub async fn slo(state: web::Data<Self>, req: HttpRequest) -> Result<HttpResponse> {
        let observer = state.observer.clone();
        let result = async {
            if req.method() != actix_web::http::Method::GET
                || state.options.logout_binding() != LogoutBinding::Redirect
            {
                return Err(invalid(()).into());
            }
            let message = LogoutMessage::redirect(req.query_string()).map_err(invalid)?;
            Self::receive_logout(state, &req, message).await
        }
        .await;
        complete(&observer, Stage::Slo, result)
    }

    /// Handle POST or SimpleSign logout at `/slo`. Keep duplicate fields in order.
    ///
    /// # Errors
    /// Rejects misrouted or invalid messages, missing correlation and partial logout.
    pub async fn slo_form(
        state: web::Data<Self>,
        req: HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
    ) -> Result<HttpResponse> {
        let observer = state.observer.clone();
        let result = async {
            let binding = state.options.logout_binding();
            if req.method() != actix_web::http::Method::POST
                || !matches!(binding, LogoutBinding::Post | LogoutBinding::SimpleSign)
                || req.uri().query().is_some()
                || req.headers().contains_key(header::CONTENT_ENCODING)
            {
                return Err(invalid(()).into());
            }
            let fields = super::form_fields(fields)?;
            let message = LogoutMessage::form(binding, fields).map_err(invalid)?;
            Self::receive_logout(state, &req, message).await
        }
        .await;
        complete(&observer, Stage::Slo, result)
    }

    async fn receive_logout(
        state: web::Data<Self>,
        req: &HttpRequest,
        message: LogoutMessage,
    ) -> Result<(HttpResponse, Outcome), Failure> {
        if req.path() != format!("{}/slo", state.base.path()) {
            return Err(invalid(()).into());
        }
        let endpoint = EndpointUrl::try_new(format!("{}/slo", state.base)).map_err(internal)?;
        let permit = state.acquire()?;
        let input = match message {
            LogoutMessage::Request(input) => {
                let loopback = local_http(&state.base);
                let (reply, outcome) = web::block(move || {
                    let _permit = permit;
                    state.hooks.answer(
                        state.sp.identity_provider(&state.idp.current()),
                        state.execution.validation(
                            &state.sp,
                            state.replay.cache().as_mut(),
                            endpoint,
                        ),
                        state.options.logout_binding(),
                        input,
                    )
                })
                .await
                .map_err(internal)?
                .map_err(|err| Failure::saml(err, receive_error))?;
                return Ok((outbound(&reply, loopback)?, outcome));
            }
            LogoutMessage::Response(input) => input,
        };
        let (LogoutAttempt { snapshot, path }, clear): (
            LogoutAttempt<PendingLogoutRequestSnapshot>,
            _,
        ) = take(
            state.sp.now(),
            &state.logouts,
            req,
            input.unverified_relay_state().map_err(invalid)?,
        )
        .await?;
        let result = async {
            let pending = PendingLogoutRequest::from_snapshot(snapshot).map_err(invalid)?;
            let target = path
                .map(|path| saml_web::local_return(&state.base, &path))
                .transpose()
                .map_err(invalid)?;
            let worker = state.clone();
            let partial = web::block(move || {
                let _permit = permit;
                let partial = worker.execution.finish_logout(
                    &worker.sp,
                    &worker.idp.current(),
                    worker.replay.cache().as_mut(),
                    endpoint,
                    &pending,
                    input,
                )?;
                if !partial {
                    worker.hooks.completed();
                }
                Ok(partial)
            })
            .await
            .map_err(internal)?
            .map_err(|err| Failure::saml(err, receive_error))?;
            if partial {
                return Err(Failure::partial());
            }
            Ok((state.logout_page)(target))
        }
        .await;
        let mut response =
            result.map_err(|failure: Failure| failure.clear_attempt(clear.clone()))?;
        response.headers_mut().append(header::SET_COOKIE, clear);
        Ok((response, Outcome::Verified))
    }
}

fn signed_out(target: Option<Url>) -> HttpResponse {
    match target {
        Some(url) => HttpResponse::SeeOther()
            .insert_header((header::LOCATION, url.as_str()))
            .finish(),
        None => HttpResponse::Ok().body("Signed out"),
    }
}

fn busy() -> actix_web::Error {
    actix_web::error::ErrorServiceUnavailable("SAML connection busy")
}

fn receive_error(err: SamlError) -> actix_web::Error {
    match err {
        SamlError::ReplayCacheUnavailable { .. } => storage_unavailable(),
        _ => invalid(err),
    }
}

fn login_start_error(err: SamlError) -> actix_web::Error {
    match err {
        SamlError::ArtifactStoreUnavailable { .. } => storage_unavailable(),
        _ => internal(err),
    }
}
