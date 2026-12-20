mod completion;

use crate::{
    endpoint, invalid, metadata, Delivery, Event, LoginOptions, LogoutHooks, Outcome, Query,
    Replay, Result, Stage, StoreError,
};
use crate::{AuthenticatedSoapPeer, SoapRequest, SoapResponse, SpArtifacts};
use completion::{Completion, SloReply};
use rocket::{
    data::{self, Data, FromData},
    get,
    http::{uri::Reference, ContentType, CookieJar, Method, Status},
    post,
    request::{self, FromRequest},
    response::{status::Custom, Redirect, Responder},
    routes,
    tokio::{runtime::Handle, sync::Semaphore},
    Request, Route,
};
use saml_rs::{
    Credentials, EndpointUrl, IdpDescriptor, LogoutBinding, LogoutSubject, PendingAuthnRequest,
    PendingAuthnRequestSnapshot, PendingLogoutRequest, PendingLogoutRequestSnapshot, RelayState,
    SamlError, ServiceProvider, SsoResponseBinding, SsoSession, StartSso,
};
use saml_rs_web::{Attempts, LogoutAttempt, LogoutMessage};
use saml_rs_web::{LoginInput, Observer};
use std::sync::Arc;
use url::form_urlencoded;

/// One SP and trusted IdP with configurable pending requests and replay claims.
#[derive(Clone)]
pub struct Sp(Arc<Connection>);

#[derive(Clone)]
struct Connection {
    execution: saml_rs_web::Execution,
    sp: Arc<ServiceProvider>,
    diagnostics: saml_rs_web::SpDiagnostics,
    signed: Option<String>,
    custom_entity: Option<String>,
    idp: saml_rs_web::TrustedIdp,
    connection: Option<String>,
    base: String,
    options: LoginOptions,
    artifacts: SpArtifacts,
    slo: EndpointUrl,
    logins: Pending<(PendingAuthnRequestSnapshot, String)>,
    logouts: Pending<LogoutAttempt<PendingLogoutRequestSnapshot>>,
    observer: Observer,
    hooks: LogoutHooks,
    completion: Option<Completion>,
    replay: Replay,
}

impl Connection {
    fn acquire(&self) -> Result<saml_rs_web::Permit> {
        self.execution
            .try_acquire()
            .ok_or(Status::ServiceUnavailable)
    }
}

struct Failure(Status, Outcome);

type Step<T> = std::result::Result<T, Failure>;

impl From<Status> for Failure {
    fn from(status: Status) -> Self {
        Self(status, Outcome::Failed)
    }
}

impl From<SamlError> for Failure {
    fn from(error: SamlError) -> Self {
        let outcome = Outcome::failure(&error);
        Self(invalid(error), outcome)
    }
}

const STORAGE: Failure = Failure(Status::ServiceUnavailable, Outcome::StorageFailed);

fn token() -> Result<String> {
    saml_rs_web::token().map_err(|_| Status::InternalServerError)
}

mod pending;
use pending::Pending;

fn return_to(base: &url::Url, path: &str) -> Result<Redirect> {
    let target = saml_rs_web::local_return(base, path).map_err(|_| Status::BadRequest)?;
    Ok(Redirect::to(
        Reference::parse_owned(target.into()).map_err(|_| Status::BadRequest)?,
    ))
}

impl Sp {
    /// Observe one result per SP browser operation. The callback runs inline.
    /// Keep it nonblocking. A verified login still requires host authorization.
    #[must_use]
    pub fn on_event(mut self, observe: impl Fn(Event) + Send + Sync + 'static) -> Self {
        Arc::make_mut(&mut self.0).observer = Observer::new(observe);
        self
    }

    fn complete<T>(&self, stage: Stage, result: Step<(T, Outcome)>) -> Result<T> {
        let (result, outcome) = match result {
            Ok((value, outcome)) => (Ok(value), outcome),
            Err(Failure(status, outcome)) => (Err(status), outcome),
        };
        self.0.observer.emit(stage, outcome);
        result
    }

    /// Stable session and pending-state namespace. Defaults to the mount URL.
    pub fn connection(&self) -> &str {
        self.0.connection.as_deref().unwrap_or(&self.0.base)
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
        let state = Arc::make_mut(&mut self.0);
        state.idp = state.idp.fork();
        state.execution = state.execution.fork();
        state.logins.set_connection(&id);
        state.logouts.set_connection(&id);
        state.connection = Some(id);
        Ok(self)
    }

    /// Snapshot the current trusted IdP metadata.
    pub fn current_identity_provider(&self) -> std::sync::Arc<IdpDescriptor> {
        self.0.idp.current()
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
    /// use saml_rs_rocket::{Deployment, Sp};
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
        self.0.diagnostics.check(
            &self.current_identity_provider(),
            self.0.sp.now(),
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
        self.0.idp.replace(revision, idp, self.0.sp.now())
    }

    /// Share one pending capacity across login and logout. Replay cache clones
    /// must share atomic claims. Configure every replica before mounting it.
    /// Use [`Self::login_async`] and [`Self::logout_async`] after configuring stores.
    #[must_use]
    pub fn with_stores(
        mut self,
        pending: impl crate::PendingStore + 'static,
        replay: impl saml_rs::ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
        let pending = Arc::new(pending);
        let state = Arc::make_mut(&mut self.0);
        state.diagnostics.set_stores(pending.as_ref(), &replay);
        let idp = state.idp.current();
        let peer = idp.entity_id().as_str();
        state.logins = Pending::Shared(
            Attempts::new(
                env!("CARGO_PKG_NAME"),
                &state.base,
                peer,
                "acs",
                pending.clone(),
            )
            .with_lifetime(state.execution.pending_lifetime())
            .for_entity(state.custom_entity.as_deref()),
        );
        state.logouts = Pending::Shared(
            Attempts::new(
                env!("CARGO_PKG_NAME"),
                state.slo.as_str(),
                peer,
                "slo",
                pending,
            )
            .with_lifetime(state.execution.pending_lifetime())
            .for_entity(state.custom_entity.as_deref()),
        );
        if let Some(id) = &state.connection {
            state.logins.set_connection(id);
            state.logouts.set_connection(id);
        }
        state.replay = Replay::new(replay);
        self
    }

    /// Build the SP at its public mount URL, without a trailing slash.
    ///
    /// # Errors
    /// Returns a core configuration error for invalid URLs or credentials.
    pub fn new(
        base: &str,
        idp: IdpDescriptor,
        credentials: Credentials,
    ) -> std::result::Result<Self, SamlError> {
        Self::with_login_options(base, idp, credentials, LoginOptions::default())
    }

    /// Configure additional assertion consumers under the public mount URL.
    ///
    /// # Errors
    /// Returns a core configuration error for invalid URLs or credentials.
    pub fn with_login_options(
        base: &str,
        idp: IdpDescriptor,
        credentials: Credentials,
        options: LoginOptions,
    ) -> std::result::Result<Self, SamlError> {
        Self::with_artifacts(base, idp, credentials, options, SpArtifacts::default())
    }

    /// Configure HTTP-Artifact delivery and resolution for this SP.
    ///
    /// # Errors
    /// Returns a configuration error for invalid endpoints or credentials.
    pub fn with_artifacts(
        base: &str,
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
        base: &str,
        idp: IdpDescriptor,
        setup: impl Into<crate::SpSetup>,
    ) -> std::result::Result<Self, SamlError> {
        if base.ends_with('/') || !endpoint(base).is_ok_and(|url| url.query().is_none()) {
            return Err(SamlError::Invalid("invalid SP mount URL".into()));
        }
        let slo = EndpointUrl::try_new(format!("{base}/slo"))?;
        let saml_rs_web::MountedSp {
            sp,
            options,
            artifacts,
            diagnostics,
            signed,
            replay,
            custom_entity,
            injected_clock,
            execution,
            ..
        } = saml_rs_web::MountedSp::new(base, setup.into(), crate::REPLAY_LIMIT)?;
        Ok(Self(Arc::new(Connection {
            logins: Pending::local(injected_clock, execution.pending_lifetime()),
            logouts: Pending::local(injected_clock, execution.pending_lifetime()),
            execution,
            observer: Observer::default(),
            hooks: LogoutHooks::default(),
            completion: None,
            sp: Arc::new(sp),
            idp: saml_rs_web::TrustedIdp::new(idp),
            connection: None,
            base: base.to_owned(),
            options,
            artifacts,
            slo,
            replay,
            diagnostics,
            signed,
            custom_entity,
        })))
    }

    /// Answer a request artifact lookup from an IdP authenticated by the host.
    ///
    /// # Errors
    /// Rejects a disabled service, a wrong path or an unauthorized lookup.
    pub async fn answer(
        &self,
        peer: AuthenticatedSoapPeer,
        request: SoapRequest,
    ) -> Result<SoapResponse> {
        let c = self.0.clone();
        let permit = c.acquire()?;
        rocket::tokio::task::spawn_blocking(move || {
            let _permit = permit;
            c.artifacts
                .answer(&c.sp, &c.idp.current(), &request.path, &peer, &request.body)
                .map(SoapResponse)
                .map_err(|_| Status::Forbidden)
        })
        .await
        .map_err(|_| Status::InternalServerError)?
    }

    /// Connect verified logout requests and login checks to this peer's session store.
    #[must_use]
    pub fn with_logout_hooks(mut self, hooks: LogoutHooks) -> Self {
        Arc::make_mut(&mut self.0).hooks = hooks;
        self
    }

    /// Mount metadata, login and Redirect logout responses only.
    /// Use [`Self::routes_with_logout`] instead to accept IdP requests or forms.
    pub fn routes() -> Vec<Route> {
        routes![sp_metadata, login, slo_response]
    }

    /// Mount both logout methods when a tenant resolver selects the binding
    /// per request. Only the selected connection's binding and hooks apply.
    pub fn tenant_routes() -> Vec<Route> {
        routes![sp_metadata, login, slo, slo_head, slo_post]
    }

    /// Mount metadata, login and the configured browser logout service.
    /// With [LoginOptions::without_single_logout_service], mount only metadata and login.
    /// Reserve HEAD to prevent Rocket from forwarding it to the GET handler.
    pub fn routes_with_logout(&self) -> Vec<Route> {
        if !self.0.options.publishes_single_logout_service() {
            routes![sp_metadata, login]
        } else if self.0.options.logout_binding() == LogoutBinding::Redirect {
            routes![sp_metadata, login, slo, slo_head]
        } else {
            routes![sp_metadata, login, slo_post]
        }
    }

    /// Start login with the default local store and a local return path.
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Fails for unsafe targets, disabled bindings or unavailable pending storage.
    pub fn login(&self, jar: &CookieJar<'_>, path: &str, options: StartSso) -> Result<Delivery> {
        let result = self.0.acquire().map_err(Failure::from).and_then(|_permit| {
            let (delivery, relay, snapshot) = self.start_login(path, options)?;
            self.0
                .logins
                .save_local(self.0.sp.now(), jar, relay, (snapshot, path.to_owned()))?;
            Ok((delivery, Outcome::Started))
        });
        self.complete(Stage::Login, result)
    }

    /// Start login with local or application-supplied storage.
    ///
    /// On Tokio, up to six login preparations run on blocking threads across
    /// all tenants. The connection cap rejects excess requests with 503.
    /// Admitted requests wait asynchronously for a worker. Request artifacts
    /// stay inline because issuance writes to the artifact store. Outside
    /// Tokio, preparation runs inline for all bindings.
    ///
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Fails for unsafe targets, disabled bindings or unavailable pending storage.
    pub async fn login_async(
        &self,
        jar: &CookieJar<'_>,
        path: &str,
        options: StartSso,
    ) -> Result<Delivery> {
        let result = async {
            static SIGNING: Semaphore = Semaphore::const_new(6);

            let slot = self.0.acquire()?;
            let (_slot, prepared) =
                if let (None, Ok(runtime)) = (options.artifact_delivery(), Handle::try_current()) {
                    return_to(&endpoint(&self.0.base)?, path)?;
                    let permit = SIGNING
                        .acquire()
                        .await
                        .map_err(|_| Status::InternalServerError)?;
                    let sp = self.clone();
                    runtime
                        .spawn_blocking(move || {
                            let _permit = permit;
                            (slot, sp.prepare_login(options))
                        })
                        .await
                        .map_err(|_| Status::InternalServerError)?
                } else {
                    (slot, self.start_login(path, options))
                };
            let (delivery, relay, snapshot) = prepared?;
            self.0
                .logins
                .save(self.0.sp.now(), jar, relay, (snapshot, path.to_owned()))
                .await?;
            Ok((delivery, Outcome::Started))
        }
        .await;
        self.complete(Stage::Login, result)
    }

    fn start_login(
        &self,
        path: &str,
        options: StartSso,
    ) -> Step<(Delivery, RelayState, PendingAuthnRequestSnapshot)> {
        return_to(&endpoint(&self.0.base)?, path)?;
        self.prepare_login(options)
    }

    fn prepare_login(
        &self,
        options: StartSso,
    ) -> Step<(Delivery, RelayState, PendingAuthnRequestSnapshot)> {
        let c = &self.0;
        let relay = RelayState::try_new(token()?)?;
        let started = c.artifacts.start(
            c.options,
            &c.base,
            &c.sp,
            &c.idp.current(),
            options,
            relay.clone(),
        )?;
        let delivery = Delivery::new(&started.outbound)?;
        Ok((delivery, relay, started.pending.into_snapshot()))
    }

    /// Start logout with the default local store after revoking the session.
    ///
    /// # Errors
    /// Fails if the request cannot be issued or stored.
    pub fn logout(&self, jar: &CookieJar<'_>, subject: &LogoutSubject) -> Result<Delivery> {
        let result = self.0.acquire().map_err(Failure::from).and_then(|_permit| {
            let (delivery, relay, snapshot) = self.start_logout(subject)?;
            self.0.logouts.save_local(
                self.0.sp.now(),
                jar,
                relay,
                LogoutAttempt {
                    snapshot,
                    path: None,
                },
            )?;
            Ok((delivery, Outcome::Started))
        });
        self.complete(Stage::Logout, result)
    }

    /// Start logout with local or application-supplied storage.
    ///
    /// # Errors
    /// Fails if the request cannot be issued or stored.
    pub async fn logout_async(
        &self,
        jar: &CookieJar<'_>,
        subject: &LogoutSubject,
    ) -> Result<Delivery> {
        self.send_logout(jar, subject.clone(), None).await
    }

    async fn send_logout(
        &self,
        jar: &CookieJar<'_>,
        subject: LogoutSubject,
        path: Option<String>,
    ) -> Result<Delivery> {
        let result = async {
            let sp = self.clone();
            let slot = self.0.acquire()?;
            let (_slot, prepared) =
                rocket::tokio::task::spawn_blocking(move || (slot, sp.start_logout(&subject)))
                    .await
                    .map_err(|_| Status::InternalServerError)?;
            let (delivery, relay, snapshot) = prepared?;
            self.0
                .logouts
                .save(
                    self.0.sp.now(),
                    jar,
                    relay,
                    LogoutAttempt { snapshot, path },
                )
                .await?;
            Ok((delivery, Outcome::Started))
        }
        .await;
        self.complete(Stage::Logout, result)
    }

    fn start_logout(
        &self,
        subject: &LogoutSubject,
    ) -> Step<(Delivery, RelayState, PendingLogoutRequestSnapshot)> {
        let c = &self.0;
        endpoint(c.slo.as_str())?;
        let relay = RelayState::try_new(token()?)?;
        let started = saml_rs_web::start_logout(
            &c.sp,
            &c.idp.current(),
            subject,
            relay.clone(),
            c.options.logout_binding(),
        )?;
        let delivery = Delivery::new(&started.outbound)?;
        Ok((delivery, relay, started.pending.into_snapshot()))
    }
}

#[get("/metadata")]
fn sp_metadata<'r>(state: crate::Tenant<'r, Sp>) -> (ContentType, &'r str) {
    let state = state.0;
    metadata(
        state
            .0
            .signed
            .as_deref()
            .unwrap_or_else(|| state.0.sp.metadata_xml()),
    )
}

#[get("/login")]
async fn login(
    state: crate::Tenant<'_, Sp>,
    jar: &CookieJar<'_>,
    query: Result<Query<'_>>,
) -> Result<Delivery> {
    let state = state.0;
    let path = query
        .and_then(|query| {
            let c = &state.0;
            if query.path != endpoint(&format!("{}/login", c.base))?.path() {
                return Err(Status::BadRequest);
            }
            let mut paths =
                form_urlencoded::parse(query.raw.as_bytes()).filter(|(k, _)| k == "return_to");
            let path = paths.next().map(|(_, v)| v).unwrap_or("/".into());
            if paths.next().is_some() || path.contains(char::REPLACEMENT_CHARACTER) {
                return Err(Status::BadRequest);
            }
            Ok(path)
        })
        .inspect_err(|_| state.0.observer.emit(Stage::Login, Outcome::Failed))?;
    state.login_async(jar, &path, StartSso::redirect()).await
}

/// A same-origin POST to the configured mount's `/logout` route.
pub struct LocalLogout<'r> {
    sp: &'r Sp,
    jar: &'r CookieJar<'r>,
    target: Redirect,
    path: Option<String>,
}

impl<'r> LocalLogout<'r> {
    fn read(sp: &'r Sp, req: &'r Request<'_>, query: Query<'_>) -> Result<Self> {
        let base = endpoint(&sp.0.base)?;
        if req.method() != Method::Post
            || query.path != endpoint(&format!("{}/logout", sp.0.base))?.path()
        {
            return Err(Status::BadRequest);
        }
        if !req
            .headers()
            .get("Origin")
            .eq([base.origin().ascii_serialization()])
        {
            return Err(Status::Forbidden);
        }
        let path = saml_rs_web::logout_return(&base, query.raw).map_err(|_| Status::BadRequest)?;
        let target = return_to(&base, path.as_deref().unwrap_or("/"))?;
        Ok(Self {
            sp,
            jar: req.cookies(),
            target,
            path,
        })
    }

    /// Revoke the account before starting SLO. Return `None` for local logout only.
    /// Remove the host cookie in the closure. Return the reply directly so Rocket
    /// sends the cookie removal even when the peer request cannot start.
    pub async fn revoke(
        self,
        revoke: impl FnOnce() -> std::result::Result<Option<LogoutSubject>, StoreError>,
    ) -> LogoutReply {
        match revoke() {
            Ok(None) => {
                self.sp.0.observer.emit(Stage::Logout, Outcome::LocalLogout);
                LogoutReply::Return(self.target)
            }
            Ok(Some(subject)) => match self.sp.send_logout(self.jar, subject, self.path).await {
                Ok(delivery) => LogoutReply::Send(delivery),
                Err(status) => LogoutReply::Failed(Custom(status, "Federated logout failed")),
            },
            Err(_) => {
                self.sp
                    .0
                    .observer
                    .emit(Stage::Logout, Outcome::StorageFailed);
                LogoutReply::Failed(Custom(
                    Status::ServiceUnavailable,
                    "Session store unavailable",
                ))
            }
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LocalLogout<'r> {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        let sp = match crate::tenants::resolve::<Sp>(req).await {
            Ok(sp) => sp,
            Err(status) => return request::Outcome::Error((status, ())),
        };
        req.guard::<Query<'_>>()
            .await
            .map_error(|(status, _)| (status, ()))
            .and_then(|query| match Self::read(sp, req, query) {
                Ok(value) => request::Outcome::Success(value),
                Err(status) => request::Outcome::Error((status, ())),
            })
            .map_error(|error| {
                sp.0.observer.emit(Stage::Logout, Outcome::Failed);
                error
            })
    }
}

/// A logout response that retains the host's cookie changes.
#[derive(Responder)]
#[non_exhaustive]
pub enum LogoutReply {
    /// A SAML request or response.
    Send(Delivery),
    /// A validated local destination.
    Return(Redirect),
    /// A successful exchange without a return path.
    Complete(&'static str),
    /// An explicit error response that bypasses Rocket's error catcher.
    Failed(Custom<&'static str>),
}

#[rocket::head("/slo")]
fn slo_head() -> Status {
    Status::MethodNotAllowed
}

#[get("/slo")]
async fn slo_response(
    state: crate::Tenant<'_, Sp>,
    jar: &CookieJar<'_>,
    query: Result<Query<'_>>,
) -> Result<SloReply> {
    let state = state.0;
    let message = query
        .and_then(|query| redirect_message(state, query))
        .and_then(|message| {
            if matches!(message, LogoutMessage::Request(_)) {
                return Err(Status::BadRequest);
            }
            Ok(message)
        });
    state.receive_logout(jar, message).await
}

#[get("/slo")]
async fn slo(
    state: crate::Tenant<'_, Sp>,
    jar: &CookieJar<'_>,
    query: Result<Query<'_>>,
) -> Result<SloReply> {
    let state = state.0;
    state
        .receive_logout(jar, query.and_then(|query| redirect_message(state, query)))
        .await
}

fn redirect_message(state: &Sp, query: Query<'_>) -> Result<LogoutMessage> {
    let c = &state.0;
    if c.options.logout_binding() != LogoutBinding::Redirect {
        return Err(Status::MethodNotAllowed);
    }
    if query.form || query.path != endpoint(c.slo.as_str())?.path() {
        return Err(Status::BadRequest);
    }
    LogoutMessage::redirect(query.raw).map_err(invalid)
}

struct LogoutForm(LogoutMessage);

#[rocket::async_trait]
impl<'r> FromData<'r> for LogoutForm {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        let sp = match crate::tenants::resolve::<Sp>(req).await {
            Ok(sp) => sp,
            Err(status) => return data::Outcome::Error((status, ())),
        };
        let result = async {
            let binding = sp.0.options.logout_binding();
            if !matches!(binding, LogoutBinding::Post | LogoutBinding::SimpleSign) {
                return Err(Status::MethodNotAllowed);
            }
            if req.uri().path().as_str() != endpoint(sp.0.slo.as_str())?.path() {
                return Err(Status::BadRequest);
            }
            let fields = crate::form_fields(req, data, binding.into()).await?;
            LogoutMessage::form(binding, fields).map_err(invalid)
        }
        .await;
        match result {
            Ok(message) => data::Outcome::Success(Self(message)),
            Err(status) => {
                sp.0.observer.emit(Stage::Slo, Outcome::Failed);
                data::Outcome::Error((status, ()))
            }
        }
    }
}

#[post("/slo", data = "<form>")]
async fn slo_post(
    state: crate::Tenant<'_, Sp>,
    jar: &CookieJar<'_>,
    form: LogoutForm,
) -> Result<SloReply> {
    let state = state.0;
    state.receive_logout(jar, Ok(form.0)).await
}

impl Sp {
    async fn receive_logout(
        &self,
        jar: &CookieJar<'_>,
        message: Result<LogoutMessage>,
    ) -> Result<SloReply> {
        self.complete(Stage::Slo, self.process_logout(jar, message).await)
    }

    async fn process_logout(
        &self,
        jar: &CookieJar<'_>,
        message: Result<LogoutMessage>,
    ) -> Step<(SloReply, Outcome)> {
        let c = self.0.clone();
        let permit = c.acquire()?;
        let task = match message? {
            LogoutMessage::Request(input) => rocket::tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let (response, outcome) = c.hooks.answer(
                    c.sp.identity_provider(&c.idp.current()),
                    c.execution
                        .validation(&c.sp, &mut *c.replay.cache(), c.slo.clone()),
                    c.options.logout_binding(),
                    input,
                )?;
                Ok((
                    SloReply::Left(LogoutReply::Send(Delivery::new(&response)?)),
                    outcome,
                ))
            }),
            LogoutMessage::Response(input) => {
                let attempt = c
                    .logouts
                    .take(c.sp.now(), jar, input.unverified_relay_state()?)
                    .await?;
                let pending = PendingLogoutRequest::from_snapshot(attempt.snapshot)?;
                let target = attempt
                    .path
                    .map(|path| return_to(&endpoint(&c.base)?, &path))
                    .transpose()?;
                rocket::tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    if c.execution.finish_logout(
                        &c.sp,
                        &c.idp.current(),
                        &mut *c.replay.cache(),
                        c.slo.clone(),
                        &pending,
                        input,
                    )? {
                        return Ok((
                            SloReply::Left(LogoutReply::Failed(Custom(
                                Status::Forbidden,
                                "Partial logout",
                            ))),
                            Outcome::PartialLogout,
                        ));
                    }
                    c.hooks.completed();
                    Ok((
                        completion::success(&c.completion, target),
                        Outcome::Verified,
                    ))
                })
            }
        };
        task.await.map_err(|_| Status::InternalServerError)?
    }
}
/// A correlated, verified SSO response. The host still authorizes the subject.
/// Reserve HEAD on the artifact path so Rocket cannot retry it as GET.
pub struct VerifiedLogin {
    session: SsoSession,
    redirect: Redirect,
}

impl VerifiedLogin {
    /// The validated identity and session details.
    pub fn session(&self) -> &SsoSession {
        &self.session
    }
    /// Return to the local target selected before login.
    pub fn redirect(self) -> Redirect {
        self.redirect
    }

    async fn read(req: &Request<'_>, data: Option<Data<'_>>) -> Result<Self> {
        let state = crate::tenants::resolve::<Sp>(req).await?;
        let result = Self::verify(state.clone(), req, data).await;
        state.complete(Stage::Acs, result.map(|login| (login, Outcome::Verified)))
    }
    async fn verify(state: Sp, req: &Request<'_>, data: Option<Data<'_>>) -> Step<Self> {
        let c = &state.0;
        let path = req.uri().path().as_str();
        let (leaf, binding) = if path == endpoint(&format!("{}/acs", c.base))?.path() {
            ("acs", SsoResponseBinding::Post)
        } else if c.options.simple_sign()
            && path == endpoint(&format!("{}/simple-sign", c.base))?.path()
        {
            ("simple-sign", SsoResponseBinding::SimpleSign)
        } else if c.artifacts.responses()
            && path == endpoint(&format!("{}/artifact", c.base))?.path()
        {
            ("artifact", SsoResponseBinding::Artifact)
        } else {
            return Err(Status::BadRequest.into());
        };
        let input = if binding == SsoResponseBinding::Artifact {
            let delivered = crate::artifact::read(req, data).await?;
            LoginInput::Artifact(delivered)
        } else {
            let input =
                crate::form(req, data.ok_or(Status::MethodNotAllowed)?, binding.into()).await?;
            LoginInput::Message(input)
        };
        let permit = c.acquire()?;
        let relay = input.relay()?;
        let (snapshot, path) = c.logins.take(c.sp.now(), req.cookies(), relay).await?;
        let pending = PendingAuthnRequest::from_snapshot(snapshot)?;
        if pending.acs().binding() != binding
            || pending.acs().location().as_str() != format!("{}/{leaf}", c.base)
        {
            return Err(Failure(Status::Forbidden, Outcome::CorrelationFailed));
        }
        let redirect = return_to(&endpoint(&c.base)?, &path)?;
        rocket::tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let c = &state.0;
            let mut cache = c.replay.cache();
            let idp = c.idp.current();
            let input = input.inbound(&c.sp, &idp, &c.artifacts, cache.as_mut())?;
            let outstanding = c.hooks.outstanding()?;
            let session = c.sp.finish_sso_with_outstanding_logout(
                &idp,
                &pending,
                input,
                c.execution
                    .validation(&c.sp, cache.as_mut(), pending.acs().location().clone()),
                &outstanding,
            )?;
            Ok(Self { session, redirect })
        })
        .await
        .map_err(|_| Status::InternalServerError)?
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for VerifiedLogin {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        match Self::read(req, None).await {
            Ok(login) => request::Outcome::Success(login),
            Err(status) => request::Outcome::Error((status, ())),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromData<'r> for VerifiedLogin {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        match Self::read(req, Some(data)).await {
            Ok(login) => data::Outcome::Success(login),
            Err(status) => data::Outcome::Error((status, ())),
        }
    }
}

/// A verified IdP-initiated login without browser correlation.
/// Apply a separate account policy and choose a fixed local destination.
pub struct UnsolicitedLogin(SsoSession);

impl UnsolicitedLogin {
    /// The validated identity and session details.
    pub fn session(&self) -> &SsoSession {
        &self.0
    }

    async fn read(req: &Request<'_>, data: Data<'_>) -> Result<Self> {
        let state = crate::tenants::resolve::<Sp>(req).await?;
        let result = Self::verify(state.clone(), req, data).await;
        state.complete(Stage::Acs, result.map(|login| (login, Outcome::Verified)))
    }
    async fn verify(state: Sp, req: &Request<'_>, data: Data<'_>) -> Step<Self> {
        let url = format!("{}/unsolicited", state.0.base);
        if !state.0.options.unsolicited() || req.uri().path().as_str() != endpoint(&url)?.path() {
            return Err(Status::BadRequest.into());
        }
        let acs = EndpointUrl::try_new(url)?;
        let input = crate::form(req, data, saml_rs::constants::Binding::Post).await?;
        let permit = state.0.acquire()?;
        rocket::tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let c = &state.0;
            let mut cache = c.replay.cache();
            let idp = c.idp.current();
            let outstanding = c.hooks.outstanding()?;
            c.sp.accept_unsolicited_sso_with_outstanding_logout(
                &idp,
                input,
                c.execution.validation(&c.sp, cache.as_mut(), acs),
                &outstanding,
            )
            .map(Self)
            .map_err(Failure::from)
        })
        .await
        .map_err(|_| Status::InternalServerError)?
    }
}

#[rocket::async_trait]
impl<'r> FromData<'r> for UnsolicitedLogin {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        match Self::read(req, data).await {
            Ok(login) => data::Outcome::Success(login),
            Err(status) => data::Outcome::Error((status, ())),
        }
    }
}
