use super::{
    form::{form, Binding},
    LoginOptions,
};
use super::{
    internal, invalid, local_http, metadata, outbound,
    pending::{relay, save, take},
    replay, Replay,
};
use super::{query, reply, Result};
use saml_rs::{
    Credentials, EndpointUrl, IdpDescriptor, Inbound, LogoutSubject, PendingAuthnRequest,
    PendingAuthnRequestSnapshot, PendingLogoutRequest, PendingLogoutRequestSnapshot,
    ServiceProvider, SsoSession, SubordinateStatusCode,
};
use saml_rs::{SamlError, SsoResponse, StartSso};
use saml_rs_web::Attempts;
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
    base: Url,
    options: LoginOptions,
    sp: ServiceProvider,
    idp: IdpDescriptor,
    logins: Attempts,
    logouts: Attempts,
    replay: Replay,
}

impl Sp {
    /// Share one pending capacity across login and logout. Replay cache clones
    /// must share atomic claims. Configure every replica before mounting it.
    #[must_use]
    pub fn with_stores(
        mut self,
        pending: impl crate::PendingStore + 'static,
        replay: impl saml_rs::ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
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
        if !(base.scheme() == "https" || local_http(&base))
            || base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(saml_rs::SamlError::Invalid("Invalid SP base URL".into()));
        }
        let sp = options.provider(base.as_str(), credentials)?;
        Ok(Self {
            options,
            logins: Attempts::new(
                env!("CARGO_PKG_NAME"),
                base.as_str(),
                idp.entity_id().as_str(),
                "acs",
                std::sync::Arc::new(crate::MemoryStore::new(4096)),
            ),
            logouts: Attempts::new(
                env!("CARGO_PKG_NAME"),
                base.as_str(),
                idp.entity_id().as_str(),
                "slo",
                std::sync::Arc::new(crate::MemoryStore::new(4096)),
            ),
            base,
            sp,
            idp,
            replay: replay(),
        })
    }

    /// Publish SP metadata.
    pub fn metadata(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        warp::path!("metadata")
            .and(warp::get())
            .map(move || metadata(state.sp.metadata_xml()))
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
                async move { reply(Self::start(state, raw, options).await) }
            })
            .boxed()
    }

    async fn start(state: Arc<Self>, raw: String, options: StartSso) -> Result<Response> {
        let mut paths = form_urlencoded::parse(raw.as_bytes())
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v);
        let path = paths.next().unwrap_or("/".into());
        if paths.next().is_some() || path.contains('\u{fffd}') || path.len() > 4096 {
            return Err(invalid(()));
        }
        saml_rs_web::local_return(&state.base, &path).map_err(invalid)?;
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = spawn_blocking(move || {
            app.options
                .start(app.base.as_str(), &app.sp, &app.idp, options, nonce)
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        save(
            state.sp.now(),
            &state.logins,
            key,
            (started.pending.snapshot(), path.into_owned()),
            outbound(&started.outbound, local_http(&state.base))?,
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
        let state = self.clone();
        let callback = form(
            format!("{}/{leaf}", self.base.path()),
            binding,
            "SAMLResponse",
        )
        .then(move |input| {
            let state = state.clone();
            let sign_in = sign_in.clone();
            async move { reply(Self::consume(state, leaf, input, sign_in).await) }
        })
        .recover(callback_error)
        .unify();
        warp::path(leaf)
            .and(warp::path::end())
            .and(callback)
            .boxed()
    }

    async fn consume<Fut: Future<Output = Response>>(
        state: Arc<Self>,
        leaf: &str,
        input: Result<(HeaderMap, Inbound<SsoResponse>)>,
        sign_in: impl FnOnce(VerifiedLogin) -> Fut,
    ) -> Result<Response> {
        let (req, input) = input?;
        let ((snapshot, path), clear): ((PendingAuthnRequestSnapshot, String), _) = take(
            state.sp.now(),
            &state.logins,
            &req,
            input.unverified_relay_state().map_err(invalid)?,
        )
        .await?;
        let pending = PendingAuthnRequest::from_snapshot(snapshot).map_err(invalid)?;
        let target = saml_rs_web::local_return(&state.base, &path).map_err(invalid)?;
        let endpoint = EndpointUrl::try_new(format!("{}/{leaf}", state.base)).map_err(internal)?;
        if pending.acs().location() != &endpoint {
            return Err(StatusCode::BAD_REQUEST);
        }
        let session = spawn_blocking(move || {
            state
                .sp
                .identity_provider(&state.idp)
                .finish_login(&pending)
                .recipient_endpoint(endpoint)
                .inbound(input, state.replay.cache().as_mut())
        })
        .await
        .map_err(internal)?
        .map_err(|err| {
            if matches!(err, saml_rs::SamlError::ReplayCacheUnavailable { .. }) {
                StatusCode::SERVICE_UNAVAILABLE
            } else if err.status().is_some() {
                StatusCode::FORBIDDEN
            } else {
                invalid(err)
            }
        })?;
        let mut response = sign_in(VerifiedLogin { session, target }).await;
        response.headers_mut().append(header::SET_COOKIE, clear);
        Ok(response)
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
            "SAMLResponse",
        )
        .then(move |input: Result<(HeaderMap, Inbound<SsoResponse>)>| {
            let state = state.clone();
            let sign_in = sign_in.clone();
            async move {
                let result = spawn_blocking(move || {
                    let (_, input) = input?;
                    let mut replay = state.replay.cache();
                    let endpoint = EndpointUrl::try_new(format!("{}/unsolicited", state.base))
                        .map_err(internal)?;
                    let validation = state
                        .sp
                        .validation_with_cache(replay.as_mut())
                        .with_recipient_endpoint(endpoint);
                    state
                        .sp
                        .accept_unsolicited_sso(&state.idp, input, validation)
                        .map_err(validation_error)
                })
                .await
                .map_err(internal)
                .and_then(std::convert::identity);
                match result {
                    Ok(session) => sign_in(session).await,
                    Err(status) => status.into_response(),
                }
            }
        })
        .recover(callback_error)
        .unify();
        Ok(warp::path!("unsolicited").and(callback).boxed())
    }

    /// After revoking the local session, start federated logout for its subject.
    ///
    /// # Errors
    /// Returns an error if the request cannot be signed, delivered or stored.
    pub async fn logout(self: &Arc<Self>, subject: LogoutSubject) -> Result<Response> {
        let state = self;
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = spawn_blocking(move || {
            app.sp
                .identity_provider(&app.idp)
                .logout_subject(&subject)
                .relay_state(nonce)
                .redirect()
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        save(
            state.sp.now(),
            &state.logouts,
            key,
            started.pending.snapshot(),
            outbound(&started.outbound, local_http(&state.base))?,
        )
        .await
    }

    /// Verify the Redirect logout response before reporting completion.
    pub fn slo(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        let callback = warp::get()
            .and(warp::path::full())
            .and(query())
            .and(warp::header::headers_cloned())
            .then(move |path: warp::path::FullPath, raw, req| {
                let state = state.clone();
                async move {
                    if path.as_str() != format!("{}/slo", state.base.path()) {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    reply(Self::finish(state, raw, req).await)
                }
            })
            .recover(callback_error)
            .unify();
        warp::path!("slo").and(callback).boxed()
    }

    async fn finish(state: Arc<Self>, raw: String, req: HeaderMap) -> Result<Response> {
        let input = Inbound::redirect(raw);
        let (snapshot, clear): (PendingLogoutRequestSnapshot, _) = take(
            state.sp.now(),
            &state.logouts,
            &req,
            input.unverified_relay_state().map_err(invalid)?,
        )
        .await?;
        let pending = PendingLogoutRequest::from_snapshot(snapshot).map_err(invalid)?;
        let partial = spawn_blocking(move || {
            let mut replay = state.replay.cache();
            let validation = state
                .sp
                .validation_with_cache(replay.as_mut())
                .with_replay_retention(std::time::Duration::from_secs(3600))
                .with_recipient_endpoint(EndpointUrl::try_new(format!("{}/slo", state.base))?);
            state
                .sp
                .identity_provider(&state.idp)
                .finish_logout(&pending, validation)
                .inbound(input)
                .map(|result| {
                    result.response().status().subordinate()
                        == Some(&SubordinateStatusCode::partial_logout())
                })
        })
        .await
        .map_err(internal)?
        .map_err(validation_error)?;
        if partial {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(warp::reply::with_header("Signed out", header::SET_COOKIE, clear).into_response())
    }
}

fn validation_error(err: SamlError) -> StatusCode {
    if matches!(err, SamlError::ReplayCacheUnavailable { .. }) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        invalid(err)
    }
}

async fn callback_error(err: warp::Rejection) -> std::result::Result<Response, Infallible> {
    Ok(if err.find::<warp::reject::MethodNotAllowed>().is_some() {
        StatusCode::METHOD_NOT_ALLOWED
    } else {
        StatusCode::BAD_REQUEST
    }
    .into_response())
}
