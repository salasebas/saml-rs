use super::{
    internal, invalid, local_http, metadata, outbound,
    pending::{relay, Pending},
    replay, Replay,
};
use super::{query, reply, Result};
use futures_util::{Stream, StreamExt};
use saml_rs::{
    Credentials, EndpointUrl, IdpDescriptor, Inbound, LogoutSubject, PendingAuthnRequest,
    PendingLogoutRequest, ServiceProvider, SsoSession, SubordinateStatusCode,
};
use std::{convert::Infallible, future::Future, sync::Arc};
use tokio::task::spawn_blocking;
use url::{form_urlencoded, Url};
use warp::{
    filters::BoxedFilter,
    http::{header, HeaderMap, StatusCode},
    reply::Response,
    Buf, Filter, Reply,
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

/// A service provider with bounded, process-local pending and replay stores.
pub struct Sp {
    base: Url,
    sp: ServiceProvider,
    idp: IdpDescriptor,
    logins: Pending<(PendingAuthnRequest, Url)>,
    logouts: Pending<PendingLogoutRequest>,
    replay: Replay,
}

impl Sp {
    /// Mount the SP at an HTTPS URL without a trailing slash. Loopback also accepts HTTP.
    ///
    /// # Errors
    /// Rejects invalid URLs and credentials.
    pub fn new(
        base: Url,
        idp: IdpDescriptor,
        credentials: Credentials,
    ) -> std::result::Result<Self, saml_rs::SamlError> {
        if !(base.scheme() == "https" || local_http(&base))
            || base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(saml_rs::SamlError::Invalid("Invalid SP base URL".into()));
        }
        let sp = ServiceProvider::builder(format!("{base}/metadata"))
            .acs_post(format!("{base}/acs"))
            .slo_redirect(format!("{base}/slo"))
            .credentials(credentials)
            .build()?;
        Ok(Self {
            base,
            sp,
            idp,
            logins: Pending::new(),
            logouts: Pending::new(),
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
        let state = self.clone();
        warp::path!("login")
            .and(warp::get())
            .and(query())
            .then(move |raw| {
                let state = state.clone();
                async move { reply(Self::start(state, raw).await) }
            })
            .boxed()
    }

    async fn start(state: Arc<Self>, raw: String) -> Result<Response> {
        let mut paths = form_urlencoded::parse(raw.as_bytes())
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v);
        let path = paths.next().unwrap_or("/".into());
        if paths.next().is_some() || path.contains('\u{fffd}') || path.len() > 4096 {
            return Err(invalid(()));
        }
        let target = saml_rs_web::local_return(&state.base, &path).map_err(invalid)?;
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = spawn_blocking(move || {
            app.sp
                .identity_provider(&app.idp)
                .login()
                .relay_state(nonce)
                .redirect()
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        state.logins.save(
            key,
            (started.pending, target),
            outbound(&started.outbound, local_http(&state.base))?,
        )
    }

    /// Consume a correlated POST once and pass the verified session to the host.
    ///
    /// Mount at the configured prefix. Failures return replies and never reject into other routes.
    pub fn acs<F, Fut>(self: &Arc<Self>, sign_in: F) -> BoxedFilter<(Response,)>
    where
        F: Fn(VerifiedLogin) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        let state = self.clone();
        let callback = warp::post()
            .and(warp::path::full())
            .and(query())
            .and(warp::header::headers_cloned())
            .and(warp::body::stream())
            .then(
                move |path: warp::path::FullPath, raw: String, headers: HeaderMap, stream| {
                    let state = state.clone();
                    let sign_in = sign_in.clone();
                    async move {
                        if path.as_str() != format!("{}/acs", state.base.path()) || !raw.is_empty()
                        {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        reply(Self::consume(state, headers, stream, sign_in).await)
                    }
                },
            )
            .recover(callback_error)
            .unify();
        warp::path!("acs").and(callback).boxed()
    }

    async fn consume<Fut: Future<Output = Response>>(
        state: Arc<Self>,
        req: HeaderMap,
        stream: impl Stream<Item = std::result::Result<impl Buf, warp::Error>>,
        sign_in: impl FnOnce(VerifiedLogin) -> Fut,
    ) -> Result<Response> {
        let mut types = req.get_all(header::CONTENT_TYPE).iter();
        if !types.next().and_then(|v| v.to_str().ok()).is_some_and(|v| {
            v.split(';').next().is_some_and(|t| {
                t.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        }) || types.next().is_some()
            || req.contains_key(header::CONTENT_ENCODING)
        {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let mut body = Vec::new();
        futures_util::pin_mut!(stream);
        while let Some(chunk) = stream.next().await {
            let mut chunk = chunk.map_err(invalid)?;
            if chunk.remaining() > 1024 * 1024 - body.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let fields: Vec<_> = form_urlencoded::parse(&body)
            .take(33)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if fields.len() > 32 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let input = Inbound::post_pairs(fields);
        let ((pending, target), clear) = state
            .logins
            .take(&req, input.unverified_relay_state().map_err(invalid)?)?;
        let session = spawn_blocking(move || {
            state
                .sp
                .identity_provider(&state.idp)
                .finish_login(&pending)
                .recipient_endpoint(EndpointUrl::try_new(format!("{}/acs", state.base))?)
                .inbound(input, &mut state.replay.clone())
        })
        .await
        .map_err(internal)?
        .map_err(|err| {
            if err.status().is_some() {
                StatusCode::FORBIDDEN
            } else {
                invalid(err)
            }
        })?;
        let mut response = sign_in(VerifiedLogin { session, target }).await;
        response.headers_mut().append(header::SET_COOKIE, clear);
        Ok(response)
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
        state.logouts.save(
            key,
            started.pending,
            outbound(&started.outbound, local_http(&state.base))?,
        )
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
        let (pending, clear) = state
            .logouts
            .take(&req, input.unverified_relay_state().map_err(invalid)?)?;
        let partial = spawn_blocking(move || {
            let mut replay = state.replay.clone();
            let validation = state
                .sp
                .validation_with_cache(&mut replay)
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
        .map_err(invalid)?;
        if partial {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(warp::reply::with_header("Signed out", header::SET_COOKIE, clear).into_response())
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
