use super::{
    form, internal, invalid, local_http, metadata, outbound,
    pending::{relay, Pending},
    replay, LoginOptions, Replay,
};
use actix_web::{
    error::{ErrorBadRequest, ErrorForbidden},
    http::header,
    web, HttpRequest, HttpResponse, HttpResponseBuilder, Result,
};
use saml_rs::{
    Credentials, EndpointUrl, IdpDescriptor, Inbound, LogoutSubject, PendingAuthnRequest,
    PendingLogoutRequest, ServiceProvider, SsoSession, StartSso, SubordinateStatusCode,
};
use url::{form_urlencoded, Url};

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
    pub fn redirect(&self) -> HttpResponseBuilder {
        let mut response = HttpResponse::SeeOther();
        response.insert_header((header::LOCATION, self.target.as_str()));
        response
    }
}

/// A service provider with bounded, process-local pending and replay stores.
pub struct Sp {
    base: Url,
    options: LoginOptions,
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
        if !(base.scheme() == "https" || local_http(&base))
            || base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(ErrorBadRequest("Invalid SP base URL"));
        }
        let sp = options
            .provider(base.as_str(), credentials)
            .map_err(internal)?;
        Ok(Self {
            options,
            base,
            sp,
            idp,
            logins: Pending::new(),
            logouts: Pending::new(),
            replay: replay(),
        })
    }

    /// Publish SP metadata.
    pub async fn metadata(state: web::Data<Self>) -> HttpResponse {
        metadata(state.sp.metadata_xml())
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
        let query = form_urlencoded::parse(req.query_string().as_bytes());
        let path = query
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v)
            .next()
            .unwrap_or("/".into());
        if path.len() > 4096 {
            return Err(invalid(()));
        }
        let target = saml_rs_web::local_return(&state.base, &path).map_err(invalid)?;
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = web::block(move || {
            app.options
                .start(app.base.as_str(), &app.sp, &app.idp, options, nonce)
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
    /// # Errors
    /// Returns an error on missing correlation, invalid responses or host failure.
    pub async fn acs(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        Self::finish(state, req, fields, "acs", sign_in).await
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
        if !state.options.simple_sign() {
            return Err(invalid(()));
        }
        Self::finish(state, req, fields, "simple-sign", sign_in).await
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
        if !state.options.unsolicited()
            || req.path() != format!("{}/unsolicited", state.base.path())
        {
            return Err(invalid(()));
        }
        let input = form(req, fields, false, "SAMLResponse")?;
        let session = web::block(move || {
            state
                .sp
                .identity_provider(&state.idp)
                .accept_unsolicited_login()
                .recipient_endpoint(EndpointUrl::try_new(format!("{}/unsolicited", state.base))?)
                .inbound(input, &mut state.replay.clone())
        })
        .await
        .map_err(internal)?
        .map_err(invalid)?;
        decide(session).await
    }

    async fn finish(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        leaf: &str,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        if req.path() != format!("{}/{leaf}", state.base.path()) {
            return Err(invalid(()));
        }
        let input = form(req, fields, leaf == "simple-sign", "SAMLResponse")?;
        let endpoint = EndpointUrl::try_new(format!("{}/{leaf}", state.base)).map_err(internal)?;
        let ((pending, target), clear) = state
            .logins
            .take(req, input.unverified_relay_state().map_err(invalid)?)?;
        if pending.acs().location() != &endpoint {
            return Err(invalid(()));
        }
        let session = web::block(move || {
            state
                .sp
                .identity_provider(&state.idp)
                .finish_login(&pending)
                .recipient_endpoint(endpoint)
                .inbound(input, &mut state.replay.clone())
        })
        .await
        .map_err(internal)?
        .map_err(|err| {
            if err.status().is_some() {
                ErrorForbidden("Login refused")
            } else {
                invalid(err)
            }
        })?;
        let mut response = sign_in(VerifiedLogin { session, target }).await?;
        response.headers_mut().append(header::SET_COOKIE, clear);
        Ok(response)
    }

    /// After revoking the local session, start federated logout for its subject.
    ///
    /// # Errors
    /// Returns an error if the request cannot be signed, delivered or stored.
    pub async fn logout(state: web::Data<Self>, subject: LogoutSubject) -> Result<HttpResponse> {
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = web::block(move || {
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
    ///
    /// # Errors
    /// Rejects missing correlation, invalid responses and partial logout.
    pub async fn slo(state: web::Data<Self>, req: HttpRequest) -> Result<HttpResponse> {
        let input = Inbound::redirect(req.query_string().to_owned());
        let (pending, clear) = state
            .logouts
            .take(&req, input.unverified_relay_state().map_err(invalid)?)?;
        let partial = web::block(move || {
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
            return Err(ErrorForbidden("Partial logout"));
        }
        Ok(HttpResponse::Ok()
            .append_header((header::SET_COOKIE, clear))
            .body("Signed out"))
    }
}
