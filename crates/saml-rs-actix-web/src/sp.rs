use super::{
    internal, invalid, local_http, metadata, outbound,
    pending::{relay, Pending},
    replay, Replay,
};
use actix_web::{
    error::{ErrorBadRequest, ErrorForbidden},
    http::header,
    web, HttpRequest, HttpResponse, HttpResponseBuilder, Result,
};
use saml_rs::{
    Credentials, EndpointUrl, IdpDescriptor, Inbound, LogoutSubject, PendingAuthnRequest,
    PendingLogoutRequest, ServiceProvider, SsoSession, SubordinateStatusCode,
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
        if !(base.scheme() == "https" || local_http(&base))
            || base.path().ends_with('/')
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(ErrorBadRequest("Invalid SP base URL"));
        }
        let sp = ServiceProvider::builder(format!("{base}/metadata"))
            .acs_post(format!("{base}/acs"))
            .slo_redirect(format!("{base}/slo"))
            .credentials(credentials)
            .build()
            .map_err(internal)?;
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
    pub async fn metadata(state: web::Data<Self>) -> HttpResponse {
        metadata(state.sp.metadata_xml())
    }

    /// Start a Redirect login with an optional local return_to path.
    ///
    /// # Errors
    /// Rejects nonlocal paths, signing errors and store exhaustion.
    pub async fn login(state: web::Data<Self>, req: HttpRequest) -> Result<HttpResponse> {
        let query = form_urlencoded::parse(req.query_string().as_bytes());
        let path = query
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v)
            .next()
            .unwrap_or("/".into());
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || path.len() > 4096
        {
            return Err(invalid(()));
        }
        let target = state.base.join(&path).map_err(invalid)?;
        if target.origin() != state.base.origin() || target.path().starts_with("//") {
            return Err(invalid(()));
        }
        let key = relay()?;
        let app = state.clone();
        let nonce = key.clone();
        let started = web::block(move || {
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
    /// # Errors
    /// Returns an error on missing correlation, invalid responses or host failure.
    pub async fn acs(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        sign_in: impl AsyncFnOnce(VerifiedLogin) -> Result<HttpResponse>,
    ) -> Result<HttpResponse> {
        let input = Inbound::post_pairs(fields.into_inner());
        let ((pending, target), clear) = state
            .logins
            .take(req, input.unverified_relay_state().map_err(invalid)?)?;
        let session = web::block(move || {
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
