use std::{future::Future, sync::Arc, time::SystemTime};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post, MethodRouter},
    Router,
};
use saml_rs::{
    Inbound, LogoutBinding, LogoutRequest, LogoutResponse, LogoutSubject, OutstandingLogout,
    PendingLogoutRequest, PendingLogoutRequestSnapshot, Received, SamlError, Status,
    SubordinateStatusCode,
};
use serde::{Deserialize, Serialize};

use crate::{
    event::Failure,
    http::{self, MessageKind},
    pending::Attempt,
    runtime::Exchange,
    Error, Outcome, Saml, Stage,
};

/// The result of revoking the application's session.
pub struct LocalLogout {
    subject: Option<LogoutSubject>,
    cookies: Vec<HeaderValue>,
}

impl LocalLogout {
    /// Start Single Logout for a subject from the revoked session.
    ///
    /// Use the subject stored for this connection at login. Never accept a
    /// subject or session index supplied by the browser.
    /// Choose HTTP-POST to keep the subject out of the redirect URL.
    pub fn federated(subject: LogoutSubject) -> Self {
        Self {
            subject: Some(subject),
            cookies: Vec::new(),
        }
    }

    /// Return to the application without contacting the identity provider.
    ///
    /// Use this when the session has expired or has no logout subject.
    pub fn local() -> Self {
        Self {
            subject: None,
            cookies: Vec::new(),
        }
    }

    /// Append a `Set-Cookie` header that expires an application cookie.
    ///
    /// The header also reaches the browser if starting Single Logout fails.
    #[must_use]
    pub fn clear_cookie(mut self, cookie: HeaderValue) -> Self {
        self.cookies.push(cookie);
        self
    }
}

/// An identity provider's authenticated logout request for one connection.
pub struct VerifiedLogout {
    connection: String,
    request: Arc<Received<LogoutRequest>>,
}

impl VerifiedLogout {
    /// The connection whose identity provider signed this request.
    pub fn connection(&self) -> &str {
        &self.connection
    }

    /// Use `matches_sp_session` to select the local sessions to revoke.
    ///
    /// Check each stored assertion issuer and logout subject on this
    /// connection. A request without session indexes can match many sessions.
    pub fn request(&self) -> &Received<LogoutRequest> {
        &self.request
    }

    /// Build a record for checking assertions that arrive after logout.
    ///
    /// Store it with this connection's outstanding logouts. A request
    /// without a readable `NameID` or a deadline yields `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if the deadline cannot be represented.
    pub fn outstanding_logout(&self) -> Result<Option<OutstandingLogout>, Error> {
        self.request.outstanding_logout().map_err(Error::from)
    }
}

#[derive(Serialize, Deserialize)]
struct PendingLogout {
    request: PendingLogoutRequestSnapshot,
    return_to: String,
}

impl Saml {
    /// Return the exclusive storage deadline using this connection's SSO clock skew.
    ///
    /// # Errors
    ///
    /// Returns an error if the adjusted deadline cannot be represented exactly.
    pub fn outstanding_logout_expires_at(
        &self,
        record: &OutstandingLogout,
    ) -> Result<SystemTime, Error> {
        record.expires_at(self.0.skew).map_err(Error::from)
    }

    /// Mount the local logout POST and the configured Single Logout service.
    ///
    /// `local` revokes the browser session before the adapter sends a request.
    /// `revoke` handles only verified requests from the identity provider.
    /// See [`Self::logout`] and [`Self::slo`] for each callback's contract.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection has no browser logout binding.
    pub fn logout_routes<S, L, LF, R, RF>(&self, local: L, revoke: R) -> Result<Router<S>, Error>
    where
        S: Clone + Send + Sync + 'static,
        L: FnOnce(State<S>, HeaderMap) -> LF + Clone + Send + Sync + 'static,
        LF: Future<Output = Result<LocalLogout, Error>> + Send + 'static,
        R: FnOnce(State<S>, VerifiedLogout) -> RF + Clone + Send + Sync + 'static,
        RF: Future<Output = Result<(), Error>> + Send + 'static,
    {
        Ok(Router::new()
            .route(&self.0.path("logout"), self.logout(local)?)
            .route(&self.0.path("slo"), self.slo(revoke)?))
    }

    /// Handle a same-origin POST that ends the browser's local session.
    ///
    /// The adapter checks the single `Origin` header and the optional
    /// `return_to` query parameter, then reserves a slot before calling `local`.
    /// If no slot is available, [`Error::Busy`] leaves the session active.
    /// The callback must authenticate and revoke the session and return
    /// its [`LocalLogout`].
    /// Local revocation stands even if the peer fails to complete logout.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection has no browser logout binding.
    pub fn logout<S, L, F>(&self, local: L) -> Result<MethodRouter<S>, Error>
    where
        S: Clone + Send + Sync + 'static,
        L: FnOnce(State<S>, HeaderMap) -> F + Clone + Send + Sync + 'static,
        F: Future<Output = Result<LocalLogout, Error>> + Send + 'static,
    {
        let binding = self.logout_binding()?;
        let app = self.clone();
        Ok(post(move |state: State<S>, req: Request| async move {
            let result = app
                .local_logout(req, binding, |headers| local(state, headers))
                .await;
            app.logout_response(Stage::Logout, result.map_err(Failure::from))
        })
        .fallback(http::method_not_allowed))
    }

    /// Handle signed logout requests and responses at the published `slo` path.
    ///
    /// A response requires a live, single-use attempt and its browser cookie.
    /// A verified partial logout produces [`Error::PartialLogout`].
    ///
    /// A request requires no browser session. Revoke all sessions selected by
    /// [`VerifiedLogout::request`] before returning `Ok(())`. Return success
    /// when none match. An error sends a signed `Responder` status to the
    /// identity provider. Report application errors in the callback.
    /// Verification and revocation run together even if the client disconnects.
    /// Set a deadline on any application I/O in `revoke`.
    ///
    /// For requests without `NotOnOrAfter`, the pending lifetime limits the
    /// age of `IssueInstant`, subject to the configured clock skew. A custom
    /// replay cache must implement [`saml_rs::ReplayCache::check_and_store_live`]
    /// to receive these requests.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection has no browser logout binding.
    pub fn slo<S, R, F>(&self, revoke: R) -> Result<MethodRouter<S>, Error>
    where
        S: Clone + Send + Sync + 'static,
        R: FnOnce(State<S>, VerifiedLogout) -> F + Clone + Send + Sync + 'static,
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let binding = self.logout_binding()?;
        let app = self.clone();
        let handler = move |state: State<S>, req: Request| async move {
            let result = app
                .receive_logout(req, binding, move |verified| revoke(state, verified))
                .await;
            app.logout_response(Stage::Slo, result)
        };
        let route = if binding == LogoutBinding::Redirect {
            get(handler).head(http::method_not_allowed)
        } else {
            post(handler)
        };
        Ok(route.fallback(http::method_not_allowed))
    }

    fn logout_binding(&self) -> Result<LogoutBinding, Error> {
        self.0
            .slo
            .ok_or(Error::Configuration("configure a browser logout binding"))
    }

    fn logout_response(&self, stage: Stage, result: Result<Response, Failure>) -> Response {
        let mut response = result.unwrap_or_else(|error| self.0.failure(stage, error));
        http::no_store(&mut response);
        response
    }

    async fn local_logout<F>(
        &self,
        req: Request,
        binding: LogoutBinding,
        local: impl FnOnce(HeaderMap) -> F,
    ) -> Result<Response, Error>
    where
        F: Future<Output = Result<LocalLogout, Error>>,
    {
        let mut origins = req.headers().get_all(header::ORIGIN).iter();
        let expected = self.0.base.origin().ascii_serialization();
        if origins.next().map(HeaderValue::as_bytes) != Some(expected.as_bytes())
            || origins.next().is_some()
        {
            return Err(Error::Forbidden);
        }
        let return_to = http::query_return_to(&self.0.base, req.uri().query())?;
        let exchange = self.0.runtime.acquire()?;
        let revoked = local(req.into_parts().0.headers).await?;
        let mut response = match revoked.subject {
            Some(subject) => self.0.complete(
                Stage::Logout,
                self.start_logout(exchange, subject, binding, return_to)
                    .await,
                Outcome::Started,
            ),
            None => {
                self.0.observe(Stage::Logout, Outcome::LocalLogout, None);
                Redirect::to(&return_to).into_response()
            }
        };
        for cookie in revoked.cookies {
            response.headers_mut().append(header::SET_COOKIE, cookie);
        }
        Ok(response)
    }

    async fn start_logout(
        &self,
        mut exchange: Exchange,
        subject: LogoutSubject,
        binding: LogoutBinding,
        return_to: String,
    ) -> Result<Response, Error> {
        let attempt = Attempt::new()?;
        let relay = attempt.relay_state();
        let app = self.clone();
        let (request, mut response) = exchange
            .run(move |_| {
                let s = &app.0;
                let idp = s.idp();
                let mut logout =
                    s.sp.identity_provider(&idp)
                        .logout_subject(&subject)
                        .relay_state(relay);
                if !s.allow_loopback_http {
                    logout = logout.require_https();
                }
                let started = match binding {
                    LogoutBinding::Redirect => logout.redirect()?,
                    LogoutBinding::Post => logout.post()?,
                    LogoutBinding::SimpleSign => logout.simple_sign()?,
                    _ => return Err(Error::Configuration("unsupported logout binding")),
                };
                let response = http::outbound(&started.outbound, s.allow_loopback_http)?;
                Ok((started.pending.snapshot(), response))
            })
            .await?;
        let pending = PendingLogout { request, return_to };
        attempt
            .save(&self.0, "slo", &pending, &mut response)
            .await?;
        Ok(response)
    }

    async fn receive_logout<F>(
        &self,
        req: Request,
        binding: LogoutBinding,
        revoke: impl FnOnce(VerifiedLogout) -> F + Send + 'static,
    ) -> Result<Response, Failure>
    where
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        http::ensure_path(&req, &self.0.path("slo"))?;
        let headers = req.headers().clone();
        match Message::read(req, binding, self.0.body_limit).await? {
            Message::Request(input) => {
                let app = self.clone();
                tokio::spawn(async move { app.answer_logout(input, binding, revoke).await })
                    .await
                    .map_err(|error| Error::Internal(Box::new(error)))?
                    .map_err(Failure::from)
            }
            Message::Response(input) => {
                let relay = input.unverified_relay_state()?;
                let attempt = Attempt::from_headers(&headers, relay.as_ref())
                    .map_err(Failure::correlation)?;
                let exchange = self.0.runtime.acquire()?;
                let pending = attempt.take(&self.0, "slo").await?;
                let mut response = self.0.complete(
                    Stage::Slo,
                    self.finish_logout(exchange, input, pending).await,
                    Outcome::Verified,
                );
                attempt.clear(&mut response);
                Ok(response)
            }
        }
    }

    async fn finish_logout(
        &self,
        mut exchange: Exchange,
        input: Inbound<LogoutResponse>,
        pending: PendingLogout,
    ) -> Result<Response, Error> {
        let redirect = http::stored_return_to(&self.0.base, &pending.return_to)?;
        let app = self.clone();
        exchange
            .run(move |cache| {
                let s = &app.0;
                let idp = s.idp();
                let request = PendingLogoutRequest::from_snapshot(pending.request)?;
                let result =
                    s.sp.identity_provider(&idp)
                        .finish_logout(&request, s.validation(cache, "slo")?)
                        .inbound(input);
                let subordinate = match &result {
                    Ok(completed) => completed.response().status().subordinate(),
                    Err(error) => error.status().and_then(Status::subordinate),
                };
                if subordinate == Some(&SubordinateStatusCode::partial_logout()) {
                    return Err(Error::PartialLogout);
                }
                result?;
                Ok(())
            })
            .await?;
        Ok(match &self.0.logout_page {
            Some(render) => render(redirect),
            None => redirect.into_response(),
        })
    }

    async fn answer_logout<F>(
        &self,
        input: Inbound<LogoutRequest>,
        binding: LogoutBinding,
        revoke: impl FnOnce(VerifiedLogout) -> F,
    ) -> Result<Response, Error>
    where
        F: Future<Output = Result<(), Error>>,
    {
        let app = self.clone();
        let mut exchange = self.0.runtime.acquire()?;
        let received = exchange
            .run(move |cache| {
                let s = &app.0;
                let idp = s.idp();
                let validation = s
                    .validation(cache, "slo")?
                    .with_logout_request_fallback_max_age(s.pending_lifetime);
                match s
                    .sp
                    .identity_provider(&idp)
                    .receive_logout(validation)
                    .inbound(input)
                {
                    Ok(request) => Ok(Ok(Arc::new(request))),
                    Err(SamlError::LogoutRequestRefused { refusal, .. }) => Ok(Err(refusal)),
                    Err(error) => Err(error.into()),
                }
            })
            .await?;
        let (answer, outcome) = match received {
            Ok(request) => {
                let verified = VerifiedLogout {
                    connection: self.0.connection.clone(),
                    request: Arc::clone(&request),
                };
                let (status, outcome) = match revoke(verified).await {
                    Ok(()) => (Status::success(), Outcome::Verified),
                    Err(error) => (Status::responder(), error.outcome()),
                };
                (Ok((request, status)), outcome)
            }
            Err(refusal) => (Err(refusal), Outcome::RequestRefused),
        };
        let app = self.clone();
        let response = exchange
            .run(move |_| {
                let s = &app.0;
                let idp = s.idp();
                let peer = s.sp.identity_provider(&idp);
                let mut reply = match &answer {
                    Ok((request, status)) => peer.respond_logout(request, status),
                    Err(refusal) => peer.respond_logout_refusal(refusal),
                };
                if !s.allow_loopback_http {
                    reply = reply.require_https();
                }
                let response = match binding {
                    LogoutBinding::Redirect => reply.redirect()?,
                    LogoutBinding::Post => reply.post()?,
                    LogoutBinding::SimpleSign => reply.simple_sign()?,
                    _ => return Err(Error::Configuration("unsupported logout binding")),
                };
                http::outbound(&response, s.allow_loopback_http)
            })
            .await?;
        self.0.observe(Stage::Slo, outcome, None);
        Ok(response)
    }
}

enum Message {
    Request(Inbound<LogoutRequest>),
    Response(Inbound<LogoutResponse>),
}

impl Message {
    async fn read(req: Request, binding: LogoutBinding, limit: usize) -> Result<Self, Error> {
        if binding == LogoutBinding::Redirect {
            let query = req
                .uri()
                .query()
                .ok_or(Error::Invalid("missing logout query"))?;
            if query.len() > limit {
                return Err(Error::TooLarge);
            }
            return Ok(match http::redirect_kind(query)? {
                MessageKind::Request => Self::Request(Inbound::redirect(query)),
                MessageKind::Response => Self::Response(Inbound::redirect(query)),
            });
        }
        let (parts, body) = req.into_parts();
        let fields = http::form_body(&parts.headers, body, limit).await?;
        let kind = http::form_kind(binding.into(), &fields)?;
        Ok(match (kind, binding) {
            (MessageKind::Request, LogoutBinding::Post) => Self::Request(Inbound::post(fields)),
            (MessageKind::Response, LogoutBinding::Post) => Self::Response(Inbound::post(fields)),
            (MessageKind::Request, LogoutBinding::SimpleSign) => {
                Self::Request(Inbound::simple_sign(fields))
            }
            (MessageKind::Response, LogoutBinding::SimpleSign) => {
                Self::Response(Inbound::simple_sign(fields))
            }
            _ => return Err(Error::Configuration("unsupported logout binding")),
        })
    }
}
