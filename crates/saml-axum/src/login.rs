use std::sync::Arc;

use axum::{
    body::Body,
    extract::{FromRequestParts, Request, State},
    handler::Handler,
    http::{header, request::Parts, Method},
    response::{Redirect, Response},
    routing::{get, post, MethodRouter},
    Router,
};
use saml_rs::{
    constants::Binding, AuthnRequest, DeliveredArtifact, Inbound, PendingAuthnRequest,
    PendingAuthnRequestSnapshot, SamlError, SsoRequestBinding, SsoResponse, SsoResponseBinding,
    SsoSession, StartSso, Started,
};
use serde::{Deserialize, Serialize};

use crate::{artifact, event::Failure, http, pending::Attempt, Error, Outcome, Saml, Stage};

/// The authenticated identity for this callback, before local authorization.
/// Available only inside a successful assertion consumer handler.
#[derive(Clone)]
pub struct VerifiedLogin {
    connection: String,
    session: Arc<SsoSession>,
    redirect: Redirect,
    context_id: Option<String>,
}

impl VerifiedLogin {
    /// The application key for the connection that verified this response.
    pub fn connection(&self) -> &str {
        &self.connection
    }

    /// The verified SAML session. Check application policy before granting access.
    pub fn session(&self) -> &SsoSession {
        &self.session
    }

    /// An application reference saved at login, never read from the returned form.
    pub fn context_id(&self) -> Option<&str> {
        self.context_id.as_deref()
    }

    /// Return the browser to the validated target with HTTP 303.
    pub fn redirect(&self) -> Redirect {
        self.redirect.clone()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for VerifiedLogin {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Error> {
        parts.extensions.remove::<Self>().ok_or(Error::Forbidden)
    }
}

#[derive(Serialize, Deserialize)]
struct PendingLogin {
    request: PendingAuthnRequestSnapshot,
    return_to: String,
    context_id: Option<String>,
}

/// A browser sign-in started by an application route.
#[must_use]
pub struct Login {
    app: Saml,
    path: Option<String>,
    context_id: Option<String>,
}

impl Login {
    /// Set a local path, such as `/reports`. Defaults to the root.
    pub fn return_to(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Remember a server-side operation ID. Recheck ownership before acting on it.
    pub fn context_id(mut self, id: impl Into<String>) -> Self {
        self.context_id = Some(id.into());
        self
    }

    /// Redirect the browser to the IdP.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::send`].
    pub async fn redirect(self) -> Result<Response, Error> {
        self.send(|login| login.redirect()).await
    }

    /// Render an auto-submitting POST form, including its CSP.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::send`].
    pub async fn post(self) -> Result<Response, Error> {
        self.send(|login| login.post()).await
    }

    /// Configure the core login, then choose its outbound binding.
    ///
    /// # Errors
    ///
    /// Fails on invalid return paths, a replaced RelayState, an unmounted ACS,
    /// failure to create the AuthnRequest, or a storage failure.
    pub async fn send(
        self,
        build: impl FnOnce(saml_rs::Login<'_>) -> Result<Started<AuthnRequest>, SamlError>
            + Send
            + 'static,
    ) -> Result<Response, Error> {
        self.start(move |app, state| {
            let idp = app.idp();
            let login = app.sp.identity_provider(&idp).login().relay_state(state);
            build(if app.allow_loopback_http {
                login
            } else {
                login.require_https()
            })
        })
        .await
    }

    /// Start with core options, replacing any supplied RelayState.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::send`]. Artifact delivery requires
    /// [crate::SamlBuilder::request_artifacts] for the selected index.
    pub async fn send_with_options(self, options: StartSso) -> Result<Response, Error> {
        self.start(move |app, state| {
            let options = options.relay_state(state);
            let options = if app.allow_loopback_http {
                options
            } else {
                options.require_https()
            };
            if let Some(delivery) = options.artifact_delivery() {
                let requests = app
                    .requests
                    .as_ref()
                    .filter(|r| r.delivery.endpoint_index() == delivery.endpoint_index())
                    .ok_or_else(|| {
                        SamlError::Invalid("unmounted request artifact service".into())
                    })?;
                let mut store = requests.store.lock().map_err(|_| {
                    SamlError::artifact_store_unavailable("request store lock poisoned")
                })?;
                app.sp.start_sso_artifact(&app.idp(), options, &mut store)
            } else {
                app.sp.start_sso(&app.idp(), options)
            }
        })
        .await
    }

    async fn start(
        self,
        build: impl FnOnce(&crate::Inner, saml_rs::RelayState) -> Result<Started<AuthnRequest>, SamlError>
            + Send
            + 'static,
    ) -> Result<Response, Error> {
        let s = &self.app.0;
        let target = http::return_to(&s.base, self.path.as_deref())?;
        if self
            .context_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 1024)
        {
            return Err(Error::Invalid("invalid context ID"));
        }
        let attempt = Attempt::new()?;
        let relay = attempt.relay_state();
        let app = self.app.clone();
        let (request, mut response, leaf) = s
            .runtime
            .run(move |_| {
                let s = &app.0;
                let started = build(s, relay.clone())?;
                let pending = &started.pending;
                if pending.relay_state() != Some(&relay)
                    || started.outbound.relay_state() != Some(&relay)
                    || started.outbound.id() != pending.request_id()
                    || pending.idp_entity_id() != s.initial_idp.entity_id()
                {
                    return Err(Error::Configuration("login replaced the pending request"));
                }
                let leaf = app.solicited(pending.acs().binding())?.leaf();
                if pending.acs().location().as_str() != s.url(leaf) {
                    return Err(Error::Configuration("unmounted assertion consumer"));
                }
                let response = http::outbound(&started.outbound, s.allow_loopback_http)?;
                Ok((pending.snapshot(), response, leaf))
            })
            .await?;
        let login = PendingLogin {
            request,
            return_to: target,
            context_id: self.context_id,
        };
        attempt.save(s, leaf, &login, &mut response).await?;
        Ok(response)
    }
}

#[derive(Clone, Copy)]
enum Consumer {
    Post,
    SimpleSign,
    Artifact,
    Unsolicited,
}

impl Consumer {
    fn leaf(self) -> &'static str {
        match self {
            Self::Post => "acs",
            Self::SimpleSign => "simple-sign",
            Self::Artifact => "artifact",
            Self::Unsolicited => "unsolicited",
        }
    }
}

impl Saml {
    /// Start a login in an application handler.
    pub fn login(&self) -> Login {
        Login {
            app: self.clone(),
            path: None,
            context_id: None,
        }
    }

    /// Mount login, metadata, and the configured solicited assertion consumers.
    ///
    /// The handler runs after verification and can use the application's state
    /// and request-parts extractors. The SAML exchange consumes the body.
    pub fn routes<H, T, S>(&self, handler: H) -> Router<S>
    where
        H: Handler<T, S>,
        T: 'static,
        S: Clone + Send + Sync + 'static,
    {
        let metadata = self.clone();
        let app = self.clone();
        let mut routes = Router::new()
            .route(
                &self.0.path("metadata"),
                get(move || async move { metadata.metadata() }),
            )
            .route(
                &self.0.path("login"),
                get(move |req: Request| async move {
                    app.0
                        .complete(Stage::Login, app.default_login(req).await, Outcome::Started)
                })
                .head(http::method_not_allowed),
            )
            .route(&self.0.path("acs"), self.acs(handler.clone()));
        if self.0.simple_sign {
            routes = routes.route(
                &self.0.path("simple-sign"),
                self.consumer(Consumer::SimpleSign, handler.clone()),
            );
        }
        if self.0.artifact.is_some() {
            routes = routes.route(
                &self.0.path("artifact"),
                self.consumer(Consumer::Artifact, handler),
            );
        }
        if let Some(requests) = &self.0.requests {
            let app = self.clone();
            routes = routes.route(
                &requests.path,
                post(move |request| crate::request_artifact::answer(app, request)),
            );
        }
        routes
    }

    async fn default_login(&self, req: Request) -> Result<Response, Error> {
        let mut login = self.login();
        login.path = http::query_return_path(req.uri().query())?;
        match self.0.request_binding {
            SsoRequestBinding::Redirect => login.redirect().await,
            SsoRequestBinding::Post => login.post().await,
            SsoRequestBinding::SimpleSign => login.send(|login| login.simple_sign()).await,
            SsoRequestBinding::Artifact => {
                let requests = self.0.requests.as_ref().ok_or(Error::Forbidden)?;
                login
                    .send_with_options(StartSso::artifact(requests.delivery))
                    .await
            }
            _ => Err(Error::Configuration("unsupported login binding")),
        }
    }

    /// Mount the solicited POST callback separately at the configured `/acs` path.
    pub fn acs<H, T, S>(&self, handler: H) -> MethodRouter<S>
    where
        H: Handler<T, S>,
        T: 'static,
        S: Clone + Send + Sync + 'static,
    {
        self.consumer(Consumer::Post, handler)
    }

    /// Mount one solicited callback without exposing the default login route.
    /// Use `/acs` for POST, `/simple-sign` for SimpleSign and `/artifact` for Artifact.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for a disabled response binding.
    pub fn acs_for<H, T, S>(
        &self,
        binding: SsoResponseBinding,
        handler: H,
    ) -> Result<MethodRouter<S>, Error>
    where
        H: Handler<T, S>,
        T: 'static,
        S: Clone + Send + Sync + 'static,
    {
        Ok(self.consumer(self.solicited(binding)?, handler))
    }

    fn solicited(&self, binding: SsoResponseBinding) -> Result<Consumer, Error> {
        match binding {
            SsoResponseBinding::Post => Ok(Consumer::Post),
            SsoResponseBinding::SimpleSign if self.0.simple_sign => Ok(Consumer::SimpleSign),
            SsoResponseBinding::Artifact if self.0.artifact.is_some() => Ok(Consumer::Artifact),
            _ => Err(Error::Configuration("unsupported response binding")),
        }
    }

    /// Mount an IdP-initiated POST callback at the configured `/unsolicited` path.
    /// The IdP can initiate sign-in without proof that this browser asked for it.
    /// Check account policy explicitly. RelayState never selects a redirect.
    ///
    /// # Errors
    ///
    /// Fails unless [`crate::SamlBuilder::allow_unsolicited_login`] was selected.
    pub fn unsolicited_acs<H, T, S>(&self, handler: H) -> Result<MethodRouter<S>, Error>
    where
        H: Handler<T, S>,
        T: 'static,
        S: Clone + Send + Sync + 'static,
    {
        if !self.0.unsolicited {
            return Err(Error::Configuration("unsolicited login is disabled"));
        }
        Ok(self.consumer(Consumer::Unsolicited, handler))
    }

    fn consumer<H, T, S>(&self, kind: Consumer, handler: H) -> MethodRouter<S>
    where
        H: Handler<T, S>,
        T: 'static,
        S: Clone + Send + Sync + 'static,
    {
        let app = self.clone();
        let callback = move |State(state): State<S>, req: Request| async move {
            let mut consumed = None;
            let mut response = match app.read_login(req, kind, &mut consumed).await {
                Ok((mut parts, login)) => {
                    app.0.observe(Stage::Acs, Outcome::Verified, None);
                    parts.extensions.insert(login);
                    parts.headers.remove(header::CONTENT_LENGTH);
                    parts.headers.remove(header::CONTENT_TYPE);
                    handler
                        .call(Request::from_parts(parts, Body::empty()), state)
                        .await
                }
                Err(error) => app.0.failure(Stage::Acs, error),
            };
            if let Some(attempt) = consumed {
                attempt.clear(&mut response);
            }
            http::no_store(&mut response);
            response
        };
        if matches!(kind, Consumer::Artifact) {
            get(callback.clone())
                .head(http::method_not_allowed)
                .post(callback)
        } else {
            post(callback)
        }
    }

    async fn read_login(
        &self,
        req: Request,
        kind: Consumer,
        consumed: &mut Option<Attempt>,
    ) -> Result<(Parts, VerifiedLogin), Failure> {
        let s = &self.0;
        let leaf = kind.leaf();
        http::ensure_path(&req, &s.path(leaf))?;
        let (parts, body) = req.into_parts();
        let input = if matches!(kind, Consumer::Artifact) {
            Input::Artifact(read_artifact(&parts, body, s.body_limit).await?)
        } else {
            let fields = http::form_body(&parts.headers, body, s.body_limit).await?;
            let binding = if matches!(kind, Consumer::SimpleSign) {
                Binding::SimpleSign
            } else {
                Binding::Post
            };
            if http::form_kind(binding, &fields)? != http::MessageKind::Response {
                return Err(Error::Invalid("expected a login response").into());
            }
            Input::Message(if binding == Binding::SimpleSign {
                Inbound::simple_sign(fields)
            } else {
                Inbound::post(fields)
            })
        };
        let mut exchange;
        let (request, redirect, context_id) = if matches!(kind, Consumer::Unsolicited) {
            exchange = s.runtime.acquire()?;
            (None, Redirect::to(&http::return_to(&s.base, None)?), None)
        } else {
            let relay = match &input {
                Input::Artifact(delivered) => delivered.relay_state().cloned(),
                Input::Message(message) => message.unverified_relay_state()?,
            };
            let attempt = Attempt::from_headers(&parts.headers, relay.as_ref())
                .map_err(Failure::correlation)?;
            exchange = match &input {
                Input::Artifact(_) => s.runtime.acquire_artifact(),
                Input::Message(_) => s.runtime.acquire(),
            }?;
            let record: PendingLogin = attempt.take(s, leaf).await?;
            *consumed = Some(attempt);
            let pending = PendingAuthnRequest::from_snapshot(record.request)?;
            if pending.acs().location().as_str() != s.url(leaf)
                || pending.relay_state() != relay.as_ref()
                || pending.idp_entity_id() != s.initial_idp.entity_id()
            {
                return Err(Failure::correlation(Error::Forbidden));
            }
            (
                Some(pending),
                http::stored_return_to(&s.base, &record.return_to)?,
                record.context_id,
            )
        };
        let idp = s.idp();
        let input = match input {
            Input::Artifact(delivered) => {
                artifact::resolve(self, &mut exchange, idp.clone(), delivered).await?
            }
            Input::Message(input) => input,
        };
        let logouts = match &s.logouts {
            Some(load) => load().await?,
            None => Vec::new(),
        };
        let app = self.clone();
        let session = exchange
            .run(move |cache| {
                let s = &app.0;
                let validation = s.validation(cache, leaf)?;
                Ok(match request {
                    Some(request) => s.sp.finish_sso_with_outstanding_logout(
                        &idp, &request, input, validation, &logouts,
                    )?,
                    None => s.sp.accept_unsolicited_sso_with_outstanding_logout(
                        &idp, input, validation, &logouts,
                    )?,
                })
            })
            .await?;
        Ok((
            parts,
            VerifiedLogin {
                connection: s.connection.clone(),
                session: Arc::new(session),
                redirect,
                context_id,
            },
        ))
    }
}

enum Input {
    Message(Inbound<SsoResponse>),
    Artifact(DeliveredArtifact),
}

fn check_artifact_field(name: &str) -> Result<(), Error> {
    match name {
        "SAMLRequest" | "SAMLResponse" | "SAMLEncoding" | "SigAlg" | "Signature" | "KeyInfo" => {
            Err(Error::Invalid("mixed artifact and message fields"))
        }
        _ => Ok(()),
    }
}

pub(crate) async fn read_artifact(
    parts: &Parts,
    body: Body,
    limit: usize,
) -> Result<DeliveredArtifact, Error> {
    if parts.method == Method::GET {
        let query = parts
            .uri
            .query()
            .ok_or(Error::Invalid("missing artifact query"))?;
        if query.len() > limit || query.split('&').count() > http::MAX_FIELDS {
            return Err(Error::TooLarge);
        }
        for (name, _) in url::form_urlencoded::parse(query.as_bytes()) {
            check_artifact_field(&name)?;
        }

        Ok(DeliveredArtifact::from_query(query)?)
    } else {
        let fields = http::form_body(&parts.headers, body, limit).await?;
        for field in &fields {
            check_artifact_field(field.name())?;
        }
        Ok(DeliveredArtifact::from_form(&fields)?)
    }
}
