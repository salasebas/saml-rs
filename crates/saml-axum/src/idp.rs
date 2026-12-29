use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Body,
    extract::{FromRequestParts, Request, State},
    handler::Handler,
    http::{header, request::Parts},
    response::Response,
    routing::{get, post},
    Router,
};
use saml_rs::{
    ArtifactDelivery, ArtifactResolutionService, ArtifactStore, AuthnRequest, IdentityProvider,
    IdpConfig, Inbound, LoginResponse, Received, ReplayCache, SamlError, SpDescriptor,
    SsoAssertion, SsoAssertionLocation, SsoOutcome, SsoRequestBinding, SsoResponseBinding, Status,
    SubordinateStatusCode,
};
use saml_web::{Replay, ARTIFACT_REPLAY_LIMIT};
use url::{form_urlencoded, Url};

use crate::{artifact, http, Error, Runtime, DEFAULT_BODY_LIMIT, DEFAULT_CONCURRENCY};

pub(crate) const MAX_REQUEST_AGE: Duration = Duration::from_secs(300);

/// Host an identity provider for one trusted service provider.
///
/// The application authenticates the user and decides which attributes to release.
/// The adapter validates login requests and sends the application's answer.
///
/// # Examples
///
/// Let your sign-in policy decide whether to issue an assertion or return
/// a SAML error to the SP.
///
/// ```no_run
/// use axum::{response::Response, Router};
/// use saml_rs::{IdpConfig, InMemoryReplayCache, SpDescriptor};
/// use saml_axum::{Error, Idp, IdpLogin};
/// use std::sync::{Arc, Mutex};
/// # async fn authenticate(
/// #     _: &saml_rs::Received<saml_rs::AuthnRequest>,
/// # ) -> Result<saml_rs::SsoAssertion, saml_rs::Status> {
/// #     Err(saml_rs::Status::responder())
/// # }
///
/// async fn sign_in(login: IdpLogin) -> Result<Response, Error> {
///     match authenticate(login.received()).await {
///         Ok(assertion) => login.accept(assertion).await,
///         Err(status) => login.deny(status).await,
///     }
/// }
///
/// fn routes(config: IdpConfig, trusted_sp: SpDescriptor) -> Result<Router, Error> {
///     let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(4096)));
///     let idp = Idp::new("https://idp.example.org/saml", config, trusted_sp, replay)?;
///     Ok(idp.routes(sign_in))
/// }
/// ```
pub struct Idp {
    pub(crate) idp: IdentityProvider,
    pub(crate) sp: SpDescriptor,
    pub(crate) runtime: Runtime,
    pub(crate) body_limit: usize,
    pub(crate) artifact: Option<artifact::Issuance>,
    pub(crate) requests: Option<Box<dyn crate::ArtifactResolver>>,
    pub(crate) artifact_replay: Replay,
    base: Url,
    endpoints: Vec<SignOn>,
    resolution: Vec<ArtifactResolutionService>,
    simple_sign_responses: bool,
}

struct SignOn {
    path: String,
    binding: SsoRequestBinding,
}

fn local_path(base: &Url, endpoint: &str) -> Result<String, Error> {
    let leaf = endpoint
        .strip_prefix(base.as_str())
        .ok_or(Error::Configuration(
            "IdP endpoint is outside the public mount",
        ))?;
    let path = format!("{}{leaf}", base.path());
    http::static_path(&path)?;
    Ok(path)
}

impl Idp {
    /// Configure the HTTPS mount, local IdP, trusted SP and shared replay cache.
    ///
    /// Authenticate the SP metadata before supplying its descriptor. Each clone
    /// of `replay` must share the same entries and implement
    /// [`ReplayCache::check_and_store_live`]. The IdP records accepted signed
    /// requests for their full validity window. The maximum age is five minutes
    /// plus the core's five minutes of clock skew.
    ///
    /// # Errors
    ///
    /// Returns an error for missing signing credentials, unsupported request
    /// bindings, multiple URLs for a binding, overlapping routes or a login
    /// URL outside the mount. Requests can use Redirect, POST or SimpleSign.
    /// Login URLs must use static paths without a query or fragment.
    pub fn new(
        public_url: &str,
        config: IdpConfig,
        sp: SpDescriptor,
        replay: impl ReplayCache + Clone + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        Self::configure(public_url, config, sp, replay, None)
    }

    /// Accept request artifacts by GET and POST for one trusted SP.
    ///
    /// Follow [Self::new] for replay storage. The resolver must use mutual
    /// authentication, integrity and confidentiality with this SP and return
    /// [crate::AuthenticatedSoapPeer] in the response extensions.
    ///
    /// `replay` holds no artifacts. The IdP records each received artifact in
    /// a separate cache of 65,536 entries in this process and keeps it for one
    /// hour. Replicas must share one through [Self::with_artifact_replay_cache].
    ///
    /// Eight artifact logins can wait for the SP at a time. They take no slot
    /// from other logins.
    ///
    /// Any client can block artifact logins by filling the cache or taking
    /// all eight slots. Limit requests per client at the artifact endpoint.
    ///
    /// # Errors
    ///
    /// Returns the errors of [Self::new] and rejects missing Artifact SSO
    /// or SOAP services, ambiguous indices and non-HTTPS SOAP URLs.
    pub fn new_with_request_artifacts(
        public_url: &str,
        config: IdpConfig,
        sp: SpDescriptor,
        replay: impl ReplayCache + Clone + Send + Sync + 'static,
        resolver: impl crate::ArtifactResolver + 'static,
    ) -> Result<Self, Error> {
        let mut indices = std::collections::HashSet::new();
        let mut has_soap = false;
        for service in sp.artifact_resolution_services()? {
            if service.is_soap() {
                http::check_endpoint(service.location(), false)?;
                has_soap = true;
            }
            if !indices.insert(service.index()) {
                return Err(Error::Configuration("ambiguous SP resolution index"));
            }
        }
        if !has_soap
            || !config
                .metadata()
                .sso_endpoints()
                .iter()
                .any(|e| e.binding() == SsoRequestBinding::Artifact)
        {
            return Err(Error::Configuration("missing request artifact endpoint"));
        }
        Self::configure(public_url, config, sp, replay, Some(Box::new(resolver)))
    }

    fn configure(
        public_url: &str,
        config: IdpConfig,
        sp: SpDescriptor,
        replay: impl ReplayCache + Clone + Send + Sync + 'static,
        requests: Option<Box<dyn crate::ArtifactResolver>>,
    ) -> Result<Self, Error> {
        let base = http::mount(public_url, false)?;
        if !config
            .credentials()
            .has_signing_key_for(&config.algorithms().signature)
        {
            return Err(Error::Configuration("IdP signing credentials required"));
        }
        let mut endpoints = Vec::<SignOn>::new();
        for endpoint in config.metadata().sso_endpoints() {
            let binding = endpoint.binding();
            let path = local_path(&base, endpoint.location().as_str())?;
            if binding != SsoRequestBinding::Artifact || requests.is_none() {
                http::check_login_binding(binding)?;
            }
            if path == format!("{}metadata", base.path())
                || endpoints.iter().any(|other| {
                    other.binding == binding
                        || (other.path == path
                            && (binding == SsoRequestBinding::Artifact
                                || other.binding == SsoRequestBinding::Artifact
                                || (binding != SsoRequestBinding::Redirect
                                    && other.binding != SsoRequestBinding::Redirect)))
                })
            {
                return Err(Error::Configuration("ambiguous IdP login routes"));
            }
            endpoints.push(SignOn { path, binding });
        }
        Ok(Self {
            resolution: config.metadata().artifact_resolution_services().to_vec(),
            idp: IdentityProvider::new(config),
            sp,
            runtime: Runtime::new(replay, DEFAULT_CONCURRENCY)?,
            body_limit: DEFAULT_BODY_LIMIT,
            requests,
            artifact_replay: Replay::memory(ARTIFACT_REPLAY_LIMIT),
            artifact: None,
            simple_sign_responses: false,
            base,
            endpoints,
        })
    }

    /// Record received request artifacts in this cache instead of the default one.
    ///
    /// Any client can add entries without a session, so share no capacity with
    /// the cache given to [`Self::new_with_request_artifacts`]. Every clone must
    /// share the same entries. A full cache refuses further artifacts until an
    /// entry expires. Other logins continue.
    #[must_use]
    pub fn with_artifact_replay_cache(
        mut self,
        cache: impl ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
        self.artifact_replay = Replay::new(cache);
        self
    }

    /// Allow SimpleSign responses, including refusals, to a trusted SP's
    /// published SimpleSign assertion consumer. Configuring an inbound
    /// SimpleSign login endpoint does not enable this response binding.
    #[must_use]
    pub fn allow_simple_sign_responses(mut self) -> Self {
        self.simple_sign_responses = true;
        self
    }

    /// Enable HTTP-Artifact responses and mount their SOAP resolution endpoint.
    ///
    /// Give the browser a redirect or form with `delivery`. Every clone of
    /// `store` must share the same single-use artifacts. Protect the SOAP
    /// exchange with TLS, including any connection through a reverse proxy.
    /// The adapter checks the final HTTPS destination before storing an
    /// artifact, including one that carries a refusal.
    ///
    /// # Errors
    ///
    /// Returns an error if the delivery index has no local resolution URL,
    /// that URL conflicts with another route, or its path is not static.
    pub fn with_artifacts(
        mut self,
        delivery: ArtifactDelivery,
        store: impl ArtifactStore + Clone + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let service = self
            .resolution
            .iter()
            .find(|service| delivery.endpoint_index() == service.index())
            .ok_or(Error::Configuration("unknown artifact resolution index"))?;
        let path = local_path(&self.base, service.location().as_str())?;
        if path == format!("{}metadata", self.base.path())
            || self.endpoints.iter().any(|endpoint| endpoint.path == path)
        {
            return Err(Error::Configuration(
                "conflicting artifact resolution route",
            ));
        }
        self.artifact = Some(artifact::Issuance::new(
            delivery,
            store,
            service.location().clone(),
            path,
        ));
        Ok(self)
    }

    /// Mount metadata at `GET <mount>/metadata` and login at each published SSO URL.
    ///
    /// Redirect uses GET. POST and SimpleSign need separate POST paths.
    /// The adapter checks the request and the assertion consumer before it
    /// calls `handler`. Extract [`IdpLogin`] and any application state or
    /// session from the request parts. The adapter consumes the request body.
    /// A request that also carries a `SAMLart` field is ambiguous and fails.
    pub fn routes<S, H, T>(self, handler: H) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
        H: Handler<T, S>,
        T: 'static,
    {
        let app = Arc::new(self);
        let metadata = app.clone();
        let mut router = Router::new().route(
            &format!("{}metadata", app.base.path()),
            get(move || async move { http::metadata(metadata.idp.metadata_xml()) }),
        );
        for endpoint in &app.endpoints {
            let idp = app.clone();
            let handler = handler.clone();
            let binding = endpoint.binding;
            let path = endpoint.path.clone();
            let login = move |State(state): State<S>, request: Request| async move {
                http::ensure_path(&request, &path)?;
                let (mut parts, body) = request.into_parts();
                let input = if binding == SsoRequestBinding::Artifact {
                    Input::Artifact(
                        crate::login::read_artifact(&parts, body, idp.body_limit).await?,
                    )
                } else {
                    Input::Message(read_login(binding, &parts, body, idp.body_limit).await?)
                };
                let action = match &input {
                    Input::Artifact(_) => idp.runtime.acquire_artifact(),
                    Input::Message(_) => idp.runtime.acquire(),
                }?
                .run(move |cache| idp.receive(input, cache))
                .await?;
                let mut response = match action {
                    Action::Answer(response) => response,
                    Action::Ask(login) => {
                        parts.headers.remove(header::CONTENT_TYPE);
                        parts.headers.remove(header::CONTENT_LENGTH);
                        parts.extensions.insert(login);
                        handler
                            .call(Request::from_parts(parts, Body::empty()), state)
                            .await
                    }
                };
                http::no_store(&mut response);
                Ok::<_, Error>(response)
            };
            let method = if binding == SsoRequestBinding::Artifact {
                get(login.clone())
                    .post(login)
                    .head(http::method_not_allowed)
            } else if binding == SsoRequestBinding::Redirect {
                get(login).head(http::method_not_allowed)
            } else {
                post(login)
            };
            router = router.route(&endpoint.path, method);
        }
        if let Some(issuance) = &app.artifact {
            let idp = app.clone();
            router = router.route(
                issuance.path(),
                post(move |request| artifact::answer(idp, request)),
            );
        }
        router
    }

    fn receive(
        self: Arc<Self>,
        input: Input,
        cache: &mut dyn ReplayCache,
    ) -> Result<Action, Error> {
        let peer = self.idp.service_provider(&self.sp);
        let result = match input {
            Input::Message(input) => peer
                .receive_login(MAX_REQUEST_AGE)
                .inbound(input, cache)
                .map_err(Error::from),
            Input::Artifact(delivered) => crate::request_artifact::resolve(&self, delivered, cache),
        };
        let received = match result {
            Err(Error::Saml(error)) => match *error {
                SamlError::AuthnRequestRefused { refusal, .. } => {
                    return self
                        .select(|binding| self.issue(peer.respond_login_refusal(&refusal), binding))
                        .map(Action::Answer);
                }
                error => return Err(error.into()),
            },
            other => other?,
        };
        let (binding, location) =
            self.select(|binding| Ok((binding, peer.sso_assertion_location(&received, binding)?)))?;
        let status = match location {
            SsoAssertionLocation::Published(url) => {
                http::check_endpoint(url.as_str(), false)?;
                let login = IdpLogin {
                    host: self,
                    received,
                    binding,
                };
                return Ok(Action::Ask(Arc::new(Mutex::new(Some(login)))));
            }
            SsoAssertionLocation::UnpublishedProtocolBinding => {
                Status::requester().with_subordinate(SubordinateStatusCode::unsupported_binding())
            }
            _ => Status::requester(),
        };
        let response = peer.respond_login(&received, SsoOutcome::Failure(status));
        self.issue(response, binding).map(Action::Answer)
    }

    fn select<T>(
        &self,
        mut resolve: impl FnMut(SsoResponseBinding) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut failure = Error::Configuration("no supported assertion consumer");
        for binding in [
            SsoResponseBinding::Post,
            SsoResponseBinding::SimpleSign,
            SsoResponseBinding::Artifact,
        ] {
            if (binding == SsoResponseBinding::SimpleSign && !self.simple_sign_responses)
                || (binding == SsoResponseBinding::Artifact && self.artifact.is_none())
            {
                continue;
            }
            if self.sp.assertion_consumer_location(binding)?.is_none() {
                continue;
            }
            match resolve(binding) {
                Err(Error::Saml(error))
                    if matches!(
                        *error,
                        SamlError::Invalid(_)
                            | SamlError::MissingMetadata(_)
                            | SamlError::DestinationMismatch { .. }
                    ) =>
                {
                    failure = Error::Saml(error)
                }
                result => return result,
            }
        }
        Err(failure)
    }

    fn issue(
        &self,
        response: LoginResponse<'_>,
        binding: SsoResponseBinding,
    ) -> Result<Response, Error> {
        let outbound = match binding {
            SsoResponseBinding::Post => response.post()?,
            SsoResponseBinding::SimpleSign => response.simple_sign()?,
            SsoResponseBinding::Artifact => {
                let issuance = self
                    .artifact
                    .as_ref()
                    .ok_or(Error::Configuration("artifacts disabled"))?;
                return issuance.issue(response);
            }
            _ => return Err(Error::Configuration("unsupported IdP response binding")),
        };
        http::outbound(&outbound, false)
    }
}

async fn read_login(
    binding: SsoRequestBinding,
    parts: &Parts,
    body: Body,
    limit: usize,
) -> Result<Inbound<AuthnRequest>, Error> {
    match binding {
        SsoRequestBinding::Redirect => {
            let query = parts
                .uri
                .query()
                .ok_or(Error::Invalid("missing SAML query"))?;
            if query.len() > limit || query.split('&').count() > http::MAX_FIELDS {
                return Err(Error::TooLarge);
            }
            if form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "SAMLart") {
                return Err(Error::Invalid("unexpected artifact in login request"));
            }
            Ok(Inbound::redirect(query))
        }
        SsoRequestBinding::Post | SsoRequestBinding::SimpleSign => {
            let fields = http::form_body(&parts.headers, body, limit).await?;
            if http::form_kind(binding.into(), &fields)? != http::MessageKind::Request {
                return Err(Error::Invalid("expected a login request"));
            }
            if binding == SsoRequestBinding::SimpleSign {
                Ok(Inbound::simple_sign(fields))
            } else {
                Ok(Inbound::post(fields))
            }
        }
        _ => Err(Error::Configuration("unsupported IdP login binding")),
    }
}

enum Input {
    Message(Inbound<AuthnRequest>),
    Artifact(saml_rs::DeliveredArtifact),
}

enum Action {
    Ask(Arc<Mutex<Option<IdpLogin>>>),
    Answer(Response),
}

/// A login request the application can answer once.
///
/// For a multi-step login, keep this value server-side, bind it to the browser,
/// and expire it promptly. Enforce `ForceAuthn`, `IsPassive`, the requested
/// subject and the requested authentication context when you authenticate the user.
pub struct IdpLogin {
    host: Arc<Idp>,
    received: Received<AuthnRequest>,
    binding: SsoResponseBinding,
}

impl IdpLogin {
    /// Inspect the request and its [signature status](Received::authentication).
    ///
    /// Treat unauthenticated request content as advice. A request signature
    /// authenticates the SP. The application still has to authenticate the user.
    pub fn received(&self) -> &Received<AuthnRequest> {
        &self.received
    }

    /// Issue an assertion for a subject the application has authenticated.
    ///
    /// # Errors
    ///
    /// Returns an error if the assertion fails the core's checks or the response
    /// cannot be signed, stored or sent to the registered HTTPS endpoint.
    pub async fn accept(self, assertion: SsoAssertion) -> Result<Response, Error> {
        self.respond(SsoOutcome::Success(assertion)).await
    }

    /// Send the SP a correlated error response without an assertion.
    ///
    /// # Errors
    ///
    /// Returns an error for a success status or a failure to issue the response.
    pub async fn deny(self, status: Status) -> Result<Response, Error> {
        self.respond(SsoOutcome::Failure(status)).await
    }

    async fn respond(self, outcome: SsoOutcome) -> Result<Response, Error> {
        let runtime = self.host.runtime.clone();
        runtime
            .run(move |_| {
                let peer = self.host.idp.service_provider(&self.host.sp);
                self.host
                    .issue(peer.respond_login(&self.received, outcome), self.binding)
            })
            .await
    }
}

impl<S> FromRequestParts<S> for IdpLogin
where
    S: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Error> {
        parts
            .extensions
            .remove::<Arc<Mutex<Option<Self>>>>()
            .ok_or(Error::Forbidden)?
            .lock()
            .map_err(|_| Error::Unavailable)?
            .take()
            .ok_or(Error::Forbidden)
    }
}
