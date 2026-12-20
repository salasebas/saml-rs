//! Browser SSO and browser logout for Warp.

mod form;
mod pending;
mod soap;
mod sp;

use form::{Input, Login};
use saml_rs_web::LoginAction;

use saml_rs::{
    AuthnRequest, EndpointUrl, IdentityProvider, IdpConfig, Inbound, Outbound, OutboundDelivery,
    Received, SamlError, SpDescriptor, SsoOutcome, SsoRequestBinding,
};
use std::future::Future;
use std::sync::Arc;
use tokio::task::spawn_blocking;
use url::Url;
use warp::{
    filters::BoxedFilter,
    http::{header, HeaderMap, StatusCode},
    reply::Response,
    Filter, Reply,
};

mod tenants;
pub use saml_rs_web::{
    AuthenticatedSoapPeer, Event, IdpArtifacts, LoginOptions, LogoutHooks, LogoutSessions, Outcome,
    SoapReply, SpArtifacts, Stage, TenantRegistry, TenantResolver, Unavailable, VerifiedLogout,
};
pub use sp::{Sp, VerifiedLogin};
pub use tenants::tenant_routes;

type Result<T> = std::result::Result<T, StatusCode>;

fn reply(result: Result<Response>) -> Response {
    result.unwrap_or_else(Reply::into_response)
}

fn query() -> impl Filter<Extract = (String,), Error = std::convert::Infallible> + Clone {
    warp::query::raw().or(warp::any().map(String::new)).unify()
}

#[cfg(feature = "redis")]
pub use saml_rs_web::RedisStore;
use saml_rs_web::Replay;
pub use saml_rs_web::{MemoryStore, PendingStore, StoreError};

fn replay() -> Replay {
    Replay::memory(16384)
}

fn internal<T>(_: T) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

fn invalid<T>(_: T) -> StatusCode {
    StatusCode::BAD_REQUEST
}

fn metadata(xml: &str) -> Response {
    warp::reply::with_header(
        xml.to_owned(),
        header::CONTENT_TYPE,
        "application/samlmetadata+xml",
    )
    .into_response()
}

fn outbound<M>(message: &Outbound<M>, loopback: bool) -> Result<Response> {
    let mut response = match message.delivery() {
        OutboundDelivery::Redirect(location) => {
            let url = Url::parse(location).map_err(internal)?;
            if url.scheme() != "https" && !(loopback && local_http(&url)) {
                return Err(internal(()));
            }
            warp::http::Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, location)
                .body(Default::default())
                .map_err(internal)?
        }
        OutboundDelivery::PostForm(form) => {
            let url = post_target(form.action().as_str()).ok_or_else(|| internal(()))?;
            let policy = saml_rs_web::post_csp(&url);
            warp::reply::with_header(
                warp::reply::html(form.to_html_document()),
                header::CONTENT_SECURITY_POLICY,
                policy,
            )
            .into_response()
        }
        _ => return Err(internal(())),
    };
    for item in message.headers() {
        response.headers_mut().append(
            header::HeaderName::try_from(item.name()).map_err(internal)?,
            header::HeaderValue::try_from(item.value()).map_err(internal)?,
        );
    }
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

fn local_http(url: &Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// One identity provider and its trusted SP. Share one `Arc<Idp>` across filters.
pub struct Idp {
    artifacts: IdpArtifacts,
    idp: IdentityProvider,
    sp: SpDescriptor,
    replay: Replay,
    endpoints: Vec<Endpoint>,
    simple_responses: bool,
}

struct Endpoint {
    relative: String,
    path: String,
    binding: SsoRequestBinding,
    recipient: EndpointUrl,
}
type Request = Input<AuthnRequest>;

impl Idp {
    /// Use a replay cache whose clones share atomic claims across all replicas.
    #[must_use]
    pub fn with_replay_cache(
        mut self,
        cache: impl saml_rs::ReplayCache + Clone + Send + Sync + 'static,
    ) -> Self {
        self.replay = Replay::new(cache);
        self
    }

    /// Configure a Redirect SSO endpoint with POST responses.
    pub fn new(idp: IdentityProvider, sp: SpDescriptor) -> Self {
        Self {
            artifacts: IdpArtifacts::default(),
            idp,
            sp,
            replay: replay(),
            endpoints: Vec::new(),
            simple_responses: false,
        }
    }

    /// Serve all configured browser login endpoints under an HTTPS mount.
    ///
    /// # Errors
    /// Rejects ambiguous routes, missing signing keys, unsupported bindings and endpoints outside the mount.
    pub fn with_mount(
        base: Url,
        config: IdpConfig,
        sp: SpDescriptor,
    ) -> std::result::Result<Self, SamlError> {
        Self::with_artifacts(base, config, sp, IdpArtifacts::default())
    }

    /// Serve the configured browser bindings and enable artifact resolution over HTTPS.
    ///
    /// # Errors
    /// Rejects invalid mounts, credentials or login endpoints.
    pub fn with_artifacts(
        base: Url,
        config: IdpConfig,
        sp: SpDescriptor,
        artifacts: IdpArtifacts,
    ) -> std::result::Result<Self, SamlError> {
        if base.scheme() != "https"
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(SamlError::Invalid("invalid IdP mount".into()));
        }
        if !config
            .credentials()
            .has_signing_key_for(&config.algorithms().signature)
        {
            return Err(SamlError::Invalid(
                "IdP signing credentials required".into(),
            ));
        }
        if artifacts.resolution_endpoint().is_some_and(|endpoint| {
            endpoint.as_str() != format!("{}/resolve", base.as_str().trim_end_matches('/'))
        }) {
            return Err(SamlError::Invalid("invalid IdP resolution mount".into()));
        }
        let prefix = format!("{}/", base.path().trim_end_matches('/'));
        let mut endpoints = Vec::new();
        for endpoint in artifacts.sso_endpoints(&config)? {
            let url = Url::parse(endpoint.location().as_str())
                .map_err(|_| SamlError::Invalid("invalid SSO URL".into()))?;
            let relative = url
                .path()
                .strip_prefix(&prefix)
                .filter(|tail| {
                    url.query().is_none()
                        && url.origin() == base.origin()
                        && !tail.is_empty()
                        && *tail != "metadata"
                })
                .ok_or_else(|| SamlError::Invalid("invalid SSO mount path".into()))?;
            endpoints.push(Endpoint {
                relative: relative.to_owned(),
                path: url.path().to_owned(),
                binding: endpoint.binding(),
                recipient: endpoint.location().clone(),
            });
        }
        if endpoints.is_empty() {
            return Err(SamlError::Invalid("no login endpoints".into()));
        }
        Ok(Self {
            artifacts,
            endpoints,
            ..Self::new(IdentityProvider::new(config), sp)
        })
    }

    /// Allow SimpleSign responses and refusals to a registered SimpleSign callback.
    #[must_use]
    pub fn allow_simple_sign_responses(mut self) -> Self {
        self.simple_responses = true;
        self
    }

    /// Publish the configured IdP metadata.
    pub fn metadata(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        warp::path!("metadata")
            .and(warp::get())
            .map(move || metadata(state.idp.metadata_xml()))
            .boxed()
    }

    /// Mount the SOAP endpoint for signed resolution requests at `/resolve` over HTTPS.
    pub fn resolve(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        soap::filter(move |path, _, body| state.artifacts.answer(&state.idp, &state.sp, path, body))
    }

    /// Validate a login request under the configured policy before the host decides.
    /// Check [`Received::authentication`] before trusting request contents.
    pub fn sso<F, Fut>(self: &Arc<Self>, decide: F) -> BoxedFilter<(Response,)>
    where
        F: Fn(Arc<Received<AuthnRequest>>, HeaderMap) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = SsoOutcome> + Send + 'static,
    {
        let endpoint_filter = |endpoint: Option<&Endpoint>| {
            let state = self.clone();
            let decide = decide.clone();
            let recipient = endpoint.map(|e| e.recipient.clone());
            let input: BoxedFilter<(Request,)> = match endpoint {
                Some(e) if e.binding == SsoRequestBinding::Artifact => {
                    form::artifact(e.path.clone())
                        .or(warp::any().map(|| Err(StatusCode::METHOD_NOT_ALLOWED)))
                        .unify()
                        .boxed()
                }
                Some(e) if e.binding != SsoRequestBinding::Redirect => {
                    let binding = if e.binding == SsoRequestBinding::Post {
                        form::Binding::Post
                    } else {
                        form::Binding::SimpleSign
                    };
                    form::form(e.path.clone(), binding, "SAMLRequest")
                        .map(|input: Result<_>| {
                            input.map(|(headers, message)| (headers, Login::Message(message)))
                        })
                        .boxed()
                }
                _ => {
                    let expected = endpoint.map(|e| e.path.clone());
                    warp::get()
                        .and(warp::path::full())
                        .and(query())
                        .and(warp::header::headers_cloned())
                        .map(move |path: warp::path::FullPath, raw: String, headers| {
                            if expected.as_ref().is_some_and(|p| p != path.as_str())
                                || raw.len() > 1024 * 1024
                                || raw.split('&').count() > 32
                                || url::form_urlencoded::parse(raw.as_bytes())
                                    .any(|(key, _)| key == "SAMLart")
                            {
                                return Err(StatusCode::BAD_REQUEST);
                            }
                            Ok((headers, Login::Message(Inbound::redirect(raw))))
                        })
                        .boxed()
                }
            };
            let relative = endpoint.map_or("sso", |e| e.relative.as_str()).to_owned();
            warp::path::tail()
                .and_then(move |tail: warp::path::Tail| {
                    let matches = tail.as_str() == relative;
                    async move { matches.then_some(()).ok_or_else(warp::reject::not_found) }
                })
                .and(input)
                .then(move |(), request: Request| {
                    let state = state.clone();
                    let decide = decide.clone();
                    let recipient = recipient.clone();
                    async move {
                        match request {
                            Ok((headers, input)) => reply(
                                state
                                    .answer(input, recipient, |request| decide(request, headers))
                                    .await,
                            ),
                            Err(status) => status.into_response(),
                        }
                    }
                })
                .boxed()
        };
        let mut routes = self.endpoints.iter();
        let first = endpoint_filter(routes.next());
        routes.fold(first, |filter, e| {
            filter.or(endpoint_filter(Some(e))).unify().boxed()
        })
    }

    async fn answer<Fut: Future<Output = SsoOutcome>>(
        self: Arc<Self>,
        input: Login<AuthnRequest>,
        recipient: Option<EndpointUrl>,
        decide: impl FnOnce(Arc<Received<AuthnRequest>>) -> Fut,
    ) -> Result<Response> {
        let app = self.clone();
        let action = spawn_blocking(move || {
            saml_rs_web::idp_login(
                &app.idp,
                &app.sp,
                input,
                recipient,
                app.replay.cache().as_mut(),
                app.simple_responses,
                &app.artifacts,
            )
        })
        .await
        .map_err(internal)?
        .map_err(|err| {
            if matches!(err, SamlError::ReplayCacheUnavailable { .. }) {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::FORBIDDEN
            }
        })?;
        let (received, binding) = match action {
            LoginAction::Answer(response) => return outbound(&response, false),
            LoginAction::Ask {
                request,
                binding,
                location,
            } => {
                post_target(location.as_str()).ok_or(StatusCode::FORBIDDEN)?;
                (Arc::<Received<AuthnRequest>>::from(request), binding)
            }
        };
        let outcome = decide(received.clone()).await;
        let response = spawn_blocking(move || {
            saml_rs_web::issue(
                self.idp
                    .service_provider(&self.sp)
                    .respond_login(&received, outcome),
                binding,
                &self.artifacts,
            )
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        outbound(&response, false)
    }
}

fn post_target(endpoint: &str) -> Option<Url> {
    Url::parse(endpoint)
        .ok()
        .filter(|url| url.scheme() == "https")
}
