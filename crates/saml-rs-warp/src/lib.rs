//! Browser SSO and SP-initiated logout for Warp.

mod pending;
mod sp;

use saml_rs::{
    AuthnRequest, IdentityProvider, InMemoryReplayCache, Inbound, Outbound, OutboundDelivery,
    Received, SamlError, SpDescriptor, SsoAssertionLocation, SsoOutcome, SsoResponseBinding,
};
use std::future::Future;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::task::spawn_blocking;
use url::Url;
use warp::{
    filters::BoxedFilter,
    http::{header, HeaderMap, StatusCode},
    reply::Response,
    Filter, Reply,
};

pub use sp::{Sp, VerifiedLogin};

type Result<T> = std::result::Result<T, StatusCode>;

fn reply(result: Result<Response>) -> Response {
    result.unwrap_or_else(Reply::into_response)
}

fn query() -> impl Filter<Extract = (String,), Error = std::convert::Infallible> + Clone {
    warp::query::raw().or(warp::any().map(String::new)).unify()
}

type Replay = Arc<Mutex<InMemoryReplayCache>>;

fn replay() -> Replay {
    Arc::new(Mutex::new(
        InMemoryReplayCache::new().with_max_entries(16384),
    ))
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
    idp: IdentityProvider,
    sp: SpDescriptor,
    replay: Replay,
}

impl Idp {
    /// Configure a Redirect SSO endpoint with POST responses.
    pub fn new(idp: IdentityProvider, sp: SpDescriptor) -> Self {
        Self {
            idp,
            sp,
            replay: replay(),
        }
    }

    /// Publish the configured IdP metadata.
    pub fn metadata(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        warp::path!("metadata")
            .and(warp::get())
            .map(move || metadata(state.idp.metadata_xml()))
            .boxed()
    }

    /// Validate a Redirect request under the configured policy before the host decides.
    /// Check [`Received::authentication`] before trusting request contents.
    pub fn sso<F, Fut>(self: &Arc<Self>, decide: F) -> BoxedFilter<(Response,)>
    where
        F: Fn(Arc<Received<AuthnRequest>>, HeaderMap) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = SsoOutcome> + Send + 'static,
    {
        let state = self.clone();
        warp::path!("sso")
            .and(warp::get())
            .and(query())
            .and(warp::header::headers_cloned())
            .then(move |raw, headers| {
                let state = state.clone();
                let decide = decide.clone();
                async move { reply(state.answer(raw, |request| decide(request, headers)).await) }
            })
            .boxed()
    }

    async fn answer<Fut: Future<Output = SsoOutcome>>(
        self: Arc<Self>,
        raw: String,
        decide: impl FnOnce(Arc<Received<AuthnRequest>>) -> Fut,
    ) -> Result<Response> {
        let input = Inbound::redirect(raw);
        let app = self.clone();
        let received = spawn_blocking(move || {
            let peer = app.idp.service_provider(&app.sp);
            let received = peer
                .receive_login(Duration::from_secs(300))
                .inbound(input, &mut app.replay.clone())?;
            let location = peer.sso_assertion_location(&received, SsoResponseBinding::Post)?;
            let SsoAssertionLocation::Published(url) = location else {
                return Err(SamlError::Invalid("expected published ACS".into()));
            };
            if post_target(url.as_str()).is_none() {
                return Err(SamlError::Invalid("expected HTTPS POST ACS".into()));
            }
            Ok(received)
        })
        .await
        .map_err(internal)?
        .map_err(|_| StatusCode::FORBIDDEN)?;
        let received = Arc::new(received);
        let outcome = decide(received.clone()).await;
        let response = spawn_blocking(move || {
            self.idp
                .service_provider(&self.sp)
                .respond_login(&received, outcome)
                .post()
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
