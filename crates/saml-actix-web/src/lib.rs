//! Browser SSO and Single Logout for Actix Web.

mod artifact;
mod event;
pub use event::LogoutError;
use saml_web::LoginInput as Input;
mod pending;
mod sp;

use actix_web::{
    error::{ErrorBadRequest, ErrorForbidden, ErrorInternalServerError},
    http::{header, Method},
    web, HttpRequest, HttpResponse, Result,
};
use saml_rs::{
    AuthnRequest, IdentityProvider, IdpConfig, Inbound, Outbound, OutboundDelivery, Received,
    SamlError, SpDescriptor, SsoEndpoint, SsoOutcome, SsoRequestBinding,
};

use std::sync::Arc;
use url::Url;

use saml_web::LoginAction;
mod tenants;
pub use saml_web::{
    AuthenticatedSoapPeer, Event, IdpArtifacts, LoginOptions, LogoutHooks, LogoutSessions, Outcome,
    SoapReply, SpArtifacts, Stage, TenantRegistry, TenantResolver, Unavailable, VerifiedLogout,
};
pub use sp::{Sp, VerifiedLogin};
pub use tenants::Tenant;

#[cfg(feature = "redis")]
pub use saml_web::RedisStore;
use saml_web::Replay;
pub use saml_web::{
    Deployment, Diagnostic, DiagnosticField, DiagnosticKind, MemoryStore, PendingStore, SpSetup,
    StoreError,
};

const REPLAY_LIMIT: usize = 16384;

fn replay() -> Replay {
    Replay::memory(REPLAY_LIMIT)
}

fn internal<T>(_: T) -> actix_web::Error {
    ErrorInternalServerError("SAML operation failed")
}

fn storage_unavailable() -> actix_web::Error {
    actix_web::error::ErrorServiceUnavailable("SAML storage unavailable")
}

fn invalid<T>(_: T) -> actix_web::Error {
    ErrorBadRequest("Invalid SAML message")
}

fn metadata(xml: &str) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/samlmetadata+xml")
        .body(xml.to_owned())
}

fn outbound<M>(message: &Outbound<M>, loopback: bool) -> Result<HttpResponse> {
    let mut response = match message.delivery() {
        OutboundDelivery::Redirect(location) => {
            let url = Url::parse(location).map_err(internal)?;
            if url.scheme() != "https" && !(loopback && local_http(&url)) {
                return Err(internal(()));
            }
            HttpResponse::SeeOther()
                .insert_header((header::LOCATION, location))
                .finish()
        }
        OutboundDelivery::PostForm(form) => {
            let url = post_target(form.action().as_str()).ok_or_else(|| internal(()))?;
            let policy = saml_web::post_csp(&url);
            HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .insert_header((header::CONTENT_SECURITY_POLICY, policy))
                .body(form.to_html_document())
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

fn form<M: saml_web::LoginMessage>(
    req: &HttpRequest,
    fields: web::Form<Vec<(String, String)>>,
    binding: saml_rs::constants::Binding,
) -> Result<Inbound<M>> {
    if req.method() != Method::POST
        || req.uri().query().is_some()
        || req.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(invalid(()));
    }
    saml_web::login_form(binding, form_fields(fields)?).map_err(invalid)
}

fn form_fields(fields: web::Form<Vec<(String, String)>>) -> Result<Vec<saml_rs::FormField>> {
    fields
        .into_inner()
        .into_iter()
        .map(|(name, value)| {
            if name.contains(char::REPLACEMENT_CHARACTER)
                || value.contains(char::REPLACEMENT_CHARACTER)
            {
                return Err(invalid(()));
            }
            Ok(saml_rs::FormField::new(name, value))
        })
        .collect()
}

/// One identity provider and its trusted SP. Share this through Actix application data.
pub struct Idp {
    artifacts: IdpArtifacts,
    idp: Arc<IdentityProvider>,
    sp: Arc<SpDescriptor>,
    replay: Replay,
    endpoints: Option<Vec<(String, SsoEndpoint)>>,
    simple_sign_responses: bool,
}

impl Idp {
    /// Use a replay cache whose clones share atomic claims across all replicas.
    /// Received artifacts use [`IdpArtifacts::replay_cache`] instead.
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
            idp: Arc::new(idp),
            sp: Arc::new(sp),
            replay: replay(),
            endpoints: None,
            simple_sign_responses: false,
        }
    }

    /// Use the configured login endpoints under an HTTPS mount, or HTTP on loopback.
    ///
    /// # Errors
    /// Rejects ambiguous routes, unsupported bindings and endpoints outside the mount.
    pub fn with_mount(base: Url, config: IdpConfig, sp: SpDescriptor) -> Result<Self> {
        Self::with_artifacts(base, config, sp, IdpArtifacts::default())
    }

    /// Enable HTTP-Artifact for requests or responses under the configured mount.
    ///
    /// # Errors
    /// Rejects invalid mounts, credentials and inconsistent artifact settings.
    pub fn with_artifacts(
        base: Url,
        config: IdpConfig,
        sp: SpDescriptor,
        artifacts: IdpArtifacts,
    ) -> Result<Self> {
        if !(base.scheme() == "https" || local_http(&base))
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(invalid(()));
        }
        if !config
            .credentials()
            .has_signing_key_for(&config.algorithms().signature)
        {
            return Err(ErrorBadRequest("IdP signing credentials required"));
        }
        let prefix = format!("{}/", base.as_str().trim_end_matches('/'));
        if artifacts.resolution_endpoint().is_some_and(|e| {
            !e.as_str().starts_with(&prefix)
                || e.as_str() == prefix
                || e.as_str() == format!("{prefix}metadata")
        }) {
            return Err(invalid(()));
        }
        let mut endpoints = Vec::new();
        for endpoint in artifacts.sso_endpoints(&config).map_err(invalid)? {
            let url = Url::parse(endpoint.location().as_str()).map_err(invalid)?;
            if url.query().is_some()
                || !url.as_str().starts_with(&prefix)
                || url.as_str() == format!("{prefix}metadata")
                || url.as_str() == prefix
            {
                return Err(invalid(()));
            }
            endpoints.push((url.path().to_owned(), endpoint));
        }
        Ok(Self {
            artifacts,
            endpoints: Some(endpoints),
            ..Self::new(IdentityProvider::new(config), sp)
        })
    }

    /// Permit SimpleSign responses and refusals to a published SimpleSign ACS.
    #[must_use]
    pub fn allow_simple_sign_responses(mut self) -> Self {
        self.simple_sign_responses = true;
        self
    }

    /// Publish the configured IdP metadata.
    pub async fn metadata(state: web::Data<Self>) -> HttpResponse {
        metadata(state.idp.metadata_xml())
    }

    /// Validate the Redirect request under the configured IdP policy.
    ///
    /// The policy and SP metadata determine whether a signature is required.
    /// Check [`Received::authentication`] before trusting the request contents.
    ///
    /// # Errors
    /// Rejects invalid requests, unsupported endpoints and response signing failures.
    pub async fn sso<F>(state: web::Data<Self>, req: HttpRequest, decide: F) -> Result<HttpResponse>
    where
        F: AsyncFnOnce(&Received<AuthnRequest>) -> SsoOutcome,
    {
        if req.method() != Method::GET
            || url::form_urlencoded::parse(req.query_string().as_bytes())
                .any(|(name, _)| name == "SAMLart")
        {
            return Err(invalid(()));
        }
        let endpoint = state
            .endpoints
            .as_ref()
            .map(|routes| {
                routes
                    .iter()
                    .find(|(path, ep)| {
                        path == req.path() && ep.binding() == SsoRequestBinding::Redirect
                    })
                    .map(|(_, ep)| ep.clone())
                    .ok_or_else(|| invalid(()))
            })
            .transpose()?;
        Self::respond(
            state,
            endpoint,
            Input::Message(Inbound::redirect(req.query_string().to_owned())),
            decide,
        )
        .await
    }

    /// Receive POST or SimpleSign according to the advertised path in [`Self::with_mount`].
    /// Check [`Received::authentication`] before trusting the request contents.
    ///
    /// # Errors
    /// Rejects invalid requests, unknown routes and response signing failures.
    pub async fn sso_form(
        state: web::Data<Self>,
        req: &HttpRequest,
        fields: web::Form<Vec<(String, String)>>,
        decide: impl AsyncFnOnce(&Received<AuthnRequest>) -> SsoOutcome,
    ) -> Result<HttpResponse> {
        let (_, endpoint) = state
            .endpoints
            .iter()
            .flatten()
            .find(|(path, ep)| {
                path == req.path()
                    && matches!(
                        ep.binding(),
                        SsoRequestBinding::Post | SsoRequestBinding::SimpleSign
                    )
            })
            .ok_or_else(|| invalid(()))?;
        let input = form(req, fields, endpoint.binding().into())?;
        let endpoint = endpoint.clone();
        Self::respond(state, Some(endpoint), Input::Message(input), decide).await
    }

    /// Resolve a GET or POST artifact at the advertised SSO endpoint before calling the host.
    ///
    /// # Errors
    /// Rejects unknown routes, failed resolution, invalid requests and signing failures.
    pub async fn sso_artifact(
        state: web::Data<Self>,
        req: &HttpRequest,
        payload: web::Payload,
        decide: impl AsyncFnOnce(&Received<AuthnRequest>) -> SsoOutcome,
    ) -> Result<HttpResponse> {
        if !state
            .endpoints
            .iter()
            .flatten()
            .any(|(path, ep)| path == req.path() && ep.binding() == SsoRequestBinding::Artifact)
        {
            return Err(invalid(()));
        }
        let delivered = artifact::read(req, payload).await?;
        Self::respond(state, None, Input::Artifact(delivered), decide).await
    }

    /// Answer a signed SOAP request for a response artifact over host-protected HTTPS.
    ///
    /// # Errors
    /// Rejects invalid SOAP requests and failures to resolve the artifact.
    pub async fn resolve(
        state: web::Data<Self>,
        req: HttpRequest,
        payload: web::Payload,
    ) -> Result<HttpResponse> {
        let body = artifact::soap_body(&req, payload).await?;
        artifact::answer(req, body, move |path, body| {
            state.artifacts.answer(&state.idp, &state.sp, path, body)
        })
        .await
    }

    async fn respond(
        state: web::Data<Self>,
        endpoint: Option<SsoEndpoint>,
        input: Input<AuthnRequest>,
        decide: impl AsyncFnOnce(&Received<AuthnRequest>) -> SsoOutcome,
    ) -> Result<HttpResponse> {
        let action = web::block(move || {
            saml_web::idp_login(
                state.idp.clone(),
                state.sp.clone(),
                input,
                endpoint.map(|e| e.location().clone()),
                state.replay.cache().as_mut(),
                state.simple_sign_responses,
                &state.artifacts,
            )
        })
        .await
        .map_err(internal)?
        .map_err(|err| match err {
            SamlError::ReplayCacheUnavailable { .. } => storage_unavailable(),
            _ => ErrorForbidden("SSO request rejected"),
        })?;
        let login = match action {
            LoginAction::Answer(response) => return outbound(&response, false),
            LoginAction::Ask(login) => login,
        };
        post_target(login.location().as_str())
            .ok_or_else(|| ErrorForbidden("SSO request rejected"))?;
        let outcome = decide(login.request()).await;
        let response = web::block(move || login.respond(outcome))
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

#[cfg(test)]
mod tests {
    use super::*;
    use saml_rs::{EndpointUrl, SamlError};

    #[test]
    fn post_target_requires_https_regardless_of_scheme_case() -> Result<(), SamlError> {
        let secure = EndpointUrl::try_new("HtTpS://sp.example/acs")?;
        assert!(post_target(secure.as_str()).is_some());
        let insecure = EndpointUrl::try_new("http://sp.example/acs")?;
        assert_eq!(post_target(insecure.as_str()), None);
        Ok(())
    }
}
