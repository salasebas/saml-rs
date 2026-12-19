//! Browser SSO and SP-initiated logout for Actix Web.

mod pending;
mod sp;

use actix_web::{
    error::{ErrorBadRequest, ErrorForbidden, ErrorInternalServerError},
    http::header,
    web, HttpRequest, HttpResponse, Result,
};
use saml_rs::{
    AuthnRequest, IdentityProvider, InMemoryReplayCache, Inbound, Outbound, OutboundDelivery,
    PostForm, Received, SamlError, SpDescriptor, SsoAssertionLocation, SsoOutcome,
    SsoResponseBinding,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use url::Url;

pub use sp::{Sp, VerifiedLogin};

type Replay = Arc<Mutex<InMemoryReplayCache>>;

fn replay() -> Replay {
    Arc::new(Mutex::new(
        InMemoryReplayCache::new().with_max_entries(16384),
    ))
}

fn internal<T>(_: T) -> actix_web::Error {
    ErrorInternalServerError("SAML operation failed")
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
            let policy = format!("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src {}; form-action {}", PostForm::AUTO_SUBMIT_SCRIPT_HASH, url.origin().ascii_serialization());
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

/// One identity provider and its trusted SP. Share this through Actix application data.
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
        let input = Inbound::redirect(req.query_string().to_owned());
        let app = state.clone();
        let received = web::block(move || {
            let peer = app.idp.service_provider(&app.sp);
            let received = peer.receive_login(Duration::from_secs(300)).inbound(input, &mut app.replay.clone())?;
            let location = peer.sso_assertion_location(&received, SsoResponseBinding::Post)?;
            if !matches!(location, SsoAssertionLocation::Published(ref url) if post_target(url.as_str()).is_some()) {
                return Err(SamlError::Invalid("expected HTTPS POST ACS".into()));
            }
            Ok(received)
        }).await.map_err(internal)?.map_err(|_| ErrorForbidden("SSO request rejected"))?;
        let outcome = decide(&received).await;
        let response = web::block(move || {
            state
                .idp
                .service_provider(&state.sp)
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

#[cfg(test)]
mod tests {
    use super::*;
    use saml_rs::EndpointUrl;

    #[test]
    fn post_target_requires_https_regardless_of_scheme_case() -> Result<(), SamlError> {
        let secure = EndpointUrl::try_new("HtTpS://sp.example/acs")?;
        assert!(post_target(secure.as_str()).is_some());
        let insecure = EndpointUrl::try_new("http://sp.example/acs")?;
        assert_eq!(post_target(insecure.as_str()), None);
        Ok(())
    }
}
