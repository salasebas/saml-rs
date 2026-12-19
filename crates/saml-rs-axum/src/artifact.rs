use std::{
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{uri::Scheme, Request as HttpRequest, StatusCode},
    response::Response,
};
use saml_rs::{
    Artifact, ArtifactDelivery, ArtifactStore, DeliveredArtifact, EndpointUrl, HttpHeader, Inbound,
    IssuedArtifact, LoginResponse, MessageConfidentiality, MessageIntegrity, PartyAuthentication,
    SamlError, SoapBodyElement, SoapChannel, SoapFault, SoapFaultCode, SoapRequest, SsoResponse,
};

use crate::{http, Error, Idp, Saml};

pub(crate) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Send an artifact resolution request over HTTPS.
///
/// For [Idp::new_with_request_artifacts], authenticate both parties and
/// attach [crate::AuthenticatedSoapPeer] to the response. The request
/// is unsigned and relies on this protected transport.
///
/// For [crate::SamlBuilder::artifact], the adapter signs the request and
/// verifies the signed response.
///
/// The adapter chooses the endpoint from trusted peer metadata and builds the
/// POST with its SOAP headers. Supply an
/// async function, a closure, or a type that implements this trait.
///
/// Verify the server certificate and host. Restrict outbound connections to
/// the intended peer, including after DNS resolution. Never follow redirects,
/// retry the request, or log either body. Return the original status, headers
/// and a streaming body. The adapter limits the whole exchange to ten seconds
/// and enforces its body limit as it reads the response.
#[async_trait::async_trait]
pub trait ArtifactResolver: Send + Sync {
    /// Send this POST once to its exact HTTPS URI.
    ///
    /// # Errors
    ///
    /// Return [`Error::Unavailable`] when the transport fails or cannot
    /// establish a confidential channel to this server.
    async fn send(&self, request: Request) -> Result<Response, Error>;
}

#[async_trait::async_trait]
impl<F, Fut> ArtifactResolver for F
where
    F: Fn(Request) -> Fut + Send + Sync,
    Fut: Future<Output = Result<Response, Error>> + Send,
{
    async fn send(&self, request: Request) -> Result<Response, Error> {
        self(request).await
    }
}

fn channel() -> SoapChannel {
    SoapChannel::new(
        PartyAuthentication::Unattested,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    )
}

pub(crate) async fn resolve(
    saml: &Saml,
    idp: Arc<saml_rs::IdpDescriptor>,
    delivered: DeliveredArtifact,
) -> Result<Inbound<SsoResponse>, Error> {
    let s = &saml.0;
    let resolver = s.artifact.as_deref().ok_or(Error::Forbidden)?;
    let app = saml.clone();
    let (resolution, delivered) = s
        .runtime
        .run(move |cache| {
            let s = &app.0;
            let resolution =
                s.sp.identity_provider(&idp)
                    .resolve_artifact(delivered.artifact(), s.replay_retention)
                    .signed_soap(channel(), cache)?;
            Ok((resolution, delivered))
        })
        .await?;
    let (status, bytes, _) = tokio::time::timeout(
        EXCHANGE_TIMEOUT,
        exchange(resolver, resolution.request(), s.body_limit),
    )
    .await
    .map_err(|_| Error::Unavailable)??;
    s.runtime
        .run(move |_| {
            let xml = std::str::from_utf8(&bytes).map_err(|_| Error::Unavailable)?;
            if status == StatusCode::INTERNAL_SERVER_ERROR {
                let code = SoapBodyElement::from_envelope(xml)?.fault_code()?;
                return Err(code.map_or(Error::Unavailable, Error::SoapFault));
            }
            Ok(Inbound::artifact(delivered, resolution.finish(xml)?))
        })
        .await
}

pub(crate) async fn exchange(
    resolver: &dyn ArtifactResolver,
    soap: &SoapRequest,
    limit: usize,
) -> Result<(StatusCode, Bytes, Option<crate::AuthenticatedSoapPeer>), Error> {
    http::check_endpoint(soap.endpoint().as_str(), false)?;
    if soap.envelope().len() > limit {
        return Err(Error::TooLarge);
    }
    let mut request = HttpRequest::post(soap.endpoint().as_str())
        .body(Body::from(soap.envelope().to_owned()))
        .map_err(|_| Error::Configuration("invalid artifact resolution URI"))?;
    if request.uri().scheme() != Some(&Scheme::HTTPS) {
        return Err(Error::Configuration("expected an absolute HTTPS URI"));
    }
    http::headers(request.headers_mut(), soap.headers())?;
    let reply = resolver.send(request).await?;
    let status = reply.status();
    if !matches!(status, StatusCode::OK | StatusCode::INTERNAL_SERVER_ERROR) {
        return Err(Error::Unavailable);
    }
    http::content_type(reply.headers(), "text/xml").map_err(|_| Error::Unavailable)?;
    let peer = reply
        .extensions()
        .get::<crate::AuthenticatedSoapPeer>()
        .cloned();
    Ok((status, http::body(reply.into_body(), limit).await?, peer))
}

pub(crate) struct Issuance {
    delivery: ArtifactDelivery,
    store: Box<dyn Fn() -> Box<dyn ArtifactStore> + Send + Sync>,
    received_at: EndpointUrl,
    path: String,
}

impl Issuance {
    pub(crate) fn new(
        delivery: ArtifactDelivery,
        store: impl ArtifactStore + Clone + Send + Sync + 'static,
        received_at: EndpointUrl,
        path: String,
    ) -> Self {
        Self {
            delivery,
            store: Box::new(move || Box::new(store.clone())),
            received_at,
            path,
        }
    }

    pub(crate) fn issue(&self, login: LoginResponse<'_>) -> Result<Response, Error> {
        let mut pending = PendingArtifact {
            backend: (self.store)(),
            record: None,
        };
        let outbound = login.artifact(self.delivery, &mut pending)?;
        let response = http::outbound(&outbound, false)?;
        let (key, entry) = pending.record.ok_or(Error::Unavailable)?;
        pending.backend.store(&key, entry)?;
        Ok(response)
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

// LoginResponse::artifact writes the message before returning the selected ACS.
// Keep that write local until the browser response passes the HTTPS check.
struct PendingArtifact {
    backend: Box<dyn ArtifactStore>,
    record: Option<(Artifact, IssuedArtifact)>,
}

impl ArtifactStore for PendingArtifact {
    fn lifetime(&self) -> Result<Duration, SamlError> {
        self.backend.lifetime()
    }

    fn now(&self) -> Result<SystemTime, SamlError> {
        self.backend.now()
    }

    fn store(&mut self, key: &Artifact, entry: IssuedArtifact) -> Result<(), SamlError> {
        if self.record.is_some() {
            return Err(SamlError::artifact_store_unavailable(
                "multiple artifacts for one response",
            ));
        }
        self.record = Some((key.clone(), entry));
        Ok(())
    }

    fn lookup(&mut self, key: &Artifact) -> Result<Option<IssuedArtifact>, SamlError> {
        self.backend.lookup(key)
    }

    fn consume(&mut self, key: &Artifact, entry: &IssuedArtifact) -> Result<bool, SamlError> {
        self.backend.consume(key, entry)
    }
}

pub(crate) async fn answer(idp: Arc<Idp>, request: Request) -> Result<Response, Error> {
    let issuance = idp.artifact.as_ref().ok_or(Error::Forbidden)?;
    http::ensure_path(&request, issuance.path())?;
    if request.uri().scheme().is_some_and(|s| s != &Scheme::HTTPS) {
        return Err(Error::Forbidden);
    }
    http::content_type(request.headers(), "text/xml")?;
    let bytes = http::body(request.into_body(), idp.body_limit).await?;
    let runtime = idp.runtime.clone();
    runtime
        .run(move |_| {
            let issuance = idp.artifact.as_ref().ok_or(Error::Forbidden)?;
            let Ok(xml) = std::str::from_utf8(&bytes) else {
                return fault(SoapFaultCode::Client);
            };
            let answer = idp.idp.service_provider(&idp.sp).answer_artifact_resolve(
                xml,
                &issuance.received_at,
                &mut (issuance.store)(),
                channel(),
            );
            render_answer(answer, idp.body_limit)
        })
        .await
}

pub(crate) fn render_answer(
    answer: Result<saml_rs::AnsweredArtifact, SamlError>,
    limit: usize,
) -> Result<Response, Error> {
    match answer {
        Ok(answer) => {
            let response = answer.response();
            if response.envelope().len() > limit {
                return fault(SoapFaultCode::Server);
            }
            envelope(StatusCode::OK, response.envelope(), response.headers())
        }
        Err(SamlError::SoapChannelProtection) => Err(Error::Forbidden),
        Err(SamlError::SoapEnvelope { fault: code, .. }) => fault(code),
        Err(SamlError::ProtocolProfile(_) | SamlError::SignatureMissing) => {
            fault(SoapFaultCode::Client)
        }
        Err(_) => fault(SoapFaultCode::Server),
    }
}

pub(crate) fn fault(code: SoapFaultCode) -> Result<Response, Error> {
    let fault = SoapFault::new(code);
    envelope(
        StatusCode::INTERNAL_SERVER_ERROR,
        fault.envelope(),
        fault.headers(),
    )
}

fn envelope(status: StatusCode, xml: &str, headers: &[HttpHeader]) -> Result<Response, Error> {
    let mut response = Response::new(Body::from(xml.to_owned()));
    *response.status_mut() = status;
    http::headers(response.headers_mut(), headers)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use axum::{http::header, response::IntoResponse};

    use super::*;

    #[tokio::test]
    async fn rejects_unsafe_endpoints_before_dispatch() -> Result<(), Box<dyn std::error::Error>> {
        let transport = |_: Request| async { Err(Error::Unavailable) };
        for endpoint in [
            "http://localhost/resolve",
            "https://user@idp.example.test/resolve",
            "https://idp.example.test/resolve#fragment",
            "https:443",
        ] {
            let request = SoapRequest::try_new(EndpointUrl::try_new(endpoint)?, "<request/>")?;
            assert!(
                matches!(
                    exchange(&transport, &request, 4096).await,
                    Err(Error::Configuration(_))
                ),
                "endpoint {endpoint}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn limits_both_directions_of_the_exchange() -> Result<(), Box<dyn std::error::Error>> {
        let request = SoapRequest::try_new(
            EndpointUrl::try_new("https://idp.example.test/resolve")?,
            "<request/>",
        )?;
        let size = request.envelope().len();
        let transport = |_: Request| async move {
            Ok(([(header::CONTENT_TYPE, "text/xml")], vec![0_u8; size + 1]).into_response())
        };
        assert!(matches!(
            exchange(&|_| async { Err(Error::Unavailable) }, &request, size - 1).await,
            Err(Error::TooLarge)
        ));
        assert!(matches!(
            exchange(&transport, &request, size).await,
            Err(Error::TooLarge)
        ));
        exchange(&transport, &request, size + 1).await?;
        let interrupted = |_: Request| async move {
            let stream = futures_util::stream::once(async {
                Err::<Bytes, _>(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            });
            Ok((
                [(header::CONTENT_TYPE, "text/xml")],
                Body::from_stream(stream),
            )
                .into_response())
        };
        assert!(matches!(
            exchange(&interrupted, &request, size).await,
            Err(Error::Unavailable)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_redirects_and_non_soap_replies() -> Result<(), Box<dyn std::error::Error>> {
        let request = SoapRequest::try_new(
            EndpointUrl::try_new("https://idp.example.test/resolve")?,
            "<request/>",
        )?;
        for (status, media_type) in [
            (StatusCode::TEMPORARY_REDIRECT, "text/xml"),
            (StatusCode::OK, "text/html"),
        ] {
            let transport = |_: Request| async move {
                Ok((status, [(header::CONTENT_TYPE, media_type)], "body").into_response())
            };
            assert!(matches!(
                exchange(&transport, &request, 4096).await,
                Err(Error::Unavailable)
            ));
        }
        Ok(())
    }
}
