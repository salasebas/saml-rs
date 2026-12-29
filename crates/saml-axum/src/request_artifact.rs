use std::{sync::Mutex, time::Duration};

use axum::{extract::Request, http::StatusCode, response::Response};
use saml_rs::{
    ArtifactDelivery, AuthnRequest, DeliveredArtifact, EndpointUrl, EntityId, IdpDescriptor,
    IssuedRequestArtifacts, Received, ReplayCache, RequestAgePolicy, SoapBodyElement, SoapChannel,
    SoapFaultCode, SpConfig, SsoRequestBinding,
};
use url::Url;

use crate::{artifact, http, Error, Idp, Saml};

const ARTIFACT_RETENTION: Duration = Duration::from_secs(3600);

/// Transport evidence for one SOAP exchange, supplied by trusted middleware.
///
/// Insert this extension on the SP's incoming request and on the response
/// returned by the IdP's resolver. Derive the entity from authenticated
/// credentials, never from HTTP headers or the SAML issuer.
#[derive(Clone)]
pub struct AuthenticatedSoapPeer {
    entity: EntityId,
    channel: SoapChannel,
}

impl AuthenticatedSoapPeer {
    /// Record the authenticated remote entity and actual channel protections.
    pub fn new(entity: EntityId, channel: SoapChannel) -> Self {
        Self { entity, channel }
    }

    fn verify(&self, expected: &EntityId) -> Result<(), Error> {
        if &self.entity != expected
            || self.channel != SoapChannel::mutually_authenticated_confidential()
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

pub(crate) struct Requests {
    pub(crate) delivery: ArtifactDelivery,
    pub(crate) store: Mutex<IssuedRequestArtifacts>,
    pub(crate) path: String,
    endpoint: EndpointUrl,
}

pub(crate) fn check_login(idp: &IdpDescriptor, allow_loopback_http: bool) -> Result<(), Error> {
    let login = idp
        .preferred_single_sign_on_location(SsoRequestBinding::Artifact)
        .map_err(|_| Error::Configuration("missing or invalid IdP artifact login endpoint"))?;
    http::check_endpoint(login.as_str(), allow_loopback_http)
}

impl Requests {
    pub(crate) fn new(
        base: &Url,
        config: &SpConfig,
        idp: &IdpDescriptor,
        delivery: ArtifactDelivery,
        store: IssuedRequestArtifacts,
        allow_loopback_http: bool,
    ) -> Result<Self, Error> {
        check_login(idp, allow_loopback_http)?;
        let service = config
            .metadata()
            .artifact_resolution_services()
            .iter()
            .find(|s| s.index() == delivery.endpoint_index())
            .ok_or(Error::Configuration("unknown SP artifact resolution index"))?;
        let endpoint = service.location().clone();
        let url = http::endpoint(endpoint.as_str(), false)?;
        let path = url.path().to_owned();
        http::static_path(&path)?;
        if url.query().is_some()
            || url.as_str() != endpoint.as_str()
            || matches!(
                path.strip_prefix(base.path()),
                Some(
                    "metadata"
                        | "login"
                        | "acs"
                        | "artifact"
                        | "simple-sign"
                        | "unsolicited"
                        | "logout"
                        | "slo"
                )
            )
        {
            return Err(Error::Configuration(
                "invalid or conflicting SP artifact resolution route",
            ));
        }
        Ok(Self {
            delivery,
            store: Mutex::new(store),
            path,
            endpoint,
        })
    }
}

pub(crate) async fn answer(app: Saml, request: Request) -> Result<Response, Error> {
    let s = &app.0;
    let requests = s.requests.as_ref().ok_or(Error::Forbidden)?;
    http::ensure_path(&request, &requests.path)?;
    if request.uri() != requests.endpoint.as_str() {
        return Err(Error::Forbidden);
    }
    let peer = request
        .extensions()
        .get::<AuthenticatedSoapPeer>()
        .ok_or(Error::Forbidden)?;
    peer.verify(s.initial_idp.entity_id())?;
    let channel = peer.channel;
    http::content_type(request.headers(), "text/xml")?;
    let bytes = http::body(request.into_body(), s.body_limit).await?;
    let runtime = s.runtime.clone();
    runtime
        .run(move |_| {
            let s = &app.0;
            let requests = s.requests.as_ref().ok_or(Error::Forbidden)?;
            let Ok(xml) = std::str::from_utf8(&bytes) else {
                return artifact::fault(SoapFaultCode::Client);
            };
            let mut store = requests.store.lock().map_err(|_| Error::Unavailable)?;
            let answer = s.sp.answer_artifact_resolve(
                &s.idp(),
                xml,
                &requests.endpoint,
                &mut store,
                channel,
            );
            artifact::render_answer(answer, s.body_limit)
        })
        .await
}

pub(crate) fn resolve(
    idp: &Idp,
    delivered: DeliveredArtifact,
    cache: &mut dyn ReplayCache,
) -> Result<Received<AuthnRequest>, Error> {
    let resolver = idp.requests.as_deref().ok_or(Error::Forbidden)?;
    let resolution = idp.idp.resolve_request_artifact(
        &idp.sp,
        delivered,
        SoapChannel::mutually_authenticated_confidential(),
        idp.idp
            .validation_with_cache(idp.artifact_replay.cache().as_mut())
            .with_replay_retention(ARTIFACT_RETENTION),
    )?;
    let (status, bytes, peer) = tokio::runtime::Handle::current()
        .block_on(async {
            tokio::time::timeout(
                artifact::EXCHANGE_TIMEOUT,
                artifact::exchange(resolver, resolution.request(), idp.body_limit),
            )
            .await
        })
        .map_err(|_| Error::Unavailable)??;
    peer.ok_or(Error::Forbidden)?.verify(idp.sp.entity_id())?;
    let xml = std::str::from_utf8(&bytes).map_err(|_| Error::Unavailable)?;
    if status == StatusCode::INTERNAL_SERVER_ERROR {
        let code = SoapBodyElement::from_envelope(xml)?.fault_code()?;
        return Err(code.map_or(Error::Unavailable, Error::SoapFault));
    }
    Ok(resolution.finish(
        xml,
        idp.idp
            .validation_with_cache(cache)
            .with_authn_request_age(RequestAgePolicy::Bounded {
                max_age: crate::idp::MAX_REQUEST_AGE,
            })
            .with_replay_retention(saml_web::REQUEST_ID_RETENTION),
    )?)
}
