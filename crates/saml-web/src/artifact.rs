use crate::{execution::RETENTION, LoginOptions, Replay, StoreScope};
use saml_rs::{
    AcsEndpoint, AnsweredArtifact, ArtifactDelivery, ArtifactResolutionService, ArtifactStore,
    AuthnRequest, Credentials, DeliveredArtifact, EndpointUrl, EntityId, FormField, HttpHeader,
    IdentityProvider, IdpConfig, IdpDescriptor, InMemoryReplayCache, Inbound, IssuedArtifacts,
    IssuedRequestArtifacts, LoginResponse, MessageConfidentiality, MessageIntegrity, Outbound,
    PartyAuthentication, Received, RelayState, ReplayCache, RequestAgePolicy, SamlError,
    ServiceProvider, SoapBodyElement, SoapChannel, SoapFault, SoapFaultCode, SoapRequest,
    SpDescriptor, SsoEndpoint, SsoResponse, StartSso, Started,
};
use std::{
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use url::Url;

const REQUEST_LIMIT: usize = 1 << 14;
/// Maximum size of an artifact query or SOAP envelope, in bytes.
pub const ARTIFACT_LIMIT: usize = 1 << 20;
/// Default number of live claims in the cache reserved for received artifacts.
pub const ARTIFACT_REPLAY_LIMIT: usize = 1 << 16;
/// How long to keep the ID of a request received through an artifact: the
/// request age limit of five minutes and five minutes of clock skew in each
/// direction. An entry expires at its deadline, so it stays one second longer.
pub const REQUEST_ID_RETENTION: Duration = Duration::from_secs(901);
type Result<T> = std::result::Result<T, SamlError>;

fn invalid() -> SamlError {
    SamlError::Invalid("invalid artifact exchange".into())
}

fn check_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    for (index, name) in names.enumerate() {
        if index >= 32
            || matches!(
                name,
                "SAMLRequest"
                    | "SAMLResponse"
                    | "SAMLEncoding"
                    | "SigAlg"
                    | "Signature"
                    | "KeyInfo"
            )
        {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Read a bounded GET query, rejecting mixed bindings before correlation.
pub fn artifact_query(query: &str) -> Result<DeliveredArtifact> {
    if query.len() > ARTIFACT_LIMIT || query.split('&').count() > 32 {
        return Err(invalid());
    }
    let raw = query.strip_prefix('?').unwrap_or(query);
    let fields = url::form_urlencoded::parse(raw.as_bytes()).collect::<Vec<_>>();
    check_names(fields.iter().map(|(k, _)| k.as_ref()))?;
    DeliveredArtifact::from_query(query)
}

/// Read ordered POST fields without losing duplicates.
pub fn artifact_form(fields: &[FormField]) -> Result<DeliveredArtifact> {
    check_names(fields.iter().map(FormField::name))?;
    DeliveredArtifact::from_form(fields)
}

/// Identity and protection established by the host's SOAP transport.
#[derive(Clone)]
pub struct AuthenticatedSoapPeer {
    entity: EntityId,
    channel: SoapChannel,
}
impl AuthenticatedSoapPeer {
    /// Use only the authenticated connection, never browser fields or XML.
    pub fn new(entity: EntityId, channel: SoapChannel) -> Self {
        Self { entity, channel }
    }
    fn verify(&self, entity: &EntityId) -> Result<()> {
        if &self.entity != entity
            || self.channel != SoapChannel::mutually_authenticated_confidential()
        {
            return Err(SamlError::SoapChannelProtection);
        }
        Ok(())
    }
}

/// SOAP 1.1 HTTP response. Transports must reject redirects and non-XML responses.
pub struct SoapReply {
    /// HTTP status, 200 for a response or 500 for a fault.
    pub status: u16,
    /// Send all binding headers on the HTTP response.
    pub headers: Vec<HttpHeader>,
    /// Original UTF-8 SOAP envelope.
    pub body: String,
}

impl SoapReply {
    fn envelope(&self) -> Result<&str> {
        if self.body.len() > ARTIFACT_LIMIT {
            return Err(invalid());
        }
        match self.status {
            200 => Ok(&self.body),
            500 => {
                SoapBodyElement::from_envelope(&self.body)?.fault_code()?;
                Err(invalid())
            }
            _ => Err(invalid()),
        }
    }
}

pub(crate) fn https(endpoint: &EndpointUrl) -> Result<Url> {
    let url = Url::parse(endpoint.as_str()).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.as_str() != endpoint.as_str()
    {
        return Err(invalid());
    }
    Ok(url)
}

fn check_request(request: &SoapRequest) -> Result<()> {
    https(request.endpoint())?;
    if request.envelope().len() > ARTIFACT_LIMIT {
        return Err(invalid());
    }
    Ok(())
}

fn answer(
    endpoint: &EndpointUrl,
    path: &str,
    body: &[u8],
    run: impl FnOnce(&str) -> Result<AnsweredArtifact>,
) -> Result<SoapReply> {
    if https(endpoint)?.path() != path || body.len() > ARTIFACT_LIMIT {
        return Err(invalid());
    }
    let code = match std::str::from_utf8(body) {
        Err(_) => SoapFaultCode::Client,
        Ok(xml) => match run(xml) {
            Ok(answer) if answer.response().envelope().len() <= ARTIFACT_LIMIT => {
                let response = answer.response();
                return Ok(SoapReply {
                    status: 200,
                    headers: response.headers().to_vec(),
                    body: response.envelope().to_owned(),
                });
            }
            Err(SamlError::SoapChannelProtection) => return Err(SamlError::SoapChannelProtection),
            Err(SamlError::SoapEnvelope { fault, .. }) => fault,
            Err(SamlError::ProtocolProfile(_) | SamlError::SignatureMissing) => {
                SoapFaultCode::Client
            }
            _ => SoapFaultCode::Server,
        },
    };
    let fault = SoapFault::new(code);
    Ok(SoapReply {
        status: 500,
        headers: fault.headers().to_vec(),
        body: fault.envelope().to_owned(),
    })
}

fn protected() -> SoapChannel {
    SoapChannel::new(
        PartyAuthentication::Unattested,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    )
}

type Transport<T> = Arc<dyn Fn(&SoapRequest) -> Result<T> + Send + Sync>;
struct Requests {
    scope: StoreScope,
    service: ArtifactResolutionService,
    store: Mutex<IssuedRequestArtifacts>,
}
impl Requests {
    fn store(&self) -> Result<std::sync::MutexGuard<'_, IssuedRequestArtifacts>> {
        self.store
            .lock()
            .map_err(|_| SamlError::artifact_store_unavailable("request store lock poisoned"))
    }
}

/// Opt in independently to issuing request artifacts and resolving response artifacts.
#[derive(Clone, Default)]
pub struct SpArtifacts {
    pub(crate) retention: Option<Duration>,
    pub(crate) replay: Option<Replay>,
    replay_scope: Option<StoreScope>,
    requests: Option<Arc<Requests>>,
    resolver: Option<Transport<SoapReply>>,
}

pub(crate) struct Callbacks {
    primary: AcsEndpoint,
    additional: Vec<AcsEndpoint>,
    logout: Option<saml_rs::SloEndpoint>,
    resolution: Option<ArtifactResolutionService>,
}

impl Callbacks {
    pub(crate) fn matches(&self, config: &saml_rs::SpConfig) -> bool {
        let published = config.metadata();
        let acs = published.acs_endpoints();
        self.logout.as_slice() == published.slo_endpoints()
            && self.resolution.as_slice() == published.artifact_resolution_services()
            && acs.len() == 1 + self.additional.len()
            && std::iter::once(&self.primary)
                .chain(&self.additional)
                .all(|route| {
                    acs.iter()
                        .any(|a| a.binding() == route.binding() && a.location() == route.location())
                })
    }
}

impl SpArtifacts {
    pub(crate) fn request_store_scope(&self) -> Option<StoreScope> {
        self.requests.as_ref().map(|r| r.scope)
    }

    pub(crate) fn replay_scope(&self) -> Option<StoreScope> {
        if !self.responses() {
            return None;
        }
        match self.replay {
            Some(_) => self.replay_scope,
            None => Some(StoreScope::ProcessLocal),
        }
    }

    /// Record received response artifacts in this cache instead of the default
    /// cache of [`ARTIFACT_REPLAY_LIMIT`] entries in this process.
    ///
    /// Anyone who can start a login can add entries, so share no capacity with
    /// the cache that protects logins. Every clone must share the same live
    /// claims. Give replicas one shared cache. A full cache refuses further
    /// artifacts until an entry expires.
    /// Its clock must agree with the provider's clock.
    #[must_use]
    pub fn replay_cache(mut self, cache: impl ReplayCache + Clone + Send + Sync + 'static) -> Self {
        self.replay_scope = StoreScope::of(&cache);
        self.replay = Some(Replay::new(cache));
        self
    }

    /// Publish the SP's HTTPS /resolve endpoint and retain up to 16,384
    /// requests in this process. A full store refuses to start another login.
    pub fn issue_requests(self, index: u16, endpoint: EndpointUrl, lifetime: Duration) -> Self {
        self.with_request_store(
            index,
            endpoint,
            IssuedArtifacts::expire_after(lifetime)
                .with_max_entries(REQUEST_LIMIT)
                .into(),
        )
    }

    /// Configure a shared request store for replicas.
    pub fn with_request_store(
        mut self,
        index: u16,
        endpoint: EndpointUrl,
        store: IssuedRequestArtifacts,
    ) -> Self {
        self.requests = Some(Arc::new(Requests {
            service: ArtifactResolutionService::new(index, endpoint),
            scope: StoreScope::from(&store),
            store: Mutex::new(store),
        }));
        self
    }

    /// Publish /artifact. POST the signed request with all headers over authenticated
    /// HTTPS. Set a deadline, refuse redirects and read at most 1 MiB of text/xml.
    /// The synchronous callback runs on a blocking worker.
    pub fn resolve_responses(
        mut self,
        send: impl Fn(&SoapRequest) -> Result<SoapReply> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Some(Arc::new(send));
        self
    }

    /// Whether to mount GET and POST on the artifact ACS.
    pub fn responses(&self) -> bool {
        self.resolver.is_some()
    }

    /// Build the SP with only the selected endpoints.
    pub fn provider(
        &self,
        options: LoginOptions,
        base: &str,
        credentials: Credentials,
    ) -> Result<ServiceProvider> {
        self.checked_provider(self.config(options, base, credentials)?)
    }

    pub(crate) fn callbacks(&self, options: LoginOptions, base: &str) -> Result<Callbacks> {
        use saml_rs::{LogoutBinding, SloEndpoint};
        if !matches!(
            options.logout_binding(),
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign
        ) {
            return Err(SamlError::Invalid("expected browser logout binding".into()));
        }
        let primary = AcsEndpoint::post(format!("{base}/acs"))?;
        let logout = options
            .publishes_single_logout_service()
            .then(|| {
                EndpointUrl::try_new(format!("{base}/slo"))
                    .map(|url| SloEndpoint::new(options.logout_binding(), url))
            })
            .transpose()?;
        let mut additional = Vec::new();
        if options.unsolicited() {
            additional.push(AcsEndpoint::post(format!("{base}/unsolicited"))?);
        }
        if options.simple_sign() {
            additional.push(AcsEndpoint::simple_sign(format!("{base}/simple-sign"))?);
        }
        if self.responses() {
            let endpoint = AcsEndpoint::artifact(format!("{base}/artifact"))?;
            https(endpoint.location())?;
            additional.push(endpoint);
        }
        let resolution = self.requests.as_ref().map(|r| r.service.clone());
        if let Some(service) = &resolution {
            if https(service.location())?.as_str() != format!("{base}/resolve") {
                return Err(invalid());
            }
        }
        Ok(Callbacks {
            primary,
            additional,
            logout,
            resolution,
        })
    }

    pub(crate) fn config(
        &self,
        options: LoginOptions,
        base: &str,
        credentials: Credentials,
    ) -> Result<saml_rs::SpConfig> {
        let routes = self.callbacks(options, base)?;
        let mut config = saml_rs::SpConfig::builder(
            EntityId::try_new(format!("{base}/metadata"))?,
            routes.primary,
        )
        .credentials(credentials)
        .acs_endpoints(routes.additional)
        .slo_endpoints(routes.logout);
        if let Some(service) = routes.resolution {
            config = config.artifact_resolution_service(service);
        }
        config.build()
    }

    pub(crate) fn checked_provider(&self, config: saml_rs::SpConfig) -> Result<ServiceProvider> {
        if self.responses()
            && !config
                .credentials()
                .has_signing_key_for(&config.algorithms().signature)
        {
            return Err(SamlError::Invalid(
                "artifact resolution requires SP signing credentials".into(),
            ));
        }
        Ok(ServiceProvider::new(config))
    }

    /// Start the selected binding with the adapter's browser correlation.
    pub fn start(
        &self,
        login: LoginOptions,
        base: &str,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        options: StartSso,
        relay: RelayState,
    ) -> Result<Started<AuthnRequest>> {
        let options = options.relay_state(relay);
        if let Some(delivery) = options.artifact_delivery() {
            let requests = self
                .requests
                .as_ref()
                .filter(|r| r.service.index() == delivery.endpoint_index())
                .ok_or_else(invalid)?;
            login.check_acs(base, &sp.selected_acs(&options)?, self.responses())?;
            sp.start_sso_artifact(idp, options.require_https(), &mut *requests.store()?)
        } else {
            let started = sp.start_sso(idp, options)?;
            login.check_acs(base, started.pending.acs(), self.responses())?;
            Ok(started)
        }
    }

    /// Exchange once, after checking the pending ACS and browser cookie.
    pub(crate) fn resolve(
        &self,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        delivered: DeliveredArtifact,
        artifact_cache: &mut dyn ReplayCache,
    ) -> Result<Inbound<SsoResponse>> {
        let send = self.resolver.as_ref().ok_or_else(invalid)?;
        let resolution = sp
            .identity_provider(idp)
            .resolve_artifact(delivered.artifact(), self.retention.unwrap_or(RETENTION))
            .signed_soap(protected(), artifact_cache)?;
        check_request(resolution.request())?;
        let reply = send(resolution.request())?;
        Ok(Inbound::artifact(
            delivered,
            resolution.finish(reply.envelope()?)?,
        ))
    }

    /// Release a request only to the configured, transport-authenticated IdP.
    pub fn answer(
        &self,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        path: &str,
        peer: &AuthenticatedSoapPeer,
        body: &[u8],
    ) -> Result<SoapReply> {
        peer.verify(idp.entity_id())?;
        let requests = self.requests.as_ref().ok_or_else(invalid)?;
        let endpoint = requests.service.location();
        answer(endpoint, path, body, |xml| {
            sp.answer_artifact_resolve(idp, xml, endpoint, &mut *requests.store()?, peer.channel)
        })
    }
}

struct Responses {
    delivery: ArtifactDelivery,
    endpoint: EndpointUrl,
    store: Box<dyn Fn() -> Box<dyn ArtifactStore> + Send + Sync>,
}

/// Configure request resolution and response issuance independently.
#[derive(Clone, Default)]
pub struct IdpArtifacts {
    replay: Option<Replay>,
    local_replay: Arc<OnceLock<Replay>>,
    resolver: Option<Transport<(SoapReply, AuthenticatedSoapPeer)>>,
    responses: Option<Arc<Responses>>,
}

impl IdpArtifacts {
    /// Published SOAP endpoint for response artifacts, when enabled.
    pub fn resolution_endpoint(&self) -> Option<&EndpointUrl> {
        self.responses.as_ref().map(|r| &r.endpoint)
    }
    /// POST over mutually authenticated HTTPS with all headers. Verify the SP
    /// before sending. Enforce a deadline, no redirects and a 1 MiB text/xml limit.
    /// Return the peer authenticated on that connection. Runs on a blocking worker.
    ///
    /// Received artifacts have their own replay cache of [`ARTIFACT_REPLAY_LIMIT`]
    /// entries in this process, shared by clones. It follows the clock of the
    /// first IdP that receives an artifact. See [`Self::replay_cache`].
    pub fn resolve_requests(
        mut self,
        send: impl Fn(&SoapRequest) -> Result<(SoapReply, AuthenticatedSoapPeer)>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.resolver = Some(Arc::new(send));
        self
    }

    /// Record received request artifacts in this cache instead of the default one.
    ///
    /// Any client can add entries without a session, so share no capacity with
    /// the cache that protects logins. Every clone must share the same live
    /// claims. Give replicas one shared cache. A full cache refuses further
    /// artifacts until an entry expires.
    /// Its clock must agree with the provider's clock.
    #[must_use]
    pub fn replay_cache(mut self, cache: impl ReplayCache + Clone + Send + Sync + 'static) -> Self {
        self.replay = Some(Replay::new(cache));
        self
    }

    /// Select the published SOAP service. Store clones must share atomic redemption.
    pub fn issue_responses(
        mut self,
        delivery: ArtifactDelivery,
        endpoint: EndpointUrl,
        store: impl ArtifactStore + Clone + Send + Sync + 'static,
    ) -> Self {
        self.responses = Some(Arc::new(Responses {
            delivery,
            endpoint,
            store: Box::new(move || Box::new(store.clone())),
        }));
        self
    }

    pub(crate) fn responses(&self) -> bool {
        self.responses.is_some()
    }

    /// Validate the advertised routes before mounting them.
    pub fn sso_endpoints(&self, config: &IdpConfig) -> Result<Vec<SsoEndpoint>> {
        let endpoints = crate::login::endpoints(config, self.resolver.is_some())?;
        if self.resolver.is_some()
            && !endpoints
                .iter()
                .any(|e| e.binding() == saml_rs::SsoRequestBinding::Artifact)
        {
            return Err(SamlError::Invalid("missing artifact SSO endpoint".into()));
        }
        if let Some(responses) = &self.responses {
            let url = https(&responses.endpoint)?;
            if url.query().is_some()
                || !config
                    .metadata()
                    .artifact_resolution_services()
                    .iter()
                    .any(|s| {
                        s.index() == responses.delivery.endpoint_index()
                            && s.location() == &responses.endpoint
                    })
                || endpoints.iter().any(|s| {
                    Url::parse(s.location().as_str()).is_ok_and(|u| u.path() == url.path())
                })
            {
                return Err(invalid());
            }
        }
        Ok(endpoints)
    }

    /// Authenticate the SOAP responder before validating the resolved request.
    pub(crate) fn resolve(
        &self,
        idp: &Arc<IdentityProvider>,
        sp: &SpDescriptor,
        delivered: DeliveredArtifact,
        cache: &mut dyn ReplayCache,
    ) -> Result<Received<AuthnRequest>> {
        let send = self.resolver.as_ref().ok_or_else(invalid)?;
        let artifacts = self.replay.as_ref().unwrap_or_else(|| {
            self.local_replay.get_or_init(|| {
                let idp = Arc::clone(idp);
                let now = move || {
                    idp.validation_with_cache(&mut InMemoryReplayCache::new())
                        .now()
                };
                Replay::local(ARTIFACT_REPLAY_LIMIT, Some(Arc::new(now)))
            })
        });
        let resolution = idp.resolve_request_artifact(
            sp,
            delivered,
            SoapChannel::mutually_authenticated_confidential(),
            idp.validation_with_cache(artifacts.cache().as_mut())
                .with_replay_retention(RETENTION),
        )?;
        check_request(resolution.request())?;
        let (reply, peer) = send(resolution.request())?;
        peer.verify(sp.entity_id())?;
        resolution.finish(
            reply.envelope()?,
            idp.validation_with_cache(cache)
                .with_authn_request_age(RequestAgePolicy::Bounded {
                    max_age: Duration::from_secs(300),
                })
                .with_replay_retention(REQUEST_ID_RETENTION),
        )
    }

    pub(crate) fn issue(&self, response: LoginResponse<'_>) -> Result<Outbound<SsoResponse>> {
        let responses = self.responses.as_ref().ok_or_else(invalid)?;
        crate::issue_artifact(
            response,
            responses.delivery,
            (responses.store)(),
            |outbound| {
                let target = match outbound.delivery() {
                    saml_rs::OutboundDelivery::Redirect(url) => url,
                    saml_rs::OutboundDelivery::PostForm(form) => form.action().as_str(),
                    _ => return Err(invalid()),
                };
                https(&EndpointUrl::try_new(target)?)?;
                Ok(outbound)
            },
        )
    }

    /// Serve over HTTPS. The core verifies the SP's signed ArtifactResolve.
    pub fn answer(
        &self,
        idp: &IdentityProvider,
        sp: &SpDescriptor,
        path: &str,
        body: &[u8],
    ) -> Result<SoapReply> {
        let responses = self.responses.as_ref().ok_or_else(invalid)?;
        answer(&responses.endpoint, path, body, |xml| {
            idp.service_provider(sp).answer_artifact_resolve(
                xml,
                &responses.endpoint,
                &mut *(responses.store)(),
                protected(),
            )
        })
    }
}
