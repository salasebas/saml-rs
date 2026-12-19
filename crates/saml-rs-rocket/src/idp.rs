use crate::{endpoint, invalid, metadata, replay, Delivery, Query, Replay, Result, LIFETIME};
use rocket::{
    data::{self, Data, FromData},
    get,
    http::{ContentType, Method, Status},
    request::{self, FromRequest},
    routes, Request, Route, State,
};
use saml_rs::{
    AuthnRequest, IdentityProvider, IdpConfig, Inbound, Received, SpDescriptor, SsoEndpoint,
    SsoOutcome, SsoRequestBinding, SsoResponseBinding,
};
use std::sync::Arc;

/// One identity provider with a trusted SP and a configurable replay cache.
pub struct Idp {
    sso: Vec<SsoEndpoint>,
    simple_sign_responses: bool,
    provider: Arc<IdentityProvider>,
    sp: SpDescriptor,
    replay: Replay,
}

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

    /// Use the host's signing credentials and request validation policy.
    ///
    /// # Errors
    /// Requires a signing key and distinct browser SSO endpoints.
    pub fn new(config: IdpConfig, sp: SpDescriptor) -> std::result::Result<Self, &'static str> {
        let sso = saml_rs_web::sso_endpoints(&config).map_err(|_| "invalid SSO endpoints")?;
        for service in &sso {
            endpoint(service.location().as_str())
                .map_err(|_| "expected an HTTPS or loopback endpoint")?;
        }
        if !config
            .credentials()
            .has_signing_key_for(&config.algorithms().signature)
        {
            return Err("missing IdP signing key");
        }
        Ok(Self {
            sso,
            simple_sign_responses: false,
            provider: Arc::new(IdentityProvider::new(config)),
            sp,
            replay: replay(),
        })
    }

    /// Allow SimpleSign responses to SPs that advertise that binding.
    #[must_use]
    pub fn allow_simple_sign_responses(mut self) -> Self {
        self.simple_sign_responses = true;
        self
    }

    /// Mount alongside the host's SSO handlers.
    pub fn routes() -> Vec<Route> {
        routes![idp_metadata]
    }
}

#[get("/metadata")]
fn idp_metadata(state: &State<Idp>) -> (ContentType, &str) {
    metadata(state.provider.metadata_xml())
}

/// A validated login request awaiting the host's authentication decision.
pub struct IdpLogin<'r> {
    state: &'r Idp,
    request: Box<Received<AuthnRequest>>,
    binding: SsoResponseBinding,
}

impl IdpLogin<'_> {
    /// Inspect the verified request before choosing the account.
    pub fn request(&self) -> &Received<AuthnRequest> {
        &self.request
    }

    /// Sign a successful assertion or a refusal and deliver it on the selected binding.
    ///
    /// # Errors
    /// Fails if the core cannot issue the response or the target is unsafe.
    pub fn respond(self, outcome: SsoOutcome) -> Result<Delivery> {
        let response = self
            .state
            .provider
            .service_provider(&self.state.sp)
            .respond_login(&self.request, outcome);
        let out = saml_rs_web::issue(response, self.binding).map_err(invalid)?;
        Delivery::new(&out)
    }
}

/// A browser request or an automatic protocol refusal.
/// Use as a request guard for GET and a data guard for POST.
pub struct IdpRequest<'r>(std::result::Result<IdpLogin<'r>, Delivery>);

impl<'r> IdpRequest<'r> {
    /// Answer a protocol refusal directly or ask the host to decide a validated request.
    ///
    /// # Errors
    /// Returns an error if the host cannot issue its reply.
    pub fn decide(self, policy: impl FnOnce(IdpLogin<'r>) -> Result<Delivery>) -> Result<Delivery> {
        match self.0 {
            Ok(login) => policy(login),
            Err(answer) => Ok(answer),
        }
    }

    async fn read(req: &'r Request<'_>, data: Option<Data<'r>>) -> Result<Self> {
        let state = req
            .rocket()
            .state::<Idp>()
            .ok_or(Status::InternalServerError)?;
        let method = if data.is_some() {
            Method::Post
        } else {
            Method::Get
        };
        if req.method() != method {
            return Err(Status::MethodNotAllowed);
        }
        let service = state
            .sso
            .iter()
            .find(|sso| {
                (sso.binding() == SsoRequestBinding::Redirect) == (method == Method::Get)
                    && endpoint(sso.location().as_str())
                        .is_ok_and(|url| url.path() == req.uri().path().as_str())
            })
            .ok_or(Status::BadRequest)?;
        let input = if let Some(data) = data {
            let fields = crate::form(req, data, "SAMLRequest", service.binding().into()).await?;
            if service.binding() == SsoRequestBinding::SimpleSign {
                Inbound::simple_sign(fields)
            } else {
                Inbound::post(fields)
            }
        } else {
            let query = match req.guard::<Query>().await {
                request::Outcome::Success(q) => q,
                request::Outcome::Error((s, ())) | request::Outcome::Forward(s) => return Err(s),
            };
            if url::form_urlencoded::parse(query.raw.as_bytes()).any(|(key, _)| key == "SAMLart") {
                return Err(Status::BadRequest);
            }
            Inbound::redirect(query.raw)
        };
        let provider = state.provider.clone();
        let sp = state.sp.clone();
        let location = service.location().clone();
        let replay = state.replay.clone();
        let simple_sign = state.simple_sign_responses;
        let action = rocket::tokio::task::spawn_blocking(move || {
            let received = provider
                .service_provider(&sp)
                .receive_login(LIFETIME)
                .recipient_endpoint(location)
                .inbound(input, replay.cache().as_mut());
            saml_rs_web::idp_login(&provider, &sp, received, simple_sign)
        })
        .await
        .map_err(|_| Status::InternalServerError)?
        .map_err(invalid)?;
        match action {
            saml_rs_web::LoginAction::Ask {
                request,
                binding,
                location,
            } => {
                endpoint(location.as_str())?;
                Ok(Self(Ok(IdpLogin {
                    state,
                    request,
                    binding,
                })))
            }
            saml_rs_web::LoginAction::Answer(response) => Ok(Self(Err(Delivery::new(&response)?))),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for IdpLogin<'r> {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        match IdpRequest::read(req, None).await {
            Ok(IdpRequest(Ok(login))) => request::Outcome::Success(login),
            Ok(IdpRequest(Err(_))) => request::Outcome::Error((Status::BadRequest, ())),
            Err(status) => request::Outcome::Error((status, ())),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for IdpRequest<'r> {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        match Self::read(req, None).await {
            Ok(request) => request::Outcome::Success(request),
            Err(status) => request::Outcome::Error((status, ())),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromData<'r> for IdpRequest<'r> {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        match Self::read(req, Some(data)).await {
            Ok(request) => data::Outcome::Success(request),
            Err(status) => data::Outcome::Error((status, ())),
        }
    }
}
