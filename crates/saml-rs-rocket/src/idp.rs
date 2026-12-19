use crate::{endpoint, invalid, metadata, replay, Delivery, Query, Replay, Result, LIFETIME};
use rocket::{
    get,
    http::{ContentType, Method, Status},
    request::{self, FromRequest},
    routes, Request, Route, State,
};
use saml_rs::{
    AuthnRequest, EndpointUrl, IdentityProvider, IdpConfig, Received, SpDescriptor, SsoOutcome,
    SsoRequestBinding,
};

/// One identity provider with a trusted SP and process-local replay claims.
pub struct Idp {
    sso: EndpointUrl,
    provider: IdentityProvider,
    sp: SpDescriptor,
    replay: Replay,
}

impl Idp {
    /// Use the host's signing credentials and request validation policy.
    ///
    /// # Errors
    /// Requires a signing key and one Redirect SSO endpoint.
    pub fn new(config: IdpConfig, sp: SpDescriptor) -> std::result::Result<Self, &'static str> {
        let [sso] = config.metadata().sso_endpoints() else {
            return Err("expected one SSO endpoint");
        };
        if sso.binding() != SsoRequestBinding::Redirect
            || endpoint(sso.location().as_str()).is_err()
        {
            return Err("expected an HTTPS or loopback Redirect endpoint");
        }
        if !config
            .credentials()
            .has_signing_key_for(&config.algorithms().signature)
        {
            return Err("missing IdP signing key");
        }
        Ok(Self {
            sso: sso.location().clone(),
            provider: IdentityProvider::new(config),
            sp,
            replay: replay(),
        })
    }

    /// Mount alongside the host's Redirect SSO handler.
    pub fn routes() -> Vec<Route> {
        routes![idp_metadata]
    }
}

#[get("/metadata")]
fn idp_metadata(state: &State<Idp>) -> (ContentType, &str) {
    metadata(state.provider.metadata_xml())
}

/// A validated Redirect request awaiting the host's authentication decision.
pub struct IdpLogin<'r> {
    state: &'r Idp,
    request: Received<AuthnRequest>,
}

impl IdpLogin<'_> {
    /// Inspect the verified request before choosing the account.
    pub fn request(&self) -> &Received<AuthnRequest> {
        &self.request
    }

    /// Sign a successful assertion or a refusal and deliver it via POST.
    ///
    /// # Errors
    /// Fails if the core cannot issue the response or the target is unsafe.
    pub fn respond(self, outcome: SsoOutcome) -> Result<Delivery> {
        let out = self
            .state
            .provider
            .service_provider(&self.state.sp)
            .respond_login(&self.request, outcome)
            .post()
            .map_err(invalid)?;
        Delivery::new(&out)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for IdpLogin<'r> {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        let Some(state) = req.rocket().state::<Idp>() else {
            return request::Outcome::Error((Status::InternalServerError, ()));
        };
        if req.method() != Method::Get {
            return request::Outcome::Error((Status::MethodNotAllowed, ()));
        }
        let query = match req.guard::<Query>().await {
            request::Outcome::Success(q) => q,
            request::Outcome::Error(e) => return request::Outcome::Error(e),
            request::Outcome::Forward(s) => return request::Outcome::Error((s, ())),
        };
        if !endpoint(state.sso.as_str()).is_ok_and(|url| url.path() == query.path) {
            return request::Outcome::Error((Status::BadRequest, ()));
        }
        let Ok(mut cache) = state.replay.lock() else {
            return request::Outcome::Error((Status::ServiceUnavailable, ()));
        };
        match state
            .provider
            .service_provider(&state.sp)
            .receive_login(LIFETIME)
            .recipient_endpoint(state.sso.clone())
            .redirect(query.raw, &mut *cache)
        {
            Ok(request) => request::Outcome::Success(Self { state, request }),
            Err(error) => request::Outcome::Error((invalid(error), ())),
        }
    }
}
