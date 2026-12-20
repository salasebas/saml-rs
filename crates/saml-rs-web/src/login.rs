use crate::{IdpArtifacts, SpArtifacts};
use saml_rs::{
    constants::Binding, AcsEndpoint, AuthnRequest, Credentials, EndpointUrl, IdentityProvider,
    IdpConfig, IdpDescriptor, LoginResponse, LogoutBinding, Outbound, Received, RelayState,
    SamlError, ServiceProvider, SloEndpoint, SpDescriptor, SsoAssertionLocation, SsoEndpoint,
    SsoOutcome, SsoRequestBinding, SsoResponse, SsoResponseBinding, StartSso, Started, Status,
    SubordinateStatusCode,
};
use std::sync::Arc;
use url::Url;

/// Additional browser callbacks. Only solicited POST is enabled by default.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoginOptions {
    simple_sign: bool,
    unsolicited: bool,
    omit_logout_service: bool,
    logout: Option<LogoutBinding>,
}

impl LoginOptions {
    /// Omit `SingleLogoutService` from SP metadata for a login-only deployment.
    /// Setting a browser binding with [Self::with_logout_binding] before or after
    /// this call keeps the service omitted. Unsupported bindings still fail validation.
    /// Keep the service enabled if you register logout handlers separately.
    #[must_use]
    pub fn without_single_logout_service(mut self) -> Self {
        self.omit_logout_service = true;
        self
    }

    /// Whether SP metadata advertises the logout endpoint at `/slo`.
    pub fn publishes_single_logout_service(self) -> bool {
        !self.omit_logout_service
    }

    /// Select the browser binding for both directions of Single Logout.
    pub fn with_logout_binding(mut self, binding: LogoutBinding) -> Self {
        self.logout = Some(binding);
        self
    }

    /// The configured binding, or Redirect by default, even when the service is omitted.
    pub fn logout_binding(self) -> LogoutBinding {
        self.logout.unwrap_or(LogoutBinding::Redirect)
    }

    /// Publish a SimpleSign assertion consumer at `/simple-sign`.
    pub fn allow_simple_sign(mut self) -> Self {
        self.simple_sign = true;
        self
    }

    /// Publish a separate POST consumer at `/unsolicited`.
    /// Mount a separate account policy there. The browser did not request login.
    pub fn allow_unsolicited_login(mut self) -> Self {
        self.unsolicited = true;
        self
    }

    /// Whether the SP accepts solicited SimpleSign responses.
    pub fn simple_sign(self) -> bool {
        self.simple_sign
    }

    /// Whether the SP accepts IdP-initiated POST responses.
    pub fn unsolicited(self) -> bool {
        self.unsolicited
    }

    /// Build the endpoints below a validated public mount.
    ///
    /// # Errors
    /// Rejects invalid URLs or credentials.
    pub fn provider(
        self,
        base: &str,
        credentials: Credentials,
    ) -> Result<ServiceProvider, SamlError> {
        SpArtifacts::default().provider(self, base, credentials)
    }

    pub(crate) fn builder(
        self,
        base: &str,
        credentials: Credentials,
    ) -> Result<saml_rs::ServiceProviderBuilder, SamlError> {
        if !matches!(
            self.logout_binding(),
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign
        ) {
            return Err(SamlError::Invalid("expected browser logout binding".into()));
        }
        let mut builder = ServiceProvider::builder(format!("{base}/metadata"))
            .acs_post(format!("{base}/acs"))
            .credentials(credentials);
        if self.publishes_single_logout_service() {
            builder = builder.slo_endpoint(SloEndpoint::new(
                self.logout_binding(),
                EndpointUrl::try_new(format!("{base}/slo"))?,
            ));
        }
        if self.unsolicited {
            builder = builder.acs_endpoint(AcsEndpoint::post(format!("{base}/unsolicited"))?);
        }
        if self.simple_sign {
            builder =
                builder.acs_endpoint(AcsEndpoint::simple_sign(format!("{base}/simple-sign"))?);
        }
        Ok(builder)
    }

    /// Bind the request to the adapter's RelayState before saving browser state.
    ///
    /// # Errors
    /// Rejects issuance failures and any selection outside the solicited callbacks.
    pub fn start(
        self,
        base: &str,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        options: StartSso,
        relay: RelayState,
    ) -> Result<Started<AuthnRequest>, SamlError> {
        SpArtifacts::default().start(self, base, sp, idp, options, relay)
    }

    pub(crate) fn check_acs(
        self,
        base: &str,
        acs: &AcsEndpoint,
        artifacts: bool,
    ) -> Result<(), SamlError> {
        let leaf = match acs.binding() {
            SsoResponseBinding::Post => "acs",
            SsoResponseBinding::Artifact if artifacts => "artifact",
            SsoResponseBinding::SimpleSign if self.simple_sign => "simple-sign",
            _ => return Err(SamlError::Invalid("disabled response binding".into())),
        };
        if acs.location().as_str() != format!("{base}/{leaf}") {
            return Err(SamlError::Invalid("unexpected solicited callback".into()));
        }
        Ok(())
    }
}

/// Return the configured browser endpoints after checking route ambiguity.
///
/// # Errors
/// Rejects unsupported or repeated bindings and indistinguishable POST routes.
pub fn sso_endpoints(config: &IdpConfig) -> Result<Vec<SsoEndpoint>, SamlError> {
    endpoints(config, false)
}

pub(crate) fn endpoints(
    config: &IdpConfig,
    artifacts: bool,
) -> Result<Vec<SsoEndpoint>, SamlError> {
    let endpoints = config.metadata().sso_endpoints();
    let mut post_path = None;
    for (index, endpoint) in endpoints.iter().enumerate() {
        let binding = endpoint.binding();
        let url = Url::parse(endpoint.location().as_str())
            .map_err(|_| SamlError::Invalid("invalid SSO URL".into()))?;
        if !matches!(url.scheme(), "http" | "https")
            || (binding != SsoRequestBinding::Redirect && url.query().is_some())
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || endpoints[..index].iter().any(|e| e.binding() == binding)
        {
            return Err(SamlError::Invalid(
                "invalid or duplicate SSO endpoint".into(),
            ));
        }
        if endpoints.iter().any(|other| {
            other.binding() != binding
                && (binding == SsoRequestBinding::Artifact
                    || other.binding() == SsoRequestBinding::Artifact)
                && Url::parse(other.location().as_str()).is_ok_and(|u| u.path() == url.path())
        }) {
            return Err(SamlError::Invalid("ambiguous artifact route".into()));
        }
        match binding {
            SsoRequestBinding::Artifact if artifacts && url.scheme() == "https" => {}
            SsoRequestBinding::Redirect => {}
            SsoRequestBinding::Post | SsoRequestBinding::SimpleSign => {
                if post_path.as_deref() == Some(url.path()) {
                    return Err(SamlError::Invalid("ambiguous POST route".into()));
                }
                post_path = Some(url.path().to_owned());
            }
            _ => return Err(SamlError::Invalid("unsupported SSO binding".into())),
        }
    }
    Ok(endpoints.to_vec())
}

/// A direct browser message or an artifact awaiting correlation and resolution.
pub enum LoginInput<M> {
    /// Redirect, POST or SimpleSign.
    Message(saml_rs::Inbound<M>),
    /// HTTP-Artifact by GET or POST.
    Artifact(saml_rs::DeliveredArtifact),
}

impl LoginInput<SsoResponse> {
    /// Look up the attempt before making a back-channel request.
    pub fn relay(&self) -> Result<Option<RelayState>, SamlError> {
        match self {
            Self::Message(input) => input.unverified_relay_state(),
            Self::Artifact(delivered) => Ok(delivered.relay_state().cloned()),
        }
    }

    /// Resolve only after checking the browser secret and pending ACS.
    pub fn inbound(
        self,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        artifacts: &SpArtifacts,
        cache: &mut dyn saml_rs::ReplayCache,
    ) -> Result<saml_rs::Inbound<SsoResponse>, SamlError> {
        match self {
            Self::Message(input) => Ok(input),
            Self::Artifact(delivered) => artifacts.resolve(sp, idp, delivered, cache),
        }
    }
}

/// What the IdP must do before invoking the host's authentication policy.
pub enum LoginAction {
    /// Check the transport of the published target, then ask the host.
    Ask(IdpLogin),
    /// Deliver a protocol refusal without asking the host.
    Answer(Box<Outbound<SsoResponse>>),
}

/// A verified request and the configuration selected when it arrived.
pub struct IdpLogin {
    idp: Arc<IdentityProvider>,
    sp: Arc<SpDescriptor>,
    artifacts: IdpArtifacts,
    request: Arc<Received<AuthnRequest>>,
    binding: SsoResponseBinding,
    location: EndpointUrl,
}

impl IdpLogin {
    /// Share the verified request with the host policy.
    pub fn request(&self) -> &Arc<Received<AuthnRequest>> {
        &self.request
    }

    /// Check this published destination before invoking the policy.
    pub fn location(&self) -> &EndpointUrl {
        &self.location
    }

    /// Sign and deliver the decision using the original peer and binding.
    ///
    /// # Errors
    /// Returns signing or delivery errors.
    pub fn respond(self, outcome: SsoOutcome) -> Result<Outbound<SsoResponse>, SamlError> {
        let response = self
            .idp
            .service_provider(&self.sp)
            .respond_login(&self.request, outcome);
        issue(response, self.binding, &self.artifacts)
    }
}

/// Select a published response binding or answer a protocol refusal.
///
/// # Errors
/// Returns validation and signing errors or fails if no enabled binding matches.
pub fn idp_login(
    idp: Arc<IdentityProvider>,
    sp: Arc<SpDescriptor>,
    input: LoginInput<AuthnRequest>,
    recipient: Option<EndpointUrl>,
    cache: &mut dyn saml_rs::ReplayCache,
    allow_simple_sign_responses: bool,
    artifacts: &IdpArtifacts,
) -> Result<LoginAction, SamlError> {
    let peer = idp.service_provider(&sp);
    let received = match input {
        LoginInput::Artifact(delivered) => artifacts.resolve(&idp, &sp, delivered, cache),
        LoginInput::Message(input) => {
            let mut login = peer.receive_login(std::time::Duration::from_secs(300));
            if let Some(endpoint) = recipient {
                login = login.recipient_endpoint(endpoint);
            }
            login.inbound(input, cache)
        }
    };
    let request = match received {
        Err(SamlError::AuthnRequestRefused { refusal, .. }) => {
            let response = select(
                &sp,
                allow_simple_sign_responses,
                artifacts.responses(),
                |binding| issue(peer.respond_login_refusal(&refusal), binding, artifacts),
            )?;
            return Ok(LoginAction::Answer(Box::new(response)));
        }
        other => other?,
    };
    let (binding, location) = select(
        &sp,
        allow_simple_sign_responses,
        artifacts.responses(),
        |binding| Ok((binding, peer.sso_assertion_location(&request, binding)?)),
    )?;
    let status = match location {
        SsoAssertionLocation::Published(location) => {
            if binding == SsoResponseBinding::Artifact {
                crate::artifact::https(&location)?;
            }
            return Ok(LoginAction::Ask(IdpLogin {
                idp,
                sp,
                artifacts: artifacts.clone(),
                request: Arc::new(request),
                binding,
                location,
            }));
        }
        SsoAssertionLocation::UnpublishedProtocolBinding => {
            Status::requester().with_subordinate(SubordinateStatusCode::unsupported_binding())
        }
        _ => Status::requester(),
    };
    let response = peer.respond_login(&request, SsoOutcome::Failure(status));
    Ok(LoginAction::Answer(Box::new(issue(
        response, binding, artifacts,
    )?)))
}

fn select<T>(
    sp: &SpDescriptor,
    simple_sign: bool,
    artifacts: bool,
    mut resolve: impl FnMut(SsoResponseBinding) -> Result<T, SamlError>,
) -> Result<T, SamlError> {
    let mut failure = SamlError::Invalid("no supported assertion consumer".into());
    for binding in [
        SsoResponseBinding::Post,
        SsoResponseBinding::SimpleSign,
        SsoResponseBinding::Artifact,
    ] {
        if (binding == SsoResponseBinding::Artifact && !artifacts)
            || (binding == SsoResponseBinding::SimpleSign && !simple_sign)
            || sp.assertion_consumer_location(binding)?.is_none()
        {
            continue;
        }
        match resolve(binding) {
            Err(
                error @ (SamlError::Invalid(_)
                | SamlError::MissingMetadata(_)
                | SamlError::DestinationMismatch { .. }),
            ) => failure = error,
            result => return result,
        }
    }
    Err(failure)
}

/// Issue the host's decision on the selected binding.
///
/// # Errors
/// Returns signing or delivery errors for the selected response.
fn issue(
    response: LoginResponse<'_>,
    binding: SsoResponseBinding,
    artifacts: &IdpArtifacts,
) -> Result<Outbound<SsoResponse>, SamlError> {
    match binding {
        SsoResponseBinding::Post => response.post(),
        SsoResponseBinding::Artifact => artifacts.issue(response),
        SsoResponseBinding::SimpleSign => response.simple_sign(),
        _ => Err(SamlError::Invalid("unsupported response binding".into())),
    }
}

/// A login message carried by POST or SimpleSign.
pub trait LoginMessage: saml_rs::PostMessage {
    /// Form field that carries this message.
    const FIELD: &'static str;
}

impl LoginMessage for AuthnRequest {
    const FIELD: &'static str = "SAMLRequest";
}

impl LoginMessage for SsoResponse {
    const FIELD: &'static str = "SAMLResponse";
}

/// Check the ordered fields before reading RelayState or consuming an attempt.
/// The returned message is still unauthenticated.
///
/// # Errors
/// Rejects ambiguous forms, the wrong direction or binding, and more than 32 fields.
pub fn login_form<M: LoginMessage>(
    binding: Binding,
    fields: Vec<saml_rs::FormField>,
) -> Result<saml_rs::Inbound<M>, &'static str> {
    let pairs = fields.iter().map(|field| (field.name(), field.value()));
    if message_field(binding, pairs)? != M::FIELD {
        return Err("unexpected message");
    }
    match binding {
        Binding::Post => Ok(saml_rs::Inbound::post(fields)),
        Binding::SimpleSign => Ok(saml_rs::Inbound::simple_sign(fields)),
        _ => Err("expected POST or SimpleSign"),
    }
}

pub(crate) fn message_field<T: std::borrow::Borrow<str> + std::hash::Hash + Eq>(
    binding: Binding,
    fields: impl IntoIterator<Item = (T, T)>,
) -> Result<&'static str, &'static str> {
    let mut names = std::collections::HashSet::new();
    for (index, (name, value)) in fields.into_iter().enumerate() {
        if index >= 32 {
            return Err("too many binding fields");
        }
        match name.borrow() {
            "SAMLart" => return Err("unexpected artifact"),
            "SAMLEncoding" if binding != Binding::Redirect => return Err("unexpected POST field"),
            "SigAlg" | "Signature" | "KeyInfo" if binding == Binding::Post => {
                return Err("unexpected SimpleSign field")
            }
            "SAMLRequest" | "SAMLResponse" | "RelayState" | "SigAlg" | "Signature" | "KeyInfo"
            | "SAMLEncoding" => {}
            _ => continue,
        };
        if (name.borrow() != "RelayState" && value.borrow().is_empty()) || !names.insert(name) {
            return Err("empty or repeated binding field");
        }
    }
    if names.contains("Signature") && !names.contains("SigAlg") {
        return Err("missing signature algorithm");
    }
    match (
        names.contains("SAMLRequest"),
        names.contains("SAMLResponse"),
    ) {
        (true, false) => Ok("SAMLRequest"),
        (false, true) => Ok("SAMLResponse"),
        _ => Err("expected one SAML message"),
    }
}
