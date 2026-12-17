use crate::artifact::ResolvedProtocolMessage;
use crate::browser::{
    DeliveredArtifact, FormField, Inbound, PendingAuthnRequest, SsoRequestBinding,
    SsoResponseBinding, Started,
};
use crate::config::{EntityId, IdpDescriptor};
use crate::model::{
    AuthnRequest, ClockSkew, EndpointUrl, ExtensionElement, NameId, OutstandingLogout, RelayState,
    ReplayCache, RequestedAuthnContext, SamlValidationContext, Scoping, SsoResponse, SsoSession,
};

use super::{ForceAuthn, IsPassive, RequestInitiation, SamlError, ServiceProvider, StartSso};

/// A service provider paired with one identity provider.
#[derive(Debug, Clone, Copy)]
pub struct IdentityProviderPeer<'a> {
    pub(super) sp: &'a ServiceProvider,
    pub(super) idp: &'a IdpDescriptor,
}

impl ServiceProvider {
    /// Create a validation context at the current SP time with the supplied replay cache.
    ///
    /// See [`SamlValidationContext::with_cache`] for defaults and replay retention.
    pub fn validation_with_cache<'a>(
        &self,
        cache: &'a mut dyn ReplayCache,
    ) -> SamlValidationContext<'a> {
        SamlValidationContext::with_cache(self.now(), cache)
    }

    /// Select the identity provider for login, logout, artifact resolution, identifier changes and mapping.
    pub fn identity_provider<'a>(&'a self, idp: &'a IdpDescriptor) -> IdentityProviderPeer<'a> {
        IdentityProviderPeer { sp: self, idp }
    }
}

impl<'a> IdentityProviderPeer<'a> {
    /// Prepare an authentication request with the defaults of [`StartSso`].
    pub fn login(self) -> Login<'a> {
        Login {
            peer: self,
            options: StartSso::redirect(),
            link: None,
        }
    }

    /// Match a response to the request you saved for this browser session.
    pub fn finish_login(self, pending: &'a PendingAuthnRequest) -> FinishLogin<'a> {
        FinishLogin {
            peer: self,
            correlation: Correlation::Pending(pending),
            validation: LoginValidation::default(),
            outstanding_logouts: &[],
        }
    }

    /// Accept a login that this IdP initiated without a request from the SP.
    ///
    /// Use this only at a handler that allows IdP-initiated login. A missing
    /// or expired pending request does not establish who started a login.
    pub fn accept_unsolicited_login(self) -> FinishLogin<'a> {
        FinishLogin {
            peer: self,
            correlation: Correlation::Unsolicited,
            validation: LoginValidation::default(),
            outstanding_logouts: &[],
        }
    }
}

/// Configure a login before you choose how to send the request.
#[derive(Debug)]
#[must_use = "call redirect, post, or simple_sign to create the authentication request"]
pub struct Login<'a> {
    peer: IdentityProviderPeer<'a>,
    options: StartSso,
    link: Option<&'a RequestInitiation>,
}

impl<'a> Login<'a> {
    /// Set the sign-in link to apply when creating the request.
    ///
    /// [Request initiation](RequestInitiation::start_sso) checks the selected
    /// IdP and preserves your authentication requirements. Validate the link's
    /// target separately. It never becomes `RelayState`.
    pub fn request_initiation(mut self, link: &'a RequestInitiation) -> Self {
        self.link = Some(link);
        self
    }

    /// Set the human-readable name of the requesting service provider.
    ///
    /// The request omits [`ProviderName`](StartSso::provider_name) by default.
    pub fn provider_name(mut self, name: impl Into<String>) -> Self {
        self.options = self.options.provider_name(name);
        self
    }

    /// Set the request [scope](Scoping) without changing the selected IdP or proxy count.
    pub fn scoping(mut self, scope: Scoping) -> Self {
        self.options = self.options.scoping(scope);
        self
    }

    /// Set `ForceAuthn` to require fresh authentication at the identity provider.
    pub fn force_authentication(mut self) -> Self {
        self.options = self.options.force_authn(ForceAuthn::Required);
        self
    }

    /// Set `IsPassive` to require authentication without user interaction.
    ///
    /// With [`Self::force_authentication`], the IdP must authenticate the user
    /// again without prompting them.
    pub fn passive(mut self) -> Self {
        self.options = self.options.passive(IsPassive::Required);
        self
    }

    /// Request this account and check its identifier when you finish login.
    ///
    /// See [`StartSso::require_subject`] for IdP support and snapshot compatibility.
    pub fn require_subject(mut self, subject: NameId) -> Self {
        self.options = self.options.require_subject(subject);
        self
    }

    /// Omit [`NameIDPolicy`](StartSso::omit_name_id_policy), including `AllowCreate`.
    ///
    /// The IdP may refuse a first login if it needs permission to create an identifier.
    /// This option conflicts with [`Self::sp_name_qualifier`].
    pub fn omit_name_id_policy(mut self) -> Self {
        self.options = self.options.omit_name_id_policy();
        self
    }

    /// Set the SP or affiliation whose namespace the IdP uses for the `NameID`.
    ///
    /// [`SPNameQualifier`](StartSso::sp_name_qualifier) requires a `NameIDPolicy`.
    /// Starting login returns [`SamlError::Invalid`] if you also call
    /// [`Self::omit_name_id_policy`] or [`Self::require_subject`].
    pub fn sp_name_qualifier(mut self, qualifier: EntityId) -> Self {
        self.options = self.options.sp_name_qualifier(qualifier);
        self
    }

    /// Set the contexts to request in preference order without local enforcement.
    ///
    /// Even an exact comparison only asks the IdP to match. To check the
    /// response locally, use [`Self::require_exact_authn_context`] instead.
    pub fn requested_authn_context(mut self, context: RequestedAuthnContext) -> Self {
        self.options = self.options.requested_authn_context(context);
        self
    }

    /// Request these contexts and require an exact match when you finish login.
    ///
    /// Starting login returns [`SamlError::Invalid`] if the comparison is not
    /// [`crate::AuthnContextComparison::Exact`], you call this method twice,
    /// or you also call [`Self::requested_authn_context`] in either order.
    /// The pending request stores the required references. See
    /// [`StartSso::require_exact_authn_context`] before sharing snapshots
    /// across releases.
    pub fn require_exact_authn_context(mut self, context: RequestedAuthnContext) -> Self {
        self.options = self.options.require_exact_authn_context(context);
        self
    }

    /// Require HTTPS for the IdP's login endpoint.
    ///
    /// By default, [endpoint selection](StartSso::require_https) prefers HTTPS
    /// but allows HTTP when the IdP offers no HTTPS URL for the chosen binding.
    pub fn require_https(mut self) -> Self {
        self.options = self.options.require_https();
        self
    }

    /// Set the relay state the identity provider must return.
    pub fn relay_state(mut self, state: RelayState) -> Self {
        self.options = self.options.relay_state(state);
        self
    }

    /// [Omit the ACS URL](StartSso::omit_acs_url) so the IdP can use its registered default.
    ///
    /// If it differs from the local default, set the receiving URL with
    /// [`FinishLogin::recipient_endpoint`].
    pub fn omit_acs_url(mut self) -> Self {
        self.options = self.options.omit_acs_url();
        self
    }

    /// Use the [Italian SPID issuer](StartSso::spid_issuer) for this login.
    ///
    /// Its `NameQualifier` violates SAML Core §8.3.6. Use only with SPID peers.
    pub fn spid_issuer(mut self) -> Self {
        self.options = self.options.spid_issuer();
        self
    }

    /// Set the index of the assertion consumer that should receive the response.
    pub fn acs_index(mut self, index: u16) -> Self {
        self.options = self.options.acs_index(index);
        self
    }

    /// Set `AttributeConsumingServiceIndex` to request a set of attributes.
    ///
    /// The IdP needs a trusted mapping for this index. You can publish one
    /// with [`crate::SpConfigBuilder::attribute_consuming_service`].
    /// This choice is independent of [`Self::acs_index`].
    pub fn attribute_consuming_service_index(mut self, index: u16) -> Self {
        self.options = self.options.attribute_consuming_service_index(index);
        self
    }

    /// Set the binding for the response, independently of how you send the request.
    ///
    /// The default is HTTP-POST unless [an ACS index](Self::acs_index)
    /// selects another binding. If you set both, they must agree.
    pub fn response_binding(mut self, binding: SsoResponseBinding) -> Self {
        self.options = self.options.response_binding(binding);
        self
    }

    /// Append an element to the request's `Extensions` in call order.
    ///
    /// [`Self::redirect`] returns [`SamlError::SignedContentOnRedirect`] if
    /// the element contains a `ds:Signature`. See [`StartSso::extension`] for
    /// HTTP-POST signature coverage.
    pub fn extension(mut self, element: ExtensionElement) -> Self {
        self.options = self.options.extension(element);
        self
    }

    /// Create an HTTP-Redirect request. Save the pending request for the callback.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::start_sso`] and, for a
    /// sign-in link, [`RequestInitiation::start_sso`].
    pub fn redirect(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.start(SsoRequestBinding::Redirect)
    }

    /// Create an HTTP-POST request. Save the pending request for the callback.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect`] for HTTP-POST.
    pub fn post(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.start(SsoRequestBinding::Post)
    }

    /// Create an HTTP-POST-SimpleSign request under the SP's [signing policy](StartSso::simple_sign).
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect`] for HTTP-POST-SimpleSign.
    pub fn simple_sign(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.start(SsoRequestBinding::SimpleSign)
    }

    fn start(mut self, binding: SsoRequestBinding) -> Result<Started<AuthnRequest>, SamlError> {
        self.options.delivery = super::options::RequestDelivery::Browser(binding);
        let IdentityProviderPeer { sp, idp } = self.peer;
        match self.link {
            Some(link) => link.start_sso(sp, idp, self.options),
            None => sp.start_sso(idp, self.options),
        }
    }
}

#[derive(Debug)]
enum Correlation<'a> {
    Pending(&'a PendingAuthnRequest),
    Unsolicited,
}

#[derive(Debug, Default)]
pub(super) struct LoginValidation {
    pub(super) recipient_endpoint: Option<EndpointUrl>,
    pub(super) clock_skew: Option<ClockSkew>,
}

impl LoginValidation {
    pub(super) fn apply(self, mut context: SamlValidationContext<'_>) -> SamlValidationContext<'_> {
        if let Some(endpoint) = self.recipient_endpoint {
            context = context.with_recipient_endpoint(endpoint);
        }
        if let Some(skew) = self.clock_skew {
            context = context.with_clock_skew(skew);
        }
        context
    }
}

/// A login awaiting the identity provider's response.
///
/// Verification uses the SP clock and, by default, five minutes of skew.
/// The SP expects [`PendingAuthnRequest::acs`] for a pending request and the
/// default assertion consumer for the incoming binding for unsolicited login.
/// Use [`Self::recipient_endpoint`] to specify the actual receiving URL.
#[derive(Debug)]
#[must_use = "call inbound, post, simple_sign, or artifact to verify the login response"]
pub struct FinishLogin<'a> {
    peer: IdentityProviderPeer<'a>,
    correlation: Correlation<'a>,
    validation: LoginValidation,
    outstanding_logouts: &'a [OutstandingLogout],
}

impl<'a> FinishLogin<'a> {
    /// Set the public URL of the assertion consumer that received the response.
    ///
    /// Use the handler's configured URL, never the message's `Destination`.
    /// The SP must publish this URL for the response binding. It can differ
    /// from [`PendingAuthnRequest::acs`]. If handlers grant different access,
    /// compare the pending ACS with the handler's URL before accepting login.
    pub fn recipient_endpoint(mut self, endpoint: EndpointUrl) -> Self {
        self.validation.recipient_endpoint = Some(endpoint);
        self
    }

    /// Set the clock skew for response validation and outstanding logout checks.
    pub fn clock_skew(mut self, skew: ClockSkew) -> Self {
        self.validation.clock_skew = Some(skew);
        self
    }

    /// Set all outstanding logouts for this IdP.
    ///
    /// An unexpired match rejects the login and records the assertion ID in
    /// the replay cache. By default, the SP checks no outstanding logouts.
    pub fn outstanding_logouts(mut self, logouts: &'a [OutstandingLogout]) -> Self {
        self.outstanding_logouts = logouts;
        self
    }

    /// Verify an HTTP-POST response. Pass all decoded fields, including duplicates.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::finish_sso`] or
    /// [`ServiceProvider::accept_unsolicited_sso`], including replay errors.
    /// A matching [outstanding logout](Self::outstanding_logouts) returns
    /// [`SamlError::AssertionMatchesOutstandingLogout`].
    pub fn post(
        self,
        form: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        self.inbound(Inbound::post(form), cache)
    }

    /// Verify an HTTP-POST-SimpleSign response. Pass all decoded fields, including duplicates.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::post`] for HTTP-POST-SimpleSign.
    pub fn simple_sign(
        self,
        form: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        self.inbound(Inbound::simple_sign(form), cache)
    }

    /// Verify the response from [`crate::ArtifactResolution::finish`] for this artifact.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::post`] for HTTP-Artifact.
    pub fn artifact(
        self,
        delivered: DeliveredArtifact,
        resolved: ResolvedProtocolMessage,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        self.inbound(Inbound::artifact(delivered, resolved), cache)
    }

    /// Verify a response using the binding recorded in the input.
    ///
    /// If you used [`Inbound::unverified_relay_state`] to look up the pending
    /// request, check the browser session and pass the same input here.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::post`] for the input binding.
    pub fn inbound(
        self,
        input: Inbound<SsoResponse>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        let IdentityProviderPeer { sp, idp } = self.peer;
        let validation = self.validation.apply(sp.validation_with_cache(cache));
        match self.correlation {
            Correlation::Pending(pending) => sp.finish_sso_with_outstanding_logout(
                idp,
                pending,
                input,
                validation,
                self.outstanding_logouts,
            ),
            Correlation::Unsolicited => sp.accept_unsolicited_sso_with_outstanding_logout(
                idp,
                input,
                validation,
                self.outstanding_logouts,
            ),
        }
    }
}
