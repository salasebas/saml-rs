use std::time::Duration;

use crate::artifact::ArtifactStore;
use crate::browser::{ArtifactDelivery, FormField, Inbound, Outbound, SsoResponseBinding};
use crate::config::SpDescriptor;
use crate::metadata::AttributeConsumingServiceSelection;
use crate::model::{
    AuthnRequest, ClockSkew, EndpointUrl, Received, RefusedAuthnRequest, RelayState, ReplayCache,
    SamlValidationContext, SsoResponse,
};

use super::idp::{ResponseTransport, SsoResponseTo};
use super::login::LoginValidation;
use super::{IdentityProvider, RespondSso, SamlError, SsoAssertionLocation, SsoOutcome};

/// An identity provider paired with one trusted service provider.
#[derive(Debug, Clone, Copy)]
pub struct ServiceProviderPeer<'a> {
    pub(super) idp: &'a IdentityProvider,
    pub(super) sp: &'a SpDescriptor,
}

impl IdentityProvider {
    /// Create a validation context at the current IdP time with the supplied replay cache.
    ///
    /// See [`SamlValidationContext::with_cache`] for defaults and replay retention.
    pub fn validation_with_cache<'a>(
        &self,
        cache: &'a mut dyn ReplayCache,
    ) -> SamlValidationContext<'a> {
        SamlValidationContext::with_cache(self.now(), cache)
    }

    /// Select a trusted SP for login, logout, identifier management or mapping, artifact resolution, or assertion retrieval.
    pub fn service_provider<'a>(&'a self, sp: &'a SpDescriptor) -> ServiceProviderPeer<'a> {
        ServiceProviderPeer { idp: self, sp }
    }
}

impl<'a> ServiceProviderPeer<'a> {
    /// Validate a login request with the IdP clock and your replay cache.
    ///
    /// Only accepted, signed requests enter the replay cache. Check
    /// [`Received::authentication`] before you rely on the request's contents.
    /// The request may be up to `max_age` old plus [clock skew](ReceiveLogin::clock_skew).
    /// The cache must implement [`ReplayCache::check_and_store_live`]
    /// to reject a write after the request window closes. For custom replay retention, use
    /// [`IdentityProvider::receive_sso`] with a [`SamlValidationContext`].
    /// If multiple login URLs share the binding, set [`ReceiveLogin::recipient_endpoint`].
    pub fn receive_login(self, max_age: Duration) -> ReceiveLogin<'a> {
        ReceiveLogin {
            peer: self,
            max_age,
            validation: LoginValidation::default(),
        }
    }

    /// Check where this SP can receive an assertion before authenticating the user.
    ///
    /// Use the same binding with [`Self::respond_login`]. Issuance checks the
    /// endpoint again. An unpublished selection calls for an error response.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::sso_assertion_location`].
    pub fn sso_assertion_location(
        self,
        request: &Received<AuthnRequest>,
        binding: SsoResponseBinding,
    ) -> Result<SsoAssertionLocation, SamlError> {
        self.idp.sso_assertion_location(self.sp, request, binding)
    }

    /// Look up the attributes requested by the SP role that would receive the assertion.
    ///
    /// Authenticate the metadata and check [`Received::authentication`] before
    /// trusting the index. Only release values your application authorizes.
    /// Use the same request and binding with [`Self::respond_login`]. If the
    /// binding changes, repeat the lookup and filter the values again.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::attribute_consuming_service`].
    pub fn attribute_consuming_service(
        self,
        request: &Received<AuthnRequest>,
        binding: SsoResponseBinding,
    ) -> Result<AttributeConsumingServiceSelection, SamlError> {
        self.idp
            .attribute_consuming_service(self.sp, request, binding)
    }

    /// Answer a request received from this SP.
    ///
    /// Pass a [`crate::SsoAssertion`] with the time the subject authenticated
    /// or [`SsoOutcome::request_denied`] to decline login. Use
    /// [`SsoOutcome::Failure`] for another error status.
    pub fn respond_login(
        self,
        request: &'a Received<AuthnRequest>,
        outcome: impl Into<SsoOutcome>,
    ) -> LoginResponse<'a> {
        self.login_response(SsoResponseTo::Request(request, outcome.into()))
    }

    /// Answer a request refused with [`SamlError::AuthnRequestRefused`].
    ///
    /// The refusal supplies the response status and request ID.
    pub fn respond_login_refusal(self, refusal: &'a RefusedAuthnRequest) -> LoginResponse<'a> {
        self.login_response(SsoResponseTo::Refusal(refusal))
    }

    /// Initiate login at this SP without an authentication request.
    ///
    /// The response omits `InResponseTo`. The SP must allow unsolicited login.
    pub fn initiate_login(self, outcome: impl Into<SsoOutcome>) -> LoginResponse<'a> {
        self.login_response(SsoResponseTo::Unsolicited(outcome.into()))
    }

    fn login_response(self, response_to: SsoResponseTo<'a>) -> LoginResponse<'a> {
        LoginResponse {
            peer: self,
            response_to,
            options: RespondSso::post(),
        }
    }
}

/// Choose the binding that carried the login request.
#[derive(Debug)]
#[must_use = "call inbound, redirect, post, or simple_sign to validate the login request"]
pub struct ReceiveLogin<'a> {
    peer: ServiceProviderPeer<'a>,
    max_age: Duration,
    validation: LoginValidation,
}

impl ReceiveLogin<'_> {
    /// Set the public login URL for the request's `Destination` check.
    ///
    /// Use the handler's configured URL, never the message's `Destination`.
    /// The IdP must publish it for the incoming binding. Without this URL,
    /// the check requires a single published URL for that binding.
    pub fn recipient_endpoint(mut self, endpoint: EndpointUrl) -> Self {
        self.validation.recipient_endpoint = Some(endpoint);
        self
    }

    /// Set the clock skew for the [request age window](SamlValidationContext::with_authn_request_age).
    ///
    /// The default allows five minutes in either direction. The replay cache
    /// retains signed request IDs through the last instant the IdP accepts.
    pub fn clock_skew(mut self, skew: ClockSkew) -> Self {
        self.validation.clock_skew = Some(skew);
        self
    }

    /// Read the raw HTTP-Redirect query before URL decoding.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::receive_sso`], including
    /// [`SamlError::AuthnRequestRefused`].
    pub fn redirect(
        self,
        raw_query: impl Into<String>,
        cache: &mut dyn ReplayCache,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        self.inbound(Inbound::redirect(raw_query), cache)
    }

    /// Read the decoded HTTP-POST form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::receive_sso`], including
    /// [`SamlError::AuthnRequestRefused`].
    pub fn post(
        self,
        fields: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        self.inbound(Inbound::post(fields), cache)
    }

    /// Read the decoded HTTP-POST-SimpleSign fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::receive_sso`], including
    /// [`SamlError::AuthnRequestRefused`].
    pub fn simple_sign(
        self,
        fields: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        self.inbound(Inbound::simple_sign(fields), cache)
    }

    /// Validate a login request using the binding recorded in the input.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::receive_sso`], including
    /// [`SamlError::AuthnRequestRefused`].
    pub fn inbound(
        self,
        input: Inbound<AuthnRequest>,
        cache: &mut dyn ReplayCache,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        let validation = self
            .validation
            .apply(self.peer.idp.validation_with_cache(cache))
            .for_login_request(self.max_age);
        self.peer.idp.receive_sso(self.peer.sp, input, validation)
    }
}

/// A login response for the selected SP.
#[derive(Debug)]
#[must_use = "call post, simple_sign, or artifact to issue the login response"]
pub struct LoginResponse<'a> {
    peer: ServiceProviderPeer<'a>,
    response_to: SsoResponseTo<'a>,
    options: RespondSso,
}

impl LoginResponse<'_> {
    /// Set `RelayState` for an unsolicited response or a request that carried none.
    ///
    /// If the request carried a value, the response must return it unchanged.
    /// Setting a value here then fails issuance with [`SamlError::ProtocolProfile`].
    pub fn relay_state(mut self, state: RelayState) -> Self {
        self.options = self.options.relay_state(state);
        self
    }

    /// Require an `EncryptedAssertion` for a successful login.
    ///
    /// This preserves any requirement to encrypt the subject identifier.
    /// Without a usable SP key, [issuance fails](RespondSso::require_encrypted_assertion).
    pub fn require_encrypted_assertion(mut self) -> Self {
        self.options = self.options.require_encrypted_assertion();
        self
    }

    /// Require an `EncryptedID` in the subject, even inside an encrypted assertion.
    ///
    /// Without a usable SP key, [issuance fails](RespondSso::require_encrypted_id).
    /// Error responses carry no assertion and need no encryption key.
    pub fn require_encrypted_id(mut self) -> Self {
        self.options = self.options.require_encrypted_id();
        self
    }

    /// Set a plain-text diagnostic for a failed login or a refused request.
    ///
    /// Use text safe to show the SP and browser. An empty string clears
    /// the message. See [`RespondSso::status_message`] for text restrictions.
    pub fn status_message(mut self, message: impl Into<String>) -> Self {
        self.options = self.options.status_message(message);
        self
    }

    /// Issue an HTTP-POST response.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::respond_sso`],
    /// [`IdentityProvider::respond_sso_refusal`], or [`IdentityProvider::initiate_sso`].
    pub fn post(self) -> Result<Outbound<SsoResponse>, SamlError> {
        self.issue(SsoResponseBinding::Post, ResponseTransport::Browser)
    }

    /// Issue an HTTP-POST-SimpleSign response.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::post`] for HTTP-POST-SimpleSign.
    pub fn simple_sign(self) -> Result<Outbound<SsoResponse>, SamlError> {
        self.issue(SsoResponseBinding::SimpleSign, ResponseTransport::Browser)
    }

    /// Store the response and return the browser action that delivers its artifact.
    ///
    /// Keep `issued` to answer the SP's artifact resolution request.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::respond_sso_artifact`],
    /// [`IdentityProvider::respond_sso_refusal_artifact`], or [`IdentityProvider::initiate_sso_artifact`].
    pub fn artifact(
        self,
        delivery: ArtifactDelivery,
        mut issued: &mut (impl ArtifactStore + ?Sized),
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        let transport = ResponseTransport::Artifact(delivery, &mut issued);
        self.issue(SsoResponseBinding::Artifact, transport)
    }

    fn issue(
        mut self,
        binding: SsoResponseBinding,
        transport: ResponseTransport<'_>,
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        self.options.binding = binding;
        self.peer.idp.issue_sso(
            self.peer.sp,
            self.response_to,
            self.options.delivered(transport),
        )
    }
}
