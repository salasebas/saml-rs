use std::time::Duration;

use crate::browser::{FormField, Inbound, Outbound};
use crate::config::SpDescriptor;
use crate::model::{
    AuthnRequest, Received, ReplayCache, ReplayPolicy, SamlValidationContext, SsoResponse,
};

use super::{IdentityProvider, RespondSso, SamlError, SsoOutcome};

/// An identity provider paired with one trusted service provider.
#[derive(Debug, Clone, Copy)]
pub struct ServiceProviderPeer<'a> {
    idp: &'a IdentityProvider,
    sp: &'a SpDescriptor,
}

impl IdentityProvider {
    /// Use the same SP metadata to receive login requests and issue responses.
    pub fn service_provider<'a>(&'a self, sp: &'a SpDescriptor) -> ServiceProviderPeer<'a> {
        ServiceProviderPeer { idp: self, sp }
    }
}

impl<'a> ServiceProviderPeer<'a> {
    /// Validate a login request with the IdP clock and your replay cache.
    ///
    /// Only accepted, signed requests enter the replay cache. Check
    /// [`Received::authentication`] before you rely on the request's contents.
    /// The request may be up to `max_age` old, with five minutes of clock skew
    /// in either direction. The cache must implement [`ReplayCache::check_and_store_live`]
    /// to reject a write after the request window closes. For custom skew or replay retention, use
    /// [`IdentityProvider::receive_sso`] with a [`SamlValidationContext`].
    pub fn receive_login(self, max_age: Duration) -> ReceiveLogin<'a> {
        ReceiveLogin {
            peer: self,
            max_age,
        }
    }

    /// Answer a request received from this SP.
    ///
    /// Pass a [`crate::SsoAssertion`] with the time the subject authenticated
    /// or [`SsoOutcome::Failure`] with the status to send.
    pub fn respond_login(
        self,
        request: &'a Received<AuthnRequest>,
        outcome: impl Into<SsoOutcome>,
    ) -> LoginResponse<'a> {
        LoginResponse {
            peer: self,
            request,
            outcome: outcome.into(),
        }
    }
}

/// Choose the binding that carried the login request.
#[derive(Debug)]
#[must_use = "call redirect or post to validate the login request"]
pub struct ReceiveLogin<'a> {
    peer: ServiceProviderPeer<'a>,
    max_age: Duration,
}

impl ReceiveLogin<'_> {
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
        self.receive(Inbound::redirect(raw_query), cache)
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
        self.receive(Inbound::post(fields), cache)
    }

    fn receive(
        self,
        input: Inbound<AuthnRequest>,
        cache: &mut dyn ReplayCache,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        let validation =
            SamlValidationContext::new(self.peer.idp.now(), ReplayPolicy::RequireCache(cache))
                .for_login_request(self.max_age);
        self.peer.idp.receive_sso(self.peer.sp, input, validation)
    }
}

/// A login outcome for a request from the selected SP.
#[derive(Debug)]
#[must_use = "call post to issue the login response"]
pub struct LoginResponse<'a> {
    peer: ServiceProviderPeer<'a>,
    request: &'a Received<AuthnRequest>,
    outcome: SsoOutcome,
}

impl LoginResponse<'_> {
    /// Issue a correlated HTTP-POST response with the request's relay state.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::respond_sso`] with [`RespondSso::post`].
    pub fn post(self) -> Result<Outbound<SsoResponse>, SamlError> {
        self.peer
            .idp
            .respond_sso(self.peer.sp, self.request, self.outcome, RespondSso::post())
    }
}
