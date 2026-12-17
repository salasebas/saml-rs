use std::time::Duration;

use crate::browser::Inbound;
use crate::config::{IdpDescriptor, SpDescriptor};
use crate::model::{
    AuthnRequest, ClockSkew, EndpointUrl, Received, ReplayCache, SsoResponse, SsoSession,
};

use super::login::LoginValidation;
use super::{IdentityProvider, SamlError, ServiceProvider};

impl IdentityProvider {
    /// Receive a login request at a URL shared by several SPs.
    ///
    /// Supply a local lookup with [`ResolveLoginRequest::resolve_with`].
    /// The IdP uses its clock and the same request age and replay window as
    /// [`crate::ServiceProviderPeer::receive_login`]. The cache must implement
    /// [`ReplayCache::check_and_store_live`] to store authenticated requests.
    /// For custom retention, use [`Self::receive_sso_with_resolver`].
    pub fn receive_login(&self, max_age: Duration) -> ResolveLoginRequest<'_> {
        ResolveLoginRequest {
            idp: self,
            max_age,
            validation: LoginValidation::default(),
            resolve: (),
        }
    }
}

/// A login request whose issuer selects a configured SP.
#[derive(Debug)]
#[must_use = "supply a resolver and call inbound to validate the login request"]
pub struct ResolveLoginRequest<'a, F = ()> {
    idp: &'a IdentityProvider,
    max_age: Duration,
    validation: LoginValidation,
    resolve: F,
}

impl<'a> ResolveLoginRequest<'a> {
    /// Look up the exact, unauthenticated issuer in trusted SP metadata.
    ///
    /// Return `None` for an unknown issuer. Never fetch a URL from the request.
    pub fn resolve_with<'sp, F>(self, resolve: F) -> ResolveLoginRequest<'a, F>
    where
        F: FnOnce(&str) -> Option<&'sp SpDescriptor>,
    {
        ResolveLoginRequest {
            idp: self.idp,
            max_age: self.max_age,
            validation: self.validation,
            resolve,
        }
    }
}

impl<F> ResolveLoginRequest<'_, F> {
    /// Set the handler's published login URL for the `Destination` check.
    ///
    /// Supply this URL when several login URLs share the binding.
    /// Never take it from the request's `Destination`.
    pub fn recipient_endpoint(mut self, endpoint: EndpointUrl) -> Self {
        self.validation.recipient_endpoint = Some(endpoint);
        self
    }

    /// Set the clock skew for the request age window. The default is five minutes.
    pub fn clock_skew(mut self, skew: ClockSkew) -> Self {
        self.validation.clock_skew = Some(skew);
        self
    }

    /// Validate a Redirect, POST, or SimpleSign request and return it with the selected SP.
    ///
    /// Check [`Received::authentication`] before relying on the request.
    /// If both parties allow unsigned requests, those requests can pass
    /// without authentication and do not enter the replay cache.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::receive_sso_with_resolver`].
    pub fn inbound<'sp>(
        self,
        input: Inbound<AuthnRequest>,
        cache: &mut dyn ReplayCache,
    ) -> Result<(&'sp SpDescriptor, Received<AuthnRequest>), SamlError>
    where
        F: FnOnce(&str) -> Option<&'sp SpDescriptor>,
    {
        let validation = self
            .validation
            .apply(self.idp.validation_with_cache(cache))
            .for_login_request(self.max_age);
        self.idp
            .receive_sso_with_resolver(input, validation, self.resolve)
    }
}

impl ServiceProvider {
    /// Accept an IdP-initiated HTTP-POST login at an ACS shared by several IdPs.
    ///
    /// Use this only on a route that allows unsolicited login. Never retry a
    /// failed or expired pending login here. For other bindings or outstanding
    /// logout checks, select the IdP first and use
    /// [`crate::IdentityProviderPeer::accept_unsolicited_login`].
    pub fn accept_unsolicited_login(&self) -> ResolveUnsolicitedLogin<'_> {
        ResolveUnsolicitedLogin {
            sp: self,
            validation: LoginValidation::default(),
            resolve: (),
        }
    }
}

/// An unsolicited POST response whose issuer selects a configured IdP.
#[derive(Debug)]
#[must_use = "supply a resolver and call inbound to validate the login response"]
pub struct ResolveUnsolicitedLogin<'a, F = ()> {
    sp: &'a ServiceProvider,
    validation: LoginValidation,
    resolve: F,
}

impl<'a> ResolveUnsolicitedLogin<'a> {
    /// Look up the exact, unauthenticated issuer in trusted IdP metadata.
    ///
    /// Return `None` for an unknown issuer. Never fetch a URL from the response.
    /// See [`ServiceProvider::accept_unsolicited_sso_with_resolver`] for how
    /// the SP selects the issuer when the response omits it.
    pub fn resolve_with<'idp, F>(self, resolve: F) -> ResolveUnsolicitedLogin<'a, F>
    where
        F: FnOnce(&str) -> Option<&'idp IdpDescriptor>,
    {
        ResolveUnsolicitedLogin {
            sp: self.sp,
            validation: self.validation,
            resolve,
        }
    }
}

impl<F> ResolveUnsolicitedLogin<'_, F> {
    /// Set the handler's published POST URL. The SP otherwise expects its default POST ACS.
    pub fn recipient_endpoint(mut self, endpoint: EndpointUrl) -> Self {
        self.validation.recipient_endpoint = Some(endpoint);
        self
    }

    /// Set the clock skew for response validation. The default is five minutes.
    pub fn clock_skew(mut self, skew: ClockSkew) -> Self {
        self.validation.clock_skew = Some(skew);
        self
    }

    /// Verify an unsolicited POST response with the selected IdP and the SP clock.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::UnsupportedBinding`] before lookup for any other binding.
    /// The errors of [`ServiceProvider::accept_unsolicited_sso_with_resolver`] apply.
    pub fn inbound<'idp>(
        self,
        input: Inbound<SsoResponse>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError>
    where
        F: FnOnce(&str) -> Option<&'idp IdpDescriptor>,
    {
        let validation = self.validation.apply(self.sp.validation_with_cache(cache));
        self.sp
            .accept_unsolicited_sso_with_resolver(input, validation, self.resolve)
    }
}
