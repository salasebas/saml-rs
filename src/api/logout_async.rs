use crate::browser::{FormField, Inbound, LogoutBinding, Outbound};
use crate::config::IdentifierEncryptionPolicy;
use crate::model::{
    IdpLogoutAction, LogoutRequest, LogoutSubject, RelayState, SamlValidationContext,
};

use super::{IdentityProviderPeer, SamlError, ServiceProviderPeer, StartSlo};

impl<'a> IdentityProviderPeer<'a> {
    /// Check whether this IdP advertises asynchronous logout at a browser endpoint.
    ///
    /// Use the same binding and HTTPS policy as for [`Self::async_logout`].
    pub fn async_logout_support(self) -> AsyncLogoutSupport<'a> {
        AsyncLogoutSupport {
            peer: self,
            options: StartSlo::redirect(),
        }
    }

    /// Ask this IdP to present the logout result without sending a response.
    ///
    /// Confirm support through [`Self::async_logout_support`] or out of band.
    /// A [`LogoutSubject`] has no issuer. Select the IdP saved with the subject
    /// at sign-in and include at least one session index.
    pub fn async_logout(self, subject: &'a LogoutSubject) -> AsyncLogout<'a> {
        AsyncLogout {
            peer: self,
            subject,
            options: StartSlo::redirect(),
        }
    }
}

impl<'a> ServiceProviderPeer<'a> {
    /// Verify an ordinary or asynchronous logout request from this SP.
    ///
    /// Use the same [validation settings](crate::ReceiveLogout) as for ordinary logout.
    /// [`IdpLogoutAction`] tells you whether to answer the SP or present the result locally.
    pub fn receive_logout_with_async<'cache>(
        self,
        validation: SamlValidationContext<'cache>,
    ) -> ReceiveLogoutWithAsync<'a, 'cache> {
        ReceiveLogoutWithAsync {
            peer: self,
            validation,
        }
    }
}

/// The selected request endpoint's `supportsAsynchronous` metadata.
///
/// `Some(true)` advertises support, `Some(false)` declines it, and `None`
/// means the endpoint makes no statement.
#[derive(Debug)]
#[must_use = "choose a browser binding to check the endpoint"]
pub struct AsyncLogoutSupport<'a> {
    peer: IdentityProviderPeer<'a>,
    options: StartSlo,
}

impl AsyncLogoutSupport<'_> {
    /// Require HTTPS for the selected IdP endpoint.
    pub fn require_https(mut self) -> Self {
        self.options = self.options.require_https();
        self
    }

    /// Check the HTTP-Redirect request endpoint.
    ///
    /// # Errors
    ///
    /// Returns the metadata and endpoint errors of
    /// [`ServiceProvider::async_slo_support`](crate::ServiceProvider::async_slo_support).
    pub fn redirect(self) -> Result<Option<bool>, SamlError> {
        self.check(LogoutBinding::Redirect)
    }

    /// Check the HTTP-POST request endpoint.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to HTTP-POST.
    pub fn post(self) -> Result<Option<bool>, SamlError> {
        self.check(LogoutBinding::Post)
    }

    /// Check the HTTP-POST-SimpleSign request endpoint.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to SimpleSign.
    pub fn simple_sign(self) -> Result<Option<bool>, SamlError> {
        self.check(LogoutBinding::SimpleSign)
    }

    fn check(mut self, binding: LogoutBinding) -> Result<Option<bool>, SamlError> {
        self.options.binding = binding;
        self.peer.sp.async_slo_support(self.peer.idp, &self.options)
    }
}

/// A browser logout request that leaves no pending transaction at the SP.
///
/// Send the returned [`Outbound`] to the browser. The IdP presents the result.
/// Asynchronous logout has no SOAP binding.
///
/// ```compile_fail,E0599
/// use saml_rs::AsyncLogout;
///
/// fn send(request: AsyncLogout<'_>) {
///     let _ = request.soap();
/// }
/// ```
#[derive(Debug)]
#[must_use = "choose a browser binding to create the asynchronous logout request"]
pub struct AsyncLogout<'a> {
    peer: IdentityProviderPeer<'a>,
    subject: &'a LogoutSubject,
    options: StartSlo,
}

impl AsyncLogout<'_> {
    /// Set the logout reason URI. [`StartSlo::reason`] lists the IdP-only reasons.
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.options = self.options.reason(reason);
        self
    }

    /// Set the relay state sent to the IdP. No response returns it to the SP.
    pub fn relay_state(mut self, state: RelayState) -> Self {
        self.options = self.options.relay_state(state);
        self
    }

    /// Set whether to encrypt the subject's NameID. The default is plaintext.
    pub fn identifier_encryption(mut self, policy: IdentifierEncryptionPolicy) -> Self {
        self.options = self.options.identifier_encryption(policy);
        self
    }

    /// Require HTTPS for the selected IdP endpoint.
    pub fn require_https(mut self) -> Self {
        self.options = self.options.require_https();
        self
    }

    /// Create an asynchronous HTTP-Redirect logout request.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::start_async_slo`](crate::ServiceProvider::start_async_slo).
    pub fn redirect(self) -> Result<Outbound<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::Redirect)
    }

    /// Create an asynchronous HTTP-POST logout request.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to HTTP-POST.
    pub fn post(self) -> Result<Outbound<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::Post)
    }

    /// Create an asynchronous HTTP-POST-SimpleSign logout request.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to SimpleSign.
    pub fn simple_sign(self) -> Result<Outbound<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::SimpleSign)
    }

    fn start(mut self, binding: LogoutBinding) -> Result<Outbound<LogoutRequest>, SamlError> {
        self.options.binding = binding;
        self.peer
            .sp
            .start_async_slo(self.peer.idp, self.subject, self.options)
    }
}

/// An IdP logout handler that recognizes asynchronous browser requests.
///
/// For [`IdpLogoutAction::CompleteLocally`], end the sessions and show success
/// or failure at the IdP. For [`IdpLogoutAction::Respond`], report the outcome
/// with [`ServiceProviderPeer::respond_logout`].
#[derive(Debug)]
#[must_use = "supply the logout request to verify"]
pub struct ReceiveLogoutWithAsync<'a, 'cache> {
    peer: ServiceProviderPeer<'a>,
    validation: SamlValidationContext<'cache>,
}

impl ReceiveLogoutWithAsync<'_, '_> {
    /// Verify the raw HTTP-Redirect query before URL decoding.
    ///
    /// # Errors
    ///
    /// Returns the verification and refusal errors of [`Self::inbound`].
    pub fn redirect(self, raw_query: impl Into<String>) -> Result<IdpLogoutAction, SamlError> {
        self.inbound(Inbound::redirect(raw_query))
    }

    /// Verify the HTTP-POST form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Returns the verification and refusal errors of [`Self::inbound`].
    pub fn post(self, fields: Vec<FormField>) -> Result<IdpLogoutAction, SamlError> {
        self.inbound(Inbound::post(fields))
    }

    /// Verify the HTTP-POST-SimpleSign form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Returns the verification and refusal errors of [`Self::inbound`].
    pub fn simple_sign(self, fields: Vec<FormField>) -> Result<IdpLogoutAction, SamlError> {
        self.inbound(Inbound::simple_sign(fields))
    }

    /// Verify an existing request. SOAP requests always follow ordinary logout.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::receive_slo_with_async`](crate::IdentityProvider::receive_slo_with_async).
    /// A refused asynchronous request yields a local error without a response to send.
    pub fn inbound(self, input: Inbound<LogoutRequest>) -> Result<IdpLogoutAction, SamlError> {
        self.peer
            .idp
            .receive_slo_with_async(self.peer.sp, input, self.validation)
    }
}
