use crate::browser::{FormField, Inbound, LogoutBinding, Outbound, PendingLogoutRequest, Started};
use crate::config::IdentifierEncryptionPolicy;
use crate::model::{
    LogoutCompleted, LogoutRequest, LogoutResponse, LogoutSubject, Received, RefusedLogoutRequest,
    RelayState, SamlValidationContext, SsoSession, Status,
};
use crate::soap::SoapChannel;

use super::{IdentityProviderPeer, RespondSlo, SamlError, ServiceProviderPeer, StartSlo};

impl<'a> IdentityProviderPeer<'a> {
    /// Start Single Logout for a session issued by this IdP.
    ///
    /// The SP checks the session issuer before it creates the request.
    /// For a separately stored subject, use [`Self::logout_subject`].
    pub fn logout(self, session: &'a SsoSession) -> Logout<'a> {
        Logout {
            initiator: Initiator::Sp(self, session),
            options: StartSlo::redirect(),
        }
    }

    /// Start Single Logout with a subject saved at sign-in.
    ///
    /// A [`LogoutSubject`] has no issuer. Store [`SsoSession::issuer`] with
    /// [`SsoSession::logout_subject`] and select that IdP for this request.
    /// The subject must contain at least one session index.
    pub fn logout_subject(self, subject: &'a LogoutSubject) -> Logout<'a> {
        Logout {
            initiator: Initiator::SpSubject(self, subject),
            options: StartSlo::redirect(),
        }
    }

    /// Verify a logout request from this IdP with your [validation settings](ReceiveLogout).
    pub fn receive_logout<'cache>(
        self,
        validation: SamlValidationContext<'cache>,
    ) -> ReceiveLogout<'a, 'cache> {
        ReceiveLogout {
            peer: LogoutPeer::Idp(self),
            validation,
        }
    }

    /// Report the outcome of ending the sessions this IdP named.
    pub fn respond_logout(
        self,
        request: &'a Received<LogoutRequest>,
        status: &'a Status,
    ) -> RespondLogout<'a> {
        RespondLogout {
            reply: Reply::ToIdp(self, request, status),
            options: RespondSlo::redirect(),
        }
    }

    /// Answer a [`SamlError::LogoutRequestRefused`] with the refusal's status.
    pub fn respond_logout_refusal(self, refusal: &'a RefusedLogoutRequest) -> RespondLogout<'a> {
        RespondLogout {
            reply: Reply::RefusalToIdp(self, refusal),
            options: RespondSlo::redirect(),
        }
    }

    /// Match the IdP's response to your [pending logout](FinishLogout).
    pub fn finish_logout<'cache>(
        self,
        pending: &'a PendingLogoutRequest,
        validation: SamlValidationContext<'cache>,
    ) -> FinishLogout<'a, 'cache> {
        FinishLogout {
            peer: LogoutPeer::Idp(self),
            pending,
            validation,
        }
    }
}

impl<'a> ServiceProviderPeer<'a> {
    /// Start Single Logout with the subject issued to this SP.
    ///
    /// Omit session indexes to request logout from all of the subject's sessions.
    pub fn logout(self, subject: &'a LogoutSubject) -> Logout<'a> {
        Logout {
            initiator: Initiator::Idp(self, subject),
            options: StartSlo::redirect(),
        }
    }

    /// Verify a logout request from this SP with your [validation settings](ReceiveLogout).
    ///
    /// To recognize asynchronous requests, use [`Self::receive_logout_with_async`].
    pub fn receive_logout<'cache>(
        self,
        validation: SamlValidationContext<'cache>,
    ) -> ReceiveLogout<'a, 'cache> {
        ReceiveLogout {
            peer: LogoutPeer::Sp(self),
            validation,
        }
    }

    /// Report the outcome of ending the session and propagating logout.
    pub fn respond_logout(
        self,
        request: &'a Received<LogoutRequest>,
        status: &'a Status,
    ) -> RespondLogout<'a> {
        RespondLogout {
            reply: Reply::ToSp(self, request, status),
            options: RespondSlo::redirect(),
        }
    }

    /// Answer a [`SamlError::LogoutRequestRefused`] with the refusal's status.
    pub fn respond_logout_refusal(self, refusal: &'a RefusedLogoutRequest) -> RespondLogout<'a> {
        RespondLogout {
            reply: Reply::RefusalToSp(self, refusal),
            options: RespondSlo::redirect(),
        }
    }

    /// Match the SP's response to your [pending logout](FinishLogout).
    pub fn finish_logout<'cache>(
        self,
        pending: &'a PendingLogoutRequest,
        validation: SamlValidationContext<'cache>,
    ) -> FinishLogout<'a, 'cache> {
        FinishLogout {
            peer: LogoutPeer::Sp(self),
            pending,
            validation,
        }
    }
}

#[derive(Debug)]
enum Initiator<'a> {
    Sp(IdentityProviderPeer<'a>, &'a SsoSession),
    SpSubject(IdentityProviderPeer<'a>, &'a LogoutSubject),
    Idp(ServiceProviderPeer<'a>, &'a LogoutSubject),
}

/// A request to end sessions at the selected peer.
///
/// Save the pending request to verify the response with [`FinishLogout`].
#[derive(Debug)]
#[must_use = "choose a binding to create the logout request"]
pub struct Logout<'a> {
    initiator: Initiator<'a>,
    options: StartSlo,
}

impl Logout<'_> {
    /// Set the logout reason URI. [`StartSlo::reason`] lists the IdP-only reasons.
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.options = self.options.reason(reason);
        self
    }

    /// Set the relay state the peer must return over a browser binding.
    pub fn relay_state(mut self, state: RelayState) -> Self {
        self.options = self.options.relay_state(state);
        self
    }

    /// Set whether to encrypt the subject's NameID. The default is plaintext.
    pub fn identifier_encryption(mut self, policy: IdentifierEncryptionPolicy) -> Self {
        self.options = self.options.identifier_encryption(policy);
        self
    }

    /// Require HTTPS for the peer's browser endpoint.
    pub fn require_https(mut self) -> Self {
        self.options = self.options.require_https();
        self
    }

    /// Create an HTTP-Redirect logout request.
    ///
    /// # Errors
    ///
    /// Fails if the session issuer differs from the selected IdP or the
    /// session has no usable NameID. Also returns the errors of
    /// [`ServiceProvider::start_slo`](crate::ServiceProvider::start_slo)
    /// or [`IdentityProvider::start_slo`](crate::IdentityProvider::start_slo).
    pub fn redirect(self) -> Result<Started<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::Redirect)
    }

    /// Create an HTTP-POST logout request.
    ///
    /// # Errors
    ///
    /// Applies the same session and signing checks as [`Self::redirect`].
    pub fn post(self) -> Result<Started<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::Post)
    }

    /// Create an HTTP-POST-SimpleSign logout request.
    ///
    /// # Errors
    ///
    /// Applies the same session and signing checks as [`Self::redirect`].
    pub fn simple_sign(self) -> Result<Started<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::SimpleSign)
    }

    /// Create a signed [SOAP request](Outbound::soap_request).
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] and rejects relay state.
    pub fn soap(self) -> Result<Started<LogoutRequest>, SamlError> {
        self.start(LogoutBinding::Soap)
    }

    fn start(mut self, binding: LogoutBinding) -> Result<Started<LogoutRequest>, SamlError> {
        self.options.binding = binding;
        match self.initiator {
            Initiator::Sp(IdentityProviderPeer { sp, idp }, session) => {
                super::peer::ensure_entity_id(idp.entity_id(), session.issuer())?;
                let subject = session.logout_subject().ok_or_else(|| {
                    SamlError::Invalid("the session has no usable NameID for logout".into())
                })?;
                sp.start_slo(idp, &subject, self.options)
            }
            Initiator::SpSubject(IdentityProviderPeer { sp, idp }, subject) => {
                sp.start_slo(idp, subject, self.options)
            }
            Initiator::Idp(ServiceProviderPeer { idp, sp }, subject) => {
                idp.start_slo(sp, subject, self.options)
            }
        }
    }
}

#[derive(Debug)]
enum LogoutPeer<'a> {
    Idp(IdentityProviderPeer<'a>),
    Sp(ServiceProviderPeer<'a>),
}

/// A logout request awaiting verification.
///
/// If several endpoints accept the binding, [supply the handler's URL](SamlValidationContext::with_recipient_endpoint).
/// Requests without `NotOnOrAfter` have no default age limit. When you use a replay cache,
/// set a [fallback age limit](SamlValidationContext::with_logout_request_fallback_max_age)
/// or [replay retention](SamlValidationContext::with_replay_retention) for those requests.
#[derive(Debug)]
#[must_use = "choose the binding that carried the logout request"]
pub struct ReceiveLogout<'a, 'cache> {
    peer: LogoutPeer<'a>,
    validation: SamlValidationContext<'cache>,
}

impl ReceiveLogout<'_, '_> {
    /// Verify the raw HTTP-Redirect query before URL decoding.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::receive_slo`](crate::ServiceProvider::receive_slo)
    /// or [`IdentityProvider::receive_slo`](crate::IdentityProvider::receive_slo).
    pub fn redirect(
        self,
        raw_query: impl Into<String>,
    ) -> Result<Received<LogoutRequest>, SamlError> {
        self.inbound(Inbound::redirect(raw_query))
    }

    /// Verify the HTTP-POST form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to the HTTP-POST message.
    pub fn post(self, fields: Vec<FormField>) -> Result<Received<LogoutRequest>, SamlError> {
        self.inbound(Inbound::post(fields))
    }

    /// Verify the HTTP-POST-SimpleSign form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to the SimpleSign message.
    pub fn simple_sign(self, fields: Vec<FormField>) -> Result<Received<LogoutRequest>, SamlError> {
        self.inbound(Inbound::simple_sign(fields))
    }

    /// Verify the request with the channel guarantees described by [`Inbound::soap`].
    ///
    /// # Errors
    ///
    /// Returns the role's `receive_slo` errors. See [`crate::SoapFault`] for how to answer them.
    pub fn soap(
        self,
        envelope: impl Into<String>,
        channel: SoapChannel,
    ) -> Result<Received<LogoutRequest>, SamlError> {
        self.inbound(Inbound::soap(envelope, channel))
    }

    /// Verify an existing logout request with the supplied validation context.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::receive_slo`](crate::ServiceProvider::receive_slo)
    /// or [`IdentityProvider::receive_slo`](crate::IdentityProvider::receive_slo) for the request binding.
    pub fn inbound(
        self,
        input: Inbound<LogoutRequest>,
    ) -> Result<Received<LogoutRequest>, SamlError> {
        match self.peer {
            LogoutPeer::Idp(IdentityProviderPeer { sp, idp }) => {
                sp.receive_slo(idp, input, self.validation)
            }
            LogoutPeer::Sp(ServiceProviderPeer { idp, sp }) => {
                idp.receive_slo(sp, input, self.validation)
            }
        }
    }
}

#[derive(Debug)]
enum Reply<'a> {
    ToIdp(
        IdentityProviderPeer<'a>,
        &'a Received<LogoutRequest>,
        &'a Status,
    ),
    ToSp(
        ServiceProviderPeer<'a>,
        &'a Received<LogoutRequest>,
        &'a Status,
    ),
    RefusalToIdp(IdentityProviderPeer<'a>, &'a RefusedLogoutRequest),
    RefusalToSp(ServiceProviderPeer<'a>, &'a RefusedLogoutRequest),
}

/// A response to an authenticated logout request, including a refusal.
///
/// A browser response echoes the request's relay state. Return a SOAP
/// response on the HTTP exchange that carried the request.
#[derive(Debug)]
#[must_use = "choose a binding to create the logout response"]
pub struct RespondLogout<'a> {
    reply: Reply<'a>,
    options: RespondSlo,
}

impl RespondLogout<'_> {
    /// Set the [diagnostic](RespondSlo::status_message) the peer can read.
    pub fn status_message(mut self, message: impl Into<String>) -> Self {
        self.options = self.options.status_message(message);
        self
    }

    /// Require HTTPS for the peer's browser response endpoint.
    pub fn require_https(mut self) -> Self {
        self.options = self.options.require_https();
        self
    }

    /// Create an HTTP-Redirect logout response.
    ///
    /// # Errors
    ///
    /// Returns the role's `respond_slo` or `respond_slo_refusal` errors, including
    /// a mismatched issuer, an incompatible binding, or a signing failure.
    pub fn redirect(self) -> Result<Outbound<LogoutResponse>, SamlError> {
        self.respond(LogoutBinding::Redirect)
    }

    /// Create an HTTP-POST logout response.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] for HTTP-POST.
    pub fn post(self) -> Result<Outbound<LogoutResponse>, SamlError> {
        self.respond(LogoutBinding::Post)
    }

    /// Create an HTTP-POST-SimpleSign logout response.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] for HTTP-POST-SimpleSign.
    pub fn simple_sign(self) -> Result<Outbound<LogoutResponse>, SamlError> {
        self.respond(LogoutBinding::SimpleSign)
    }

    /// Create a signed [SOAP response](Outbound::soap_response).
    ///
    /// # Errors
    ///
    /// Returns the role's response errors and rejects a browser request.
    pub fn soap(self) -> Result<Outbound<LogoutResponse>, SamlError> {
        self.respond(LogoutBinding::Soap)
    }

    fn respond(mut self, binding: LogoutBinding) -> Result<Outbound<LogoutResponse>, SamlError> {
        self.options.binding = binding;
        match self.reply {
            Reply::ToIdp(IdentityProviderPeer { sp, idp }, request, status) => {
                sp.respond_slo(idp, request, status, self.options)
            }
            Reply::ToSp(ServiceProviderPeer { idp, sp }, request, status) => {
                idp.respond_slo(sp, request, status, self.options)
            }
            Reply::RefusalToIdp(IdentityProviderPeer { sp, idp }, refusal) => {
                sp.respond_slo_refusal(idp, refusal, self.options)
            }
            Reply::RefusalToSp(ServiceProviderPeer { idp, sp }, refusal) => {
                idp.respond_slo_refusal(sp, refusal, self.options)
            }
        }
    }
}

/// A pending logout awaiting the peer's response.
///
/// For a browser callback, [supply the handler's URL](SamlValidationContext::with_recipient_endpoint)
/// when several endpoints accept the binding. If the pending request can be
/// reused, supply a replay cache and set [replay retention](SamlValidationContext::with_replay_retention).
#[derive(Debug)]
#[must_use = "choose the binding that carried the logout response"]
pub struct FinishLogout<'a, 'cache> {
    peer: LogoutPeer<'a>,
    pending: &'a PendingLogoutRequest,
    validation: SamlValidationContext<'cache>,
}

impl FinishLogout<'_, '_> {
    /// Verify the raw HTTP-Redirect query before URL decoding.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::finish_slo`](crate::ServiceProvider::finish_slo)
    /// or [`IdentityProvider::finish_slo`](crate::IdentityProvider::finish_slo),
    /// including [`SamlError::StatusNotSuccess`] for an authenticated failure.
    pub fn redirect(self, raw_query: impl Into<String>) -> Result<LogoutCompleted, SamlError> {
        self.inbound(Inbound::redirect(raw_query))
    }

    /// Verify the HTTP-POST form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to the HTTP-POST response.
    pub fn post(self, fields: Vec<FormField>) -> Result<LogoutCompleted, SamlError> {
        self.inbound(Inbound::post(fields))
    }

    /// Verify the HTTP-POST-SimpleSign form fields, including duplicate names.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`Self::redirect`] to the SimpleSign response.
    pub fn simple_sign(self, fields: Vec<FormField>) -> Result<LogoutCompleted, SamlError> {
        self.inbound(Inbound::simple_sign(fields))
    }

    /// Verify the SOAP response on the exchange that sent the request.
    ///
    /// # Errors
    ///
    /// Returns the role's `finish_slo` errors. [`Inbound::soap`] describes how
    /// the supplied channel guarantees affect authentication.
    pub fn soap(
        self,
        envelope: impl Into<String>,
        channel: SoapChannel,
    ) -> Result<LogoutCompleted, SamlError> {
        self.inbound(Inbound::soap(envelope, channel))
    }

    /// Verify the same input you used for [pending lookup](Inbound::unverified_relay_state).
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::finish_slo`](crate::ServiceProvider::finish_slo)
    /// or [`IdentityProvider::finish_slo`](crate::IdentityProvider::finish_slo) for the response binding.
    pub fn inbound(self, input: Inbound<LogoutResponse>) -> Result<LogoutCompleted, SamlError> {
        match self.peer {
            LogoutPeer::Idp(IdentityProviderPeer { sp, idp }) => {
                sp.finish_slo(idp, self.pending, input, self.validation)
            }
            LogoutPeer::Sp(ServiceProviderPeer { idp, sp }) => {
                idp.finish_slo(sp, self.pending, input, self.validation)
            }
        }
    }
}
