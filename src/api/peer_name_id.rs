use crate::browser::{Inbound, Outbound, PendingManageNameIdRequest, Started};
use crate::config::IdentifierEncryptionPolicy;
use crate::model::{NameId, Received, RelayState, SamlValidationContext, Status};
use crate::name_id_management::{
    ManageNameIdRequest, ManageNameIdResponse, NameIdChange, NameIdManagementReceipt,
    StartedNameIdManagement,
};
use crate::soap::{SoapChannel, SoapResponse};

use super::{
    IdentityProviderPeer, NameIdManagementRedirectReceipt, ReceiveNameIdManagement,
    RespondNameIdManagement, SamlError, ServiceProviderPeer, StartNameIdManagement,
};

/// A change to an established identifier, ready to send to the selected peer.
///
/// Pass the current identifier with its latest `SPProvidedID` and qualifiers.
/// See [`NameIdChange`] for how to update your records after the exchange.
///
/// # Examples
///
/// Register an SP alias over HTTP-Redirect. Save the pending request to verify the response.
///
/// ```no_run
/// use saml_rs::{IdpDescriptor, NameId, ServiceProvider, StartNameIdManagement};
///
/// # fn register(sp: &ServiceProvider, idp: &IdpDescriptor, current: &NameId)
/// #     -> Result<(), saml_rs::SamlError> {
/// let started = sp.identity_provider(idp)
///     .change_sp_provided_id(current, "alias-42")
///     .redirect_with(StartNameIdManagement::new().require_https())?;
/// let pending = started.pending.snapshot();
/// let url = started.outbound.redirect_url()?;
/// # Ok(()) }
/// ```
///
/// Both roles can use HTTP-Redirect. Only an identity provider can use SOAP.
///
/// ```compile_fail,E0599
/// use saml_rs::{IdentifierEncryptionPolicy, IdentityProviderPeer, NameId, SoapChannel};
///
/// fn send(peer: IdentityProviderPeer<'_>, current: &NameId, channel: SoapChannel) {
///     let _ = peer.terminate_name_id(current)
///         .soap(IdentifierEncryptionPolicy::EncryptIdentifiers, channel);
/// }
/// ```
#[derive(Debug)]
#[must_use = "choose a binding to create the ManageNameIDRequest"]
pub struct ManageNameId<'a, Peer> {
    peer: Peer,
    current: &'a NameId,
    change: NameIdChange,
}

impl<'a, Peer> ManageNameId<'a, Peer> {
    fn new(peer: Peer, current: &'a NameId, change: NameIdChange) -> Self {
        Self {
            peer,
            current,
            change,
        }
    }
}

impl<'a> IdentityProviderPeer<'a> {
    /// Ask the IdP to include the new `SPProvidedID` with this `NameID`.
    /// Sending this request fails for `entity` identifiers, which forbid that attribute.
    pub fn change_sp_provided_id(
        self,
        current: &'a NameId,
        new_id: impl Into<String>,
    ) -> ManageNameId<'a, Self> {
        ManageNameId::new(self, current, NameIdChange::NewId(new_id.into()))
    }

    /// Tell the IdP that this SP will stop accepting assertions with this identifier.
    ///
    /// To end the principal's sessions, send a logout request before termination.
    pub fn terminate_name_id(self, current: &'a NameId) -> ManageNameId<'a, Self> {
        ManageNameId::new(self, current, NameIdChange::Terminate)
    }

    /// Verify this IdP's request for a new `NameID` value or termination.
    pub fn receive_name_id_management<'cache>(
        self,
        validation: SamlValidationContext<'cache>,
    ) -> ReceiveManageNameId<'cache, Self> {
        ReceiveManageNameId {
            peer: self,
            validation,
        }
    }

    /// Report the outcome of this IdP's request with an explicit status.
    pub fn respond_name_id_management(
        self,
        request: &'a Received<ManageNameIdRequest>,
        status: &'a Status,
    ) -> RespondManageNameId<'a, Self> {
        RespondManageNameId {
            peer: self,
            request,
            status,
        }
    }

    /// Verify this IdP's HTTP-Redirect response against the pending request.
    pub fn finish_name_id_management<'cache>(
        self,
        pending: &'a PendingManageNameIdRequest,
        validation: SamlValidationContext<'cache>,
    ) -> FinishManageNameId<'a, 'cache, Self> {
        FinishManageNameId {
            peer: self,
            pending,
            validation,
        }
    }
}

impl<'a> ServiceProviderPeer<'a> {
    /// Ask the SP to replace the `NameID` value and keep its format and qualifiers.
    pub fn change_name_id(
        self,
        current: &'a NameId,
        new_id: impl Into<String>,
    ) -> ManageNameId<'a, Self> {
        ManageNameId::new(self, current, NameIdChange::NewId(new_id.into()))
    }

    /// Tell the SP that this IdP will stop issuing assertions with this identifier.
    ///
    /// To end the principal's sessions, send a logout request before termination.
    pub fn terminate_name_id(self, current: &'a NameId) -> ManageNameId<'a, Self> {
        ManageNameId::new(self, current, NameIdChange::Terminate)
    }

    /// Verify this SP's request for a new `SPProvidedID` or termination.
    pub fn receive_name_id_management<'cache>(
        self,
        validation: SamlValidationContext<'cache>,
    ) -> ReceiveManageNameId<'cache, Self> {
        ReceiveManageNameId {
            peer: self,
            validation,
        }
    }

    /// Report the outcome of this SP's request with an explicit status.
    pub fn respond_name_id_management(
        self,
        request: &'a Received<ManageNameIdRequest>,
        status: &'a Status,
    ) -> RespondManageNameId<'a, Self> {
        RespondManageNameId {
            peer: self,
            request,
            status,
        }
    }

    /// Verify this SP's HTTP-Redirect response against the pending request.
    pub fn finish_name_id_management<'cache>(
        self,
        pending: &'a PendingManageNameIdRequest,
        validation: SamlValidationContext<'cache>,
    ) -> FinishManageNameId<'a, 'cache, Self> {
        FinishManageNameId {
            peer: self,
            pending,
            validation,
        }
    }
}

impl ManageNameId<'_, IdentityProviderPeer<'_>> {
    /// Create a signed HTTP-Redirect request with plaintext identifiers and no relay state.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::ServiceProvider::start_name_id_management_redirect`]
    /// with [`StartNameIdManagement::new`].
    pub fn redirect(self) -> Result<Started<ManageNameIdRequest>, SamlError> {
        self.redirect_with(StartNameIdManagement::new())
    }

    /// Set relay state, identifier encryption, or the HTTPS requirement for HTTP-Redirect.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::ServiceProvider::start_name_id_management_redirect`].
    pub fn redirect_with(
        self,
        options: StartNameIdManagement,
    ) -> Result<Started<ManageNameIdRequest>, SamlError> {
        self.peer.sp.start_name_id_management_redirect(
            self.peer.idp,
            self.current,
            &self.change,
            options,
        )
    }
}

impl ManageNameId<'_, ServiceProviderPeer<'_>> {
    /// Create a signed HTTP-Redirect request with plaintext identifiers and no relay state.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::start_name_id_management_redirect`]
    /// with [`StartNameIdManagement::new`].
    pub fn redirect(self) -> Result<Started<ManageNameIdRequest>, SamlError> {
        self.redirect_with(StartNameIdManagement::new())
    }

    /// Set relay state, identifier encryption, or the HTTPS requirement for HTTP-Redirect.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::start_name_id_management_redirect`].
    pub fn redirect_with(
        self,
        options: StartNameIdManagement,
    ) -> Result<Started<ManageNameIdRequest>, SamlError> {
        self.peer.idp.start_name_id_management_redirect(
            self.peer.sp,
            self.current,
            &self.change,
            options,
        )
    }

    /// Create a SOAP request for the protection your HTTP client provides.
    ///
    /// Send [`StartedNameIdManagement::request`] over that channel and pass
    /// the response envelope to [`StartedNameIdManagement::finish`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::start_name_id_management`].
    pub fn soap(
        self,
        encryption: IdentifierEncryptionPolicy,
        channel: SoapChannel,
    ) -> Result<StartedNameIdManagement, SamlError> {
        self.peer.idp.start_name_id_management(
            self.peer.sp,
            self.current,
            &self.change,
            encryption,
            channel,
        )
    }
}

/// Verify a `ManageNameIDRequest` and return the request or a ready-to-send refusal.
///
/// Only an IdP can receive this request over SOAP.
///
/// ```compile_fail,E0599
/// use saml_rs::{IdentityProviderPeer, SamlValidationContext, SoapChannel};
///
/// fn receive(peer: IdentityProviderPeer<'_>, validation: SamlValidationContext<'_>, channel: SoapChannel) {
///     let _ = peer.receive_name_id_management(validation).soap("<Envelope/>", channel);
/// }
/// ```
#[derive(Debug)]
#[must_use = "choose the binding that carried the ManageNameIDRequest"]
pub struct ReceiveManageNameId<'cache, Peer> {
    peer: Peer,
    validation: SamlValidationContext<'cache>,
}

/// Answer a verified `ManageNameIDRequest` over the binding that carried it.
///
/// Pass [success](Status::success) only after applying the change.
/// For an unknown identifier, send an error status.
///
/// Only an IdP can answer over SOAP.
///
/// ```compile_fail,E0599
/// use saml_rs::{IdentityProviderPeer, ManageNameIdRequest, Received, Status};
///
/// fn answer(peer: IdentityProviderPeer<'_>, request: &Received<ManageNameIdRequest>) {
///     let _ = peer.respond_name_id_management(request, &Status::requester()).soap();
/// }
/// ```
#[derive(Debug)]
#[must_use = "choose the binding to answer the ManageNameIDRequest"]
pub struct RespondManageNameId<'a, Peer> {
    peer: Peer,
    request: &'a Received<ManageNameIdRequest>,
    status: &'a Status,
}

/// Match a signed HTTP-Redirect response to the pending request.
///
/// For SOAP, use [`StartedNameIdManagement::finish`] on the original exchange.
#[derive(Debug)]
#[must_use = "verify the ManageNameIDResponse with redirect"]
pub struct FinishManageNameId<'a, 'cache, Peer> {
    peer: Peer,
    pending: &'a PendingManageNameIdRequest,
    validation: SamlValidationContext<'cache>,
}

impl ReceiveManageNameId<'_, IdentityProviderPeer<'_>> {
    /// Verify a signed request. Prefer HTTPS for an automatic refusal.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect_with`] with [`ReceiveNameIdManagement::new`].
    pub fn redirect(
        self,
        input: Inbound<ManageNameIdRequest>,
    ) -> Result<NameIdManagementRedirectReceipt, SamlError> {
        self.redirect_with(input, ReceiveNameIdManagement::new())
    }

    /// Verify a signed request with your endpoint policy for automatic refusals.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::ServiceProvider::receive_name_id_management_redirect`].
    pub fn redirect_with(
        self,
        input: Inbound<ManageNameIdRequest>,
        options: ReceiveNameIdManagement,
    ) -> Result<NameIdManagementRedirectReceipt, SamlError> {
        self.peer.sp.receive_name_id_management_redirect(
            self.peer.idp,
            input,
            options,
            self.validation,
        )
    }
}

impl RespondManageNameId<'_, IdentityProviderPeer<'_>> {
    /// Sign the response and echo the request's `RelayState`. Prefer HTTPS.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect_with`] with [`RespondNameIdManagement::new`].
    pub fn redirect(self) -> Result<Outbound<ManageNameIdResponse>, SamlError> {
        self.redirect_with(RespondNameIdManagement::new())
    }

    /// Sign the response with your endpoint policy for delivery to this IdP.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::ServiceProvider::respond_name_id_management_redirect`].
    pub fn redirect_with(
        self,
        options: RespondNameIdManagement,
    ) -> Result<Outbound<ManageNameIdResponse>, SamlError> {
        self.peer.sp.respond_name_id_management_redirect(
            self.peer.idp,
            self.request,
            self.status,
            options,
        )
    }
}

impl FinishManageNameId<'_, '_, IdentityProviderPeer<'_>> {
    /// Confirm the change and return the response's `RelayState`, if present.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::ServiceProvider::finish_name_id_management_redirect`],
    /// including [`SamlError::StatusNotSuccess`] for an authenticated refusal.
    pub fn redirect(
        self,
        input: Inbound<ManageNameIdResponse>,
    ) -> Result<Option<RelayState>, SamlError> {
        self.peer.sp.finish_name_id_management_redirect(
            self.peer.idp,
            self.pending,
            input,
            self.validation,
        )
    }
}

impl ReceiveManageNameId<'_, ServiceProviderPeer<'_>> {
    /// Verify a signed request. Prefer HTTPS for an automatic refusal.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect_with`] with [`ReceiveNameIdManagement::new`].
    pub fn redirect(
        self,
        input: Inbound<ManageNameIdRequest>,
    ) -> Result<NameIdManagementRedirectReceipt, SamlError> {
        self.redirect_with(input, ReceiveNameIdManagement::new())
    }

    /// Verify a signed request with your endpoint policy for automatic refusals.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::receive_name_id_management_redirect`].
    pub fn redirect_with(
        self,
        input: Inbound<ManageNameIdRequest>,
        options: ReceiveNameIdManagement,
    ) -> Result<NameIdManagementRedirectReceipt, SamlError> {
        self.peer.idp.receive_name_id_management_redirect(
            self.peer.sp,
            input,
            options,
            self.validation,
        )
    }

    /// Verify the SOAP envelope with the protection your HTTP server established.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::receive_name_id_management`].
    pub fn soap(
        self,
        envelope: &str,
        channel: SoapChannel,
    ) -> Result<NameIdManagementReceipt, SamlError> {
        self.peer
            .idp
            .receive_name_id_management(self.peer.sp, envelope, channel, self.validation)
    }
}

impl RespondManageNameId<'_, ServiceProviderPeer<'_>> {
    /// Sign the response and echo the request's `RelayState`. Prefer HTTPS.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect_with`] with [`RespondNameIdManagement::new`].
    pub fn redirect(self) -> Result<Outbound<ManageNameIdResponse>, SamlError> {
        self.redirect_with(RespondNameIdManagement::new())
    }

    /// Sign the response with your endpoint policy for delivery to this SP.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::respond_name_id_management_redirect`].
    pub fn redirect_with(
        self,
        options: RespondNameIdManagement,
    ) -> Result<Outbound<ManageNameIdResponse>, SamlError> {
        self.peer.idp.respond_name_id_management_redirect(
            self.peer.sp,
            self.request,
            self.status,
            options,
        )
    }

    /// Build the SOAP response to return on the request's HTTP exchange.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::respond_name_id_management`].
    pub fn soap(self) -> Result<SoapResponse, SamlError> {
        self.peer
            .idp
            .respond_name_id_management(self.peer.sp, self.request, self.status)
    }
}

impl FinishManageNameId<'_, '_, ServiceProviderPeer<'_>> {
    /// Confirm the change and return the response's `RelayState`, if present.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::IdentityProvider::finish_name_id_management_redirect`],
    /// including [`SamlError::StatusNotSuccess`] for an authenticated refusal.
    pub fn redirect(
        self,
        input: Inbound<ManageNameIdResponse>,
    ) -> Result<Option<RelayState>, SamlError> {
        self.peer.idp.finish_name_id_management_redirect(
            self.peer.sp,
            self.pending,
            input,
            self.validation,
        )
    }
}
