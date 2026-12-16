use crate::browser::Started;
use crate::config::IdentifierEncryptionPolicy;
use crate::model::NameId;
use crate::name_id_management::{ManageNameIdRequest, NameIdChange, StartedNameIdManagement};
use crate::soap::SoapChannel;

use super::{IdentityProviderPeer, SamlError, ServiceProviderPeer, StartNameIdManagement};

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
