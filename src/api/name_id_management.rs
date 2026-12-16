use crate::config::{IdentifierEncryptionPolicy, SpDescriptor};
use crate::model::{NameId, Received, SamlValidationContext, Status};
use crate::name_id_management::{
    self, LocalIdentityProvider, ManageNameIdRequest, NameIdChange, NameIdManagementReceipt,
    StartedNameIdManagement,
};
use crate::soap::{SoapChannel, SoapResponse};
use std::time::SystemTime;

mod redirect;

pub use redirect::NameIdManagementRedirectReceipt;

use super::{IdentityProvider, SamlError};

impl IdentityProvider {
    /// Send `ManageNameIDRequest` to the service provider's SOAP
    /// `ManageNameIDService`.
    ///
    /// `name_id` is the identifier as both providers currently know it. A
    /// `NameId` without a format is sent with the first configured NameID
    /// format, if any, the one [`Self::respond_sso`] writes for it. Pass an
    /// identifier established in another format with that format:
    /// [`NameIdFormat::Unspecified`](crate::NameIdFormat::Unspecified) for
    /// one established without `Format`. A persistent
    /// identifier without `NameQualifier` or `SPNameQualifier` is sent with
    /// this identity provider and the service provider as those qualifiers.
    ///
    /// [`IdentifierEncryptionPolicy::EncryptIdentifiers`] sends the
    /// identifier as `EncryptedID`, and a new value as `NewEncryptedID`, for
    /// the first encryption key that the configured algorithms can use, in the
    /// service provider role that publishes the receiving SOAP
    /// `ManageNameIDService`.
    /// [`IdentifierEncryptionPolicy::PlaintextIdentifiers`] sends `NameID` and `NewID`.
    /// The deployment chooses the transport and sends the request.
    ///
    /// To end the principal's sessions before [`NameIdChange::Terminate`],
    /// send `LogoutRequest` first: a `LogoutRequest` must not follow the
    /// termination.
    /// The caller's duties after the exchange, such as which identifier to
    /// use next, are listed in `docs/conformance/name-id-management.md#after-the-exchange`.
    ///
    /// Post [`StartedNameIdManagement::request`] with the deployment's HTTP
    /// client, then call [`StartedNameIdManagement::finish`] with the SOAP
    /// response. `channel` records the protection that client provides. When
    /// `channel` does not attest mutual authentication and integrity, the
    /// request carries an XML signature made with this identity provider's
    /// signing key, and `finish` requires a signed response.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::ProtocolProfile`] when `name_id` is
    /// transient, including a `NameId` without a format whose default format
    /// is transient. Returns
    /// [`SamlError::MissingMetadata`] when this identity provider publishes no
    /// SOAP `ManageNameIDService`, or the service provider's metadata has
    /// none. When the request needs a signature, returns
    /// [`SamlError::MissingKey`] when this identity provider has no signing
    /// key, and [`SamlError::Unsupported`] on a build without a crypto
    /// provider. Returns [`SamlError::Invalid`] when the `name_id` value, a qualifier, or a new
    /// value is made only of XML whitespace, when the persistent `name_id`
    /// value or a new value is longer than 256 characters, when an `entity`
    /// value or new value is not an absolute URI reference of at most 1024
    /// characters with collapsed whitespace, when an `entity` `name_id` has a
    /// qualifier, or when the NameID format is not an absolute URI reference.
    ///
    /// [`IdentifierEncryptionPolicy::EncryptIdentifiers`] requires a crypto
    /// provider even when the channel allows an unsigned request. Without
    /// one, encryption returns [`SamlError::Unsupported`]. With a provider,
    /// encryption returns [`SamlError::MissingMetadata`] if the service provider
    /// role that publishes the receiving `ManageNameIDService` has no encryption
    /// certificate. If none of its keys works, encryption returns the first
    /// key's [`SamlError::Crypto`] error.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     IdentifierEncryptionPolicy, IdentityProvider, NameId, NameIdChange, SoapChannel,
    ///     SpDescriptor,
    /// };
    ///
    /// # fn change(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     response_envelope: &str,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let current = NameId::persistent("current-value")?;
    /// let started = idp.start_name_id_management(
    ///     sp,
    ///     &current,
    ///     &NameIdChange::NewId("new-value".into()),
    ///     IdentifierEncryptionPolicy::PlaintextIdentifiers,
    ///     SoapChannel::mutually_authenticated_confidential(),
    /// )?;
    /// let envelope = started.request().envelope();
    /// # let _ = envelope;
    /// started.finish(response_envelope)?;
    /// # Ok(()) }
    /// ```
    ///
    /// SOAP cannot carry RelayState. Passing HTTP-Redirect options fails to compile.
    ///
    /// ```compile_fail,E0308
    /// use saml_rs::{IdentityProvider, NameId, NameIdChange, RelayState, SoapChannel,
    ///     SpDescriptor, StartNameIdManagement};
    ///
    /// fn start(idp: &IdentityProvider, sp: &SpDescriptor, current: &NameId,
    ///          state: RelayState, channel: SoapChannel) {
    ///     let options = StartNameIdManagement::new().relay_state(state);
    ///     let _ = idp.start_name_id_management(
    ///         sp, current, &NameIdChange::Terminate, options, channel,
    ///     );
    /// }
    /// ```
    pub fn start_name_id_management(
        &self,
        sp: &SpDescriptor,
        name_id: &NameId,
        change: &NameIdChange,
        identifier_encryption: IdentifierEncryptionPolicy,
        channel: SoapChannel,
    ) -> Result<StartedNameIdManagement, SamlError> {
        let now = self.now();
        sp.ensure_valid_at(now)?;
        name_id_management::start(
            &self.local_identity_provider(now)?,
            sp,
            name_id,
            change,
            identifier_encryption,
            channel,
        )
    }

    /// Read a service provider's SOAP `ManageNameIDRequest`.
    ///
    /// A [`NameIdManagementReceipt::Request`] is ready for the caller to
    /// apply. Answer it with [`Self::respond_name_id_management`]. A
    /// [`NameIdManagementReceipt::Refused`] already carries the SOAP response
    /// to return. The responder refuses an authenticated newer version with
    /// `VersionMismatch` and adds `RequestVersionTooHigh` for a newer major
    /// version. It also refuses a request outside the configured age window,
    /// with an `EncryptedID` or `NewEncryptedID` that cannot be decrypted,
    /// without an `ID` that is an `xs:NCName`, a `major.minor` `Version`, or a
    /// UTC `IssueInstant`,
    /// or whose identifier and change do not follow `ManageNameIDRequestType`.
    /// Only a request authenticated as `sp`'s and at this identity provider's
    /// endpoint is refused this way: any other request returns an error.
    /// Signature, version, content, and age refusals come before replay
    /// detection, so a repeated one is refused again. A decryption refusal
    /// comes after the request `ID` is stored, so a repeated one returns
    /// [`SamlError::ReplayDetected`]. A configured
    /// [`SchemaValidator`](crate::SchemaValidator) that rejects the request as
    /// received returns its error first. A response to a request without an `ID`, or
    /// whose `ID` is not an `xs:NCName`, has no `InResponseTo`.
    ///
    /// When `channel` attests mutual authentication and integrity, `sp` is
    /// the service provider the deployment authenticated on it, and the
    /// request can be unsigned. On any other channel, such as TLS that
    /// authenticates only this identity provider's server, `sp` is the
    /// service provider that the request's `Issuer` names, the request must
    /// carry an XML signature, and every response to it carries this
    /// identity provider's signature. Without mutual authentication, anyone
    /// who holds a copy of a signed request can send it again. Select
    /// [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache) and
    /// a request age window with
    /// [`SamlValidationContext::with_manage_name_id_request_age`], and keep
    /// each request `ID` with
    /// [`SamlValidationContext::with_replay_retention`] for longer than that
    /// window, so a copy is refused after its `ID` leaves the cache.
    ///
    /// A present XML signature must cover the request and verify against
    /// `sp`'s signing keys. On a channel that attests mutual authentication,
    /// a request from `sp`, at this identity provider's endpoint, whose
    /// signature does not verify is refused with `Requester` and
    /// `RequestDenied`. One that this identity provider cannot verify,
    /// because the build has no crypto provider or the provider fails to
    /// start, is refused with `Responder`.
    /// [`RefusedNameIdManagement::signature_error`](crate::RefusedNameIdManagement::signature_error)
    /// returns the cause of either. A request whose `Version` declares a
    /// later major version gets neither refusal, and neither does a request
    /// on another channel: see the errors below.
    ///
    /// `validation` selects the receiving endpoint
    /// that a present `Destination` must name when this identity provider
    /// publishes more than one. A request without `Destination` needs no
    /// selection. `validation` also applies its
    /// `ManageNameIDRequest` age policy, and stores the request `ID` for replay
    /// detection.
    ///
    /// The caller's duties after the exchange, such as which identifier to
    /// use next, are listed in `docs/conformance/name-id-management.md#after-the-exchange`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MissingMetadata`] when this identity provider
    /// publishes no SOAP `ManageNameIDService`. Returns
    /// [`SamlError::SoapChannelProtection`] for an unsigned request when
    /// `channel` does not attest mutual authentication and integrity. On such
    /// a channel, a request whose signature does not verify, or cannot be
    /// verified, returns the error that a refusal would carry in
    /// `signature_error`, and a refusal that this identity provider cannot
    /// sign returns [`SamlError::MissingKey`]. Returns another
    /// [`SamlError`] when the envelope is not a SOAP 1.1
    /// `ManageNameIDRequest` from `sp`, its `Destination` is not the receiving
    /// endpoint, or the request version is too low for a SAML 2.0 response.
    /// A request whose `Version` has a later major version and whose present
    /// signature does not verify, or cannot be verified, returns the error
    /// that a refusal would carry in `signature_error`, because a SAML 2.0
    /// response to it may report only `RequestVersionTooHigh`, and the
    /// `Version` of a request that fails verification cannot be relied on.
    /// Returns [`SamlError::RecipientEndpointNotPublished`] when `validation`
    /// names a URL this identity provider does not publish, and
    /// [`SamlError::RecipientEndpointAmbiguous`] when the request has
    /// `Destination`, several SOAP `ManageNameIDService` locations are
    /// published, and `validation` names none.
    /// A repeated request `ID` returns [`SamlError::ReplayDetected`]. Returns
    /// [`SamlError::TimeWindowInvalid`] when
    /// [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache) is
    /// selected and `validation` has no
    /// [`SamlValidationContext::with_replay_retention`]. An envelope that SOAP
    /// processing rejects returns [`SamlError::SoapEnvelope`]. Answer each
    /// error as [`SoapFault`](crate::SoapFault) describes.
    pub fn receive_name_id_management(
        &self,
        sp: &SpDescriptor,
        request_envelope: &str,
        channel: SoapChannel,
        validation: SamlValidationContext<'_>,
    ) -> Result<NameIdManagementReceipt, SamlError> {
        sp.ensure_valid_at(validation.now())?;
        name_id_management::receive(
            &self.local_identity_provider(self.now())?,
            sp,
            request_envelope,
            channel,
            validation,
        )
    }

    /// Answer a received `ManageNameIDRequest` with `ManageNameIDResponse`.
    ///
    /// Return the [`SoapResponse`] on the request's HTTP exchange. The
    /// response carries this identity provider's XML signature when the
    /// request arrived on a channel that did not attest mutual authentication
    /// and integrity.
    ///
    /// `status` is what the response reports. Pass [`Status::success`] after
    /// applying the change. After a [`NameIdChange::NewId`], send that value
    /// as the identifier's `SPProvidedID` from then on: [`Self::respond_sso`]
    /// writes it from [`NameId::with_sp_provided_id`]. For an identifier this
    /// identity provider does not recognize, pass an error status:
    /// [`Status::requester`] or [`Status::responder`], optionally with
    /// [`SubordinateStatusCode::unknown_principal`](crate::SubordinateStatusCode::unknown_principal).
    ///
    /// The caller's duties after the exchange, such as which identifier to
    /// use next, are listed in `docs/conformance/name-id-management.md#after-the-exchange`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::IssuerMismatch`] when the request was not received
    /// from `sp`. Returns [`SamlError::UnsupportedBinding`] when the request
    /// arrived over HTTP-Redirect. Returns [`SamlError::MissingKey`] when the
    /// response needs a signature and this identity provider has no signing
    /// key. Returns [`SamlError::Invalid`] when
    /// `status` has a subordinate code that is not an absolute URI, such as a
    /// relative code read from a peer's response.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     IdentityProvider, NameIdManagementReceipt, ReplayPolicy, SamlValidationContext,
    ///     SoapChannel, SpDescriptor, Status, SubordinateStatusCode,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn answer(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     request_envelope: &str,
    /// #     recognized: bool,
    /// #     apply: impl Fn(&saml_rs::NameIdChange) -> std::io::Result<()>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation =
    ///     SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache);
    /// let received = idp.receive_name_id_management(
    ///     sp,
    ///     request_envelope,
    ///     SoapChannel::mutually_authenticated_confidential(),
    ///     validation,
    /// )?;
    /// let response = match received {
    ///     NameIdManagementReceipt::Request(request) => {
    ///         let status = if !recognized {
    ///             Status::requester().with_subordinate(SubordinateStatusCode::unknown_principal())
    ///         } else if apply(request.message().change()).is_ok() {
    ///             Status::success()
    ///         } else {
    ///             Status::responder()
    ///         };
    ///         idp.respond_name_id_management(sp, &request, &status)?
    ///     }
    ///     NameIdManagementReceipt::Refused(refused) => refused.response().clone(),
    /// };
    /// let envelope = response.envelope();
    /// # let _ = envelope;
    /// # Ok(()) }
    /// ```
    pub fn respond_name_id_management(
        &self,
        sp: &SpDescriptor,
        request: &Received<ManageNameIdRequest>,
        status: &Status,
    ) -> Result<SoapResponse, SamlError> {
        let now = self.now();
        sp.ensure_valid_at(now)?;
        name_id_management::respond(&self.local_identity_provider(now)?, sp, request, status)
    }

    fn local_identity_provider(
        &self,
        issued_at: SystemTime,
    ) -> Result<LocalIdentityProvider<'_>, SamlError> {
        let idp = self.engine();
        Ok(LocalIdentityProvider {
            entity_id: idp
                .metadata
                .as_metadata()
                .entity_id()
                .ok_or_else(|| SamlError::MissingMetadata("entityID".into()))?,
            metadata: idp.metadata.as_metadata(),
            setting: &idp.setting,
            issued_at,
        })
    }
}
