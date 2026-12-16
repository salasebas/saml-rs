use crate::browser::{Inbound, LogoutBinding, Outbound, PendingLogoutRequest, Started};
use crate::config::{IdpDescriptor, NameIdFormat, SpDescriptor};
use crate::constants::Binding;
use crate::entity::{idp_issuance_window, issue_instant_at, EntitySetting};
use crate::error::TimeWindowField;
use crate::flow::{MessageAuthentication, Peer};
use crate::logout::{
    create_logout_request_for_subject_inner, create_logout_response_inner, decrypt_encrypted_id,
    has_async_slo_marker, parse_logout_request_at, parse_logout_response_at,
    refuse_failed_signature, CreatedLogoutRequest, LogoutFlowValidation, LogoutRequestContent,
    LogoutRequestInput, LogoutRequestSubject, LogoutRequestValidation, LogoutResponseInput,
};
use crate::metadata::{EndpointDirection, Metadata, RoleLocation};
use crate::model::{
    choose_peer_endpoint, IdpLogoutAction, LogoutCompleted, LogoutRequest, LogoutResponse,
    LogoutSubject, MessageId, PeerEndpointTransport, Received, RefusedLogoutRequest, RelayState,
    ReplayKey, SamlInstant, SamlValidationContext, SessionIndex, Status,
};
use crate::xml::fields;
use crate::xml::protocol_element::parse_saml_with_limits;
use crate::xml::OutboundNameIdQualifiers;
use std::time::SystemTime;

use super::peer::{ensure_entity_id, ensure_relay_state, relay_state_from_input};
use super::{IdentityProvider, RespondSlo, SamlError, ServiceProvider, StartSlo};

impl ServiceProvider {
    /// Start SP-initiated Single Logout.
    ///
    /// One call starts the exchange with one identity provider. To end sessions
    /// that several identity providers established, call it once for each
    /// provider with the subject from that provider's session.
    ///
    /// The subject `NameId` is sent as the identity provider issued it, without
    /// the length and `entity` checks the identity provider applies. A value or
    /// qualifier made only of XML whitespace is refused.
    /// [`SsoSession::logout_subject`](crate::SsoSession::logout_subject) gives
    /// no subject for such a value, and keeps such a qualifier for matching
    /// the identity provider's request.
    ///
    /// A browser request goes to the identity provider's first
    /// `SingleLogoutService` for the binding with an `https` `Location`, or to
    /// the first one when none is `https`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when relay state is invalid, IdP metadata cannot
    /// be parsed, a compatible logout endpoint or signing key is missing, the
    /// selected binding is unsupported, the subject's NameID format is not an
    /// absolute URI reference, or logout request creation fails.
    /// Returns [`SamlError::Invalid`] when [`StartSlo::reason`] holds a
    /// timeout reason reserved for the session authority, or when the
    /// subject `NameId` value, `NameQualifier`, `SPNameQualifier`, or
    /// `SPProvidedID` is empty or made only of XML whitespace.
    /// The participant must supply a `SessionIndex`. When no browser endpoint
    /// for the binding is `https` and [`StartSlo::require_https`] is
    /// selected, the first endpoint decides the error:
    /// [`SamlError::ProtocolProfile`] for a URL that is not `https`,
    /// [`SamlError::Invalid`] for a value that is not a URL.
    /// [`StartSlo::identifier_encryption`] returns
    /// [`SamlError::MissingMetadata`] when the peer role that publishes the
    /// receiving `SingleLogoutService` has no encryption certificate.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{IdpDescriptor, LogoutSubject, ServiceProvider, StartSlo};
    ///
    /// # fn logout(
    /// #     sp: &ServiceProvider,
    /// #     idp: &IdpDescriptor,
    /// #     subject: LogoutSubject,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let started = sp.start_slo(idp, subject, StartSlo::post())?;
    /// let form = started.outbound.post_form()?;
    /// let snapshot = started.pending.snapshot();
    /// # let _ = (form, snapshot);
    /// # Ok(()) }
    /// ```
    #[expect(
        clippy::needless_pass_by_value,
        reason = "This public operation takes ownership of the logout subject"
    )]
    pub fn start_slo(
        &self,
        idp: &IdpDescriptor,
        subject: LogoutSubject,
        options: StartSlo,
    ) -> Result<Started<LogoutRequest>, SamlError> {
        let now = self.now();
        let peer = Peer::from_idp(idp, now)?;
        start_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            &subject,
            options,
            StartSloRole::SessionParticipant {
                asynchronous: false,
            },
        )
    }

    /// Start SP-initiated Asynchronous Single Logout over a browser binding.
    ///
    /// Use this with an IdP endpoint known to support the OASIS Asynchronous
    /// Single Logout extension. The IdP presents the logout result to the user.
    /// Send the returned message without storing pending state for
    /// [`Self::finish_slo`].
    ///
    /// # Errors
    ///
    /// Applies the request and peer checks of [`Self::start_slo`].
    /// Returns [`SamlError::UnsupportedBinding`] for SOAP.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "This public operation takes the subject and options by value, as start_slo does"
    )]
    pub fn start_async_slo(
        &self,
        idp: &IdpDescriptor,
        subject: LogoutSubject,
        options: StartSlo,
    ) -> Result<Outbound<LogoutRequest>, SamlError> {
        match options.binding {
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => {}
            LogoutBinding::Soap => {
                return Err(SamlError::UnsupportedBinding {
                    binding: options.binding.into(),
                });
            }
        }
        let now = self.now();
        let peer = Peer::from_idp(idp, now)?;
        let created = issue_logout_request(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            &subject,
            &options,
            StartSloRole::SessionParticipant { asynchronous: true },
        )?;
        Outbound::<LogoutRequest>::from_context(created.context)
    }

    /// Receive an IdP LogoutRequest.
    ///
    /// Without `NotOnOrAfter`, no age limit applies by default. Use
    /// [`SamlValidationContext::with_logout_request_fallback_max_age`] to check
    /// `IssueInstant` before replay storage and decryption.
    ///
    /// Browser requests require a verified signature. SOAP also accepts an
    /// unsigned request over a mutually authenticated, integrity-protected
    /// channel, and verifies a present signature as
    /// [`Inbound::soap`](crate::Inbound::soap) describes.
    ///
    /// A request must carry exactly one `<BaseID>`, `<NameID>`, or
    /// `<EncryptedID>` as a direct child in the SAML assertion namespace.
    /// An authenticated request with any other count is refused, as the
    /// errors below describe. A direct `<NameID>` in another namespace returns
    /// an error instead.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the inbound message or relay state is invalid,
    /// the binding is unsupported for logout, IdP metadata cannot be parsed,
    /// XML parsing or signature/trust validation fails, `NotOnOrAfter` cannot
    /// be represented as a time on this platform, the destination does not match the
    /// receiving `SingleLogoutService` location, the receiving URL is
    /// unpublished, a `Destination` is compared while multiple local endpoints
    /// have no explicit receiving URL, or replay validation detects a duplicate
    /// or unusable expiration.
    /// Returns [`SamlError::LogoutRequestRefused`] for an authenticated request
    /// of a newer version, without an `ID` that is an `xs:NCName`, a
    /// `major.minor` `Version`, or a UTC `IssueInstant`, with a `NotOnOrAfter` that is not a UTC `xs:dateTime`,
    /// without exactly one principal identifier, with a `SessionIndex` that
    /// is empty or has only XML whitespace, received at or after its
    /// `NotOnOrAfter` with the clock-skew allowance, or, with a decryption
    /// key configured, with an `<EncryptedID>` that does not hold one
    /// `<EncryptedData>` followed only by `<EncryptedKey>`, as
    /// [`LogoutRequestRefusalReason`](crate::LogoutRequestRefusalReason)
    /// describes. The same applies over SOAP to a request whose present
    /// signature does not verify, when the [`SoapChannel`](crate::SoapChannel)
    /// attests mutual authentication and integrity, the request names the
    /// peer as its issuer, any `Destination` names this endpoint, and its
    /// `Version` declares major version 2 or no `major.minor` version;
    /// anywhere else, a failed signature returns the error. Send its refusal with
    /// [`Self::respond_slo_refusal`]. A
    /// version below 2.0 returns [`SamlError::ProtocolProfile`], and so does a
    /// request without such an `ID` over HTTP-Redirect, HTTP-POST, or
    /// HTTP-POST-SimpleSign. An authenticated request whose `Issuer` is
    /// missing, repeated, or names another entity returns
    /// [`SamlError::IssuerMismatch`] or [`SamlError::ProtocolProfile`], not a
    /// refusal. A request that, as received, has a child or attribute
    /// outside its namespace, such as a direct `Issuer`, `Signature`,
    /// `NameID`, or `SessionIndex`, or a prefixed `ID`, `Version`,
    /// `IssueInstant`, `Destination`, `NotOnOrAfter`, or `NameID` `Format`,
    /// returns [`SamlError::ProtocolProfile`], and one that a configured
    /// [`SchemaValidator`](crate::SchemaValidator) rejects as received returns
    /// [`SamlError::Invalid`]. Neither is a refusal, whatever the signature.
    /// A SOAP envelope that SOAP processing rejects returns
    /// [`SamlError::SoapEnvelope`]. Over SOAP, answer each error as
    /// [`SoapFault`](crate::SoapFault) describes.
    ///
    /// A decrypted `<NameID>` is available through [`LogoutRequest::name_id`].
    /// Without a decryption key, or if no configured key decrypts the
    /// `<EncryptedID>` to one `<NameID>` whose value has a character other
    /// than XML whitespace and that passes the protocol checks, the XML
    /// limits, and your `SchemaValidator`, the request has no `NameID`. A
    /// decrypted `<BaseID>` or `<Assertion>` gives none either. Answer such
    /// a request with [`Self::respond_slo`] and the status you give a
    /// request whose `NameID` names no session, so that the sender cannot
    /// tell whether a plaintext it cannot read is well-formed. When every
    /// peer encrypts with AES-GCM,
    /// [`CbcDecryptionPolicy::Reject`](crate::CbcDecryptionPolicy::Reject)
    /// refuses CBC ciphertext before it is decrypted. A request that exceeds
    /// [`XmlEncryptionPolicy::max_decryption_work`](crate::XmlEncryptionPolicy::max_decryption_work)
    /// or an XML limit before decryption returns [`SamlError::LimitExceeded`],
    /// and a key that fails to load returns its error.
    pub fn receive_slo(
        &self,
        idp: &IdpDescriptor,
        input: Inbound<LogoutRequest>,
        validation: SamlValidationContext<'_>,
    ) -> Result<Received<LogoutRequest>, SamlError> {
        let peer = Peer::from_idp(idp, validation.now())?;
        receive_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            input,
            validation,
            SloReceiveMode::Standard,
        )
        .map(|(request, _)| request)
    }

    /// Respond to a received IdP LogoutRequest.
    ///
    /// Return a SOAP response on the request's HTTP exchange. For a browser
    /// request, choose a browser binding supported by the peer.
    /// The response carries the exact RelayState received with the request.
    /// `status` is what the response reports. Pass [`Status::success`] after
    /// invalidating the sessions the request names that this identity
    /// provider's assertions established. Otherwise, pass an error status,
    /// such as [`Status::responder`].
    /// Use [`RespondSlo::status_message`] to include a diagnostic.
    ///
    /// A browser response goes to the first of the identity provider's
    /// `SingleLogoutService` endpoints for the binding whose
    /// `ResponseLocation`, or `Location` when it has none, is `https`, or to
    /// the first one when none is `https`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the `LogoutRequest` issuer does not match the
    /// IdP descriptor, IdP metadata cannot be parsed, relay state is invalid,
    /// a compatible logout endpoint or signing key is missing, the selected
    /// binding is unsupported, or logout response creation fails.
    /// Returns [`SamlError::UnsupportedBinding`] when the selected response
    /// binding crosses between SOAP and browser delivery.
    /// Returns [`SamlError::Invalid`] when the status message has only XML
    /// whitespace. When no browser endpoint for the binding is `https` and
    /// [`RespondSlo::require_https`] is selected, the first endpoint decides
    /// the error: [`SamlError::ProtocolProfile`] for a URL that is not
    /// `https`, [`SamlError::Invalid`] for a value that is not a URL.
    pub fn respond_slo(
        &self,
        idp: &IdpDescriptor,
        request: &Received<LogoutRequest>,
        status: &Status,
        options: RespondSlo,
    ) -> Result<Outbound<LogoutResponse>, SamlError> {
        let now = self.now();
        let peer = Peer::from_idp(idp, now)?;
        respond_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            LogoutResponseTo::Request { request, status },
            options,
        )
    }

    /// Answer an authenticated IdP LogoutRequest that [`Self::receive_slo`]
    /// refused.
    ///
    /// The response uses the built-in XML and the request's RelayState. It
    /// carries [`RefusedLogoutRequest::status`]: `VersionMismatch`, with
    /// `RequestVersionTooHigh` for a newer major version, `Requester` with
    /// `RequestDenied` for an expired request or a SOAP request whose
    /// signature did not verify, or `Requester` for a malformed request. A
    /// response to a request without an `ID` that is an `xs:NCName` has no
    /// `InResponseTo`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the issuer does not match the descriptor, the
    /// response cannot use the selected binding or endpoint, or signing fails.
    pub fn respond_slo_refusal(
        &self,
        idp: &IdpDescriptor,
        refusal: &RefusedLogoutRequest,
        options: RespondSlo,
    ) -> Result<Outbound<LogoutResponse>, SamlError> {
        let now = self.now();
        let peer = Peer::from_idp(idp, now)?;
        respond_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            LogoutResponseTo::Refusal(refusal),
            options,
        )
    }

    /// Finish SP-initiated Single Logout using stored pending LogoutRequest state.
    ///
    /// A request sent over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign
    /// accepts a response over any of those bindings that the local metadata
    /// publishes. A SOAP request accepts only its SOAP response.
    ///
    /// A present `Destination` on a browser response must name the local
    /// `SingleLogoutService` that received it. A SOAP response arrives on the
    /// exchange that sent the request, so its `Destination` is not compared,
    /// whatever URI it holds, and it needs no local SOAP endpoint.
    /// [`LogoutResponse::destination`] returns only an absolute HTTP(S) URL.
    ///
    /// The pending request is borrowed, so this method does not make it single
    /// use. With [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache),
    /// the `ID` of a `Success` response is stored for
    /// [`SamlValidationContext::with_replay_retention`], and a repeated `ID`
    /// returns [`SamlError::ReplayDetected`]. A response with another status is
    /// not stored. [`ReplayPolicy::NoCache`](crate::ReplayPolicy::NoCache)
    /// skips only that storage. It is enough when your store hands out each
    /// pending request once, for example by removing it before this call, and
    /// for a SOAP response, which arrives on the exchange that sent the request.
    /// Supply a cache when the same pending state can come back, as from a
    /// client-side session.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the response does not match the pending
    /// request, including issuer, relay state, destination, or
    /// `InResponseTo` mismatches; [`SamlError::UnsupportedBinding`] for a SOAP
    /// response to a front-channel request or a front-channel response to a
    /// SOAP request; when IdP metadata cannot be parsed; when XML,
    /// signature, trust, status, or time validation fails; when the receiving
    /// URL is unpublished or multiple local endpoints have no explicit
    /// receiving URL; or when replay validation fails for a `Success`
    /// response: [`SamlError::ReplayDetected`] for a stored `ID`, and
    /// [`SamlError::TimeWindowInvalid`] when the context has no positive replay
    /// retention. Browser responses require a verified signature, and a SOAP
    /// response is authenticated as [`Inbound::soap`](crate::Inbound::soap)
    /// describes.
    /// A status other than `Success` returns [`SamlError::StatusNotSuccess`]
    /// after authentication and the issuer, correlation, and recipient checks.
    /// The error carries the peer's operator diagnostic when present.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     FormField, IdpDescriptor, Inbound, PendingLogoutRequest, ReplayPolicy,
    ///     SamlValidationContext, ServiceProvider,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn finish(
    /// #     sp: &ServiceProvider,
    /// #     idp: &IdpDescriptor,
    /// #     pending: &PendingLogoutRequest,
    /// #     fields: Vec<FormField>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::NoCache,
    /// );
    /// let completed = sp.finish_slo(
    ///     idp,
    ///     pending,
    ///     Inbound::post(fields),
    ///     validation,
    /// )?;
    ///
    /// let peer = completed.peer_entity_id().as_str();
    /// # let _ = peer;
    /// # Ok(()) }
    /// ```
    pub fn finish_slo(
        &self,
        idp: &IdpDescriptor,
        pending: &PendingLogoutRequest,
        input: Inbound<LogoutResponse>,
        validation: SamlValidationContext<'_>,
    ) -> Result<LogoutCompleted, SamlError> {
        let peer = Peer::from_idp(idp, validation.now())?;
        finish_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            pending,
            input,
            validation,
        )
    }
}

impl IdentityProvider {
    /// Start Session Authority Single Logout.
    ///
    /// The generated `LogoutRequest` always carries a UTC `NotOnOrAfter`
    /// derived from the configured [`crate::IdpConfig::issuance_lifetime`] and
    /// the same captured `IssueInstant`. That attribute cannot be omitted.
    /// The authority signs the request and may omit `SessionIndex`.
    ///
    /// A subject `NameId` without a format is sent with the first configured
    /// NameID format, the one [`Self::respond_sso`] writes for that `NameId`.
    /// With no configured format, `Format` is omitted, as in the assertion.
    ///
    /// `NameQualifier`, `SPNameQualifier`, and `SPProvidedID` on the subject
    /// `NameId` are sent as given. Use the identifier from the issued
    /// assertion, including any of those attributes that [`Self::respond_sso`]
    /// wrote.
    ///
    /// A browser request goes to the service provider's first
    /// `SingleLogoutService` for the binding with an `https` `Location`, or to
    /// the first one when none is `https`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when relay state is invalid, SP metadata cannot be
    /// parsed, a compatible logout endpoint or signing key is missing, the
    /// selected binding is unsupported, the NameID format sent for the subject
    /// is not an absolute URI reference, logout request creation fails, or the
    /// configured issuance lifetime cannot be added to the current issue
    /// instant.
    /// Returns [`SamlError::Invalid`] when the `NameId` value or a qualifier is
    /// made only of XML whitespace, or when, with the format sent, a persistent
    /// or transient value is longer than 256 characters, or an `entity` value
    /// is not an absolute URI reference of at most 1024 characters with
    /// collapsed whitespace or has a qualifier.
    /// When no browser endpoint for the binding is `https` and
    /// [`StartSlo::require_https`] is selected, the first endpoint decides the
    /// error: [`SamlError::ProtocolProfile`] for a URL that is not `https`,
    /// [`SamlError::Invalid`] for a value that is not a URL.
    /// [`StartSlo::identifier_encryption`] returns
    /// [`SamlError::MissingMetadata`] when the peer role that publishes the
    /// receiving `SingleLogoutService` has no encryption certificate.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{IdentityProvider, LogoutSubject, SpDescriptor, StartSlo};
    ///
    /// # fn logout(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     subject: LogoutSubject,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let started = idp.start_slo(sp, subject, StartSlo::post())?;
    /// let form = started.outbound.post_form()?;
    /// let snapshot = started.pending.snapshot();
    /// # let _ = (form, snapshot);
    /// # Ok(()) }
    /// ```
    #[expect(
        clippy::needless_pass_by_value,
        reason = "This public operation takes ownership of the logout subject"
    )]
    pub fn start_slo(
        &self,
        sp: &SpDescriptor,
        subject: LogoutSubject,
        options: StartSlo,
    ) -> Result<Started<LogoutRequest>, SamlError> {
        let now = self.now();
        let peer = Peer::from_sp(sp, now)?;
        start_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            &subject,
            options,
            StartSloRole::SessionAuthority {
                issuance_lifetime: self.issuance_lifetime(),
            },
        )
    }

    /// Receive an SP LogoutRequest.
    ///
    /// Without `NotOnOrAfter`, no age limit applies by default. Use
    /// [`SamlValidationContext::with_logout_request_fallback_max_age`] to check
    /// `IssueInstant` before replay storage and decryption.
    ///
    /// Browser requests require a verified signature. SOAP also accepts an
    /// unsigned request over a mutually authenticated, integrity-protected
    /// channel, and verifies a present signature as
    /// [`Inbound::soap`](crate::Inbound::soap) describes.
    /// To support browser requests with the Asynchronous Single Logout
    /// extension, use [`Self::receive_slo_with_async`].
    ///
    /// The identifier requirement is the same as for [`ServiceProvider::receive_slo`].
    ///
    /// Before [`Self::respond_slo`], the application propagates the logout to
    /// the other service providers with [`Self::start_slo`]. A request received over
    /// SOAP has no browser, so propagate it with [`StartSlo::soap`]. After a
    /// browser request, choose a binding each service provider supports.
    /// Browser propagation spans several HTTP requests: keep the returned
    /// value as [`IdentityProvider::receive_sso`](crate::IdentityProvider::receive_sso)
    /// describes for a request that waits for a login.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the inbound message or relay state is invalid,
    /// the binding is unsupported for logout, SP metadata cannot be parsed, XML
    /// parsing or signature/trust validation fails, `NotOnOrAfter` cannot be
    /// represented as a time on this platform, the destination does not match the
    /// receiving `SingleLogoutService` location, the receiving URL is
    /// unpublished, a `Destination` is compared while multiple local
    /// endpoints have no explicit receiving URL, or replay validation detects
    /// a duplicate or unusable expiration. The identity provider processes an
    /// `<EncryptedID>` as described in [`ServiceProvider::receive_slo`].
    /// Returns [`SamlError::LogoutRequestRefused`] for an authenticated request
    /// of a newer version, without an `ID` that is an `xs:NCName`, a
    /// `major.minor` `Version`, or a UTC `IssueInstant`, with a `NotOnOrAfter` that is not a UTC `xs:dateTime`,
    /// without exactly one principal identifier, with a `SessionIndex` that
    /// is empty or has only XML whitespace, received at or after its
    /// `NotOnOrAfter` with the clock-skew allowance, or, with a decryption
    /// key configured, with an `<EncryptedID>` that does not hold one
    /// `<EncryptedData>` followed only by `<EncryptedKey>`, as
    /// [`LogoutRequestRefusalReason`](crate::LogoutRequestRefusalReason)
    /// describes. The same applies over SOAP to a request whose present
    /// signature does not verify, when the [`SoapChannel`](crate::SoapChannel)
    /// attests mutual authentication and integrity, the request names the
    /// peer as its issuer, any `Destination` names this endpoint, and its
    /// `Version` declares major version 2 or no `major.minor` version;
    /// anywhere else, a failed signature returns the error. Send its refusal with
    /// [`Self::respond_slo_refusal`]. A
    /// version below 2.0 returns [`SamlError::ProtocolProfile`], and so does a
    /// request without such an `ID` over HTTP-Redirect, HTTP-POST, or
    /// HTTP-POST-SimpleSign. An authenticated request whose `Issuer` is
    /// missing, repeated, or names another entity returns
    /// [`SamlError::IssuerMismatch`] or [`SamlError::ProtocolProfile`], not a
    /// refusal. A request that, as received, has a child or attribute
    /// outside its namespace, such as a direct `Issuer`, `Signature`,
    /// `NameID`, or `SessionIndex`, or a prefixed `ID`, `Version`,
    /// `IssueInstant`, `Destination`, `NotOnOrAfter`, or `NameID` `Format`,
    /// returns [`SamlError::ProtocolProfile`], and one that a configured
    /// [`SchemaValidator`](crate::SchemaValidator) rejects as received returns
    /// [`SamlError::Invalid`]. Neither is a refusal, whatever the signature.
    /// A SOAP envelope that SOAP processing rejects returns
    /// [`SamlError::SoapEnvelope`]. Over SOAP, answer each error as
    /// [`SoapFault`](crate::SoapFault) describes.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     FormField, IdentityProvider, Inbound, ReplayPolicy, RespondSlo, SamlValidationContext,
    ///     SpDescriptor, Status,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     fields: Vec<FormField>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::NoCache,
    /// );
    /// let input = Inbound::post(fields);
    /// let request = idp.receive_slo(sp, input, validation)?;
    /// let response = idp.respond_slo(sp, &request, &Status::success(), RespondSlo::post())?;
    ///
    /// let form = response.post_form()?;
    /// # let _ = form;
    /// # Ok(()) }
    /// ```
    pub fn receive_slo(
        &self,
        sp: &SpDescriptor,
        input: Inbound<LogoutRequest>,
        validation: SamlValidationContext<'_>,
    ) -> Result<Received<LogoutRequest>, SamlError> {
        let peer = Peer::from_sp(sp, validation.now())?;
        receive_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            input,
            validation,
            SloReceiveMode::Standard,
        )
        .map(|(request, _)| request)
    }

    /// Receive an SP LogoutRequest with support for Asynchronous Single Logout
    /// on HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign.
    ///
    /// For [`IdpLogoutAction::CompleteLocally`], use the request's issuer,
    /// `NameID`, and session indexes to find the relevant sessions. End those
    /// sessions and present the outcome at the IdP, including on failure.
    /// Session lookup, termination, and propagation to other SPs belong to
    /// the application.
    ///
    /// For [`IdpLogoutAction::Respond`], process the request and pass it to
    /// [`Self::respond_slo`] with the outcome.
    ///
    /// # Errors
    ///
    /// Applies the same validation as [`Self::receive_slo`]. A request with the
    /// asynchronous marker that [`Self::receive_slo`] would refuse returns
    /// [`SamlError::ProtocolProfile`] for local error feedback, because no
    /// `LogoutResponse` goes to the initiator. An expired one returns
    /// [`SamlError::TimeWindowInvalid`] for the same reason. An ordinary request still
    /// returns the refusal to send.
    pub fn receive_slo_with_async(
        &self,
        sp: &SpDescriptor,
        input: Inbound<LogoutRequest>,
        validation: SamlValidationContext<'_>,
    ) -> Result<IdpLogoutAction, SamlError> {
        let peer = Peer::from_sp(sp, validation.now())?;
        let (request, asynchronous) = receive_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            input,
            validation,
            SloReceiveMode::RecognizeAsynchronous,
        )?;
        Ok(if asynchronous {
            IdpLogoutAction::CompleteLocally(request.into_message())
        } else {
            IdpLogoutAction::Respond(request)
        })
    }

    /// Respond to a received SP LogoutRequest.
    ///
    /// Return a SOAP response on the request's HTTP exchange. For a browser
    /// request, choose a browser binding supported by the peer.
    /// The response carries the exact RelayState received with the request.
    /// `status` is what the response reports. Pass [`Status::success`] after
    /// ending this identity provider's own session with the principal. When
    /// another session participant did not confirm its logout, add
    /// [`SubordinateStatusCode::partial_logout`](crate::SubordinateStatusCode::partial_logout)
    /// with [`Status::with_subordinate`]. Pass an error status, such as
    /// [`Status::responder`], when the session could not be ended.
    /// Use [`RespondSlo::status_message`] to include a diagnostic.
    ///
    /// A browser response goes to the first of the service provider's
    /// `SingleLogoutService` endpoints for the binding whose
    /// `ResponseLocation`, or `Location` when it has none, is `https`, or to
    /// the first one when none is `https`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the `LogoutRequest` issuer does not match the
    /// SP descriptor, SP metadata cannot be parsed, relay state is invalid, a
    /// compatible logout endpoint or signing key is missing, the selected
    /// binding is unsupported, or logout response creation fails.
    /// Returns [`SamlError::UnsupportedBinding`] when the selected response
    /// binding crosses between SOAP and browser delivery.
    /// Returns [`SamlError::Invalid`] when the status message has only XML
    /// whitespace. When no browser endpoint for the binding is `https` and
    /// [`RespondSlo::require_https`] is selected, the first endpoint decides
    /// the error: [`SamlError::ProtocolProfile`] for a URL that is not
    /// `https`, [`SamlError::Invalid`] for a value that is not a URL.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{IdentityProvider, LogoutRequest, Received, RespondSlo, SpDescriptor, Status};
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     request: &Received<LogoutRequest>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let response = idp.respond_slo(sp, request, &Status::success(), RespondSlo::post())?;
    /// let form = response.post_form()?;
    /// # let _ = form;
    /// # Ok(()) }
    /// ```
    pub fn respond_slo(
        &self,
        sp: &SpDescriptor,
        request: &Received<LogoutRequest>,
        status: &Status,
        options: RespondSlo,
    ) -> Result<Outbound<LogoutResponse>, SamlError> {
        let now = self.now();
        let peer = Peer::from_sp(sp, now)?;
        respond_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            LogoutResponseTo::Request { request, status },
            options,
        )
    }

    /// Answer an authenticated SP LogoutRequest that [`Self::receive_slo`]
    /// refused.
    ///
    /// The response uses the built-in XML and the request's RelayState. Its
    /// status codes are the same as for [`ServiceProvider::respond_slo_refusal`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the issuer does not match the descriptor, the
    /// response cannot use the selected binding or endpoint, or signing fails.
    pub fn respond_slo_refusal(
        &self,
        sp: &SpDescriptor,
        refusal: &RefusedLogoutRequest,
        options: RespondSlo,
    ) -> Result<Outbound<LogoutResponse>, SamlError> {
        let now = self.now();
        let peer = Peer::from_sp(sp, now)?;
        respond_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            now,
            LogoutResponseTo::Refusal(refusal),
            options,
        )
    }

    /// Finish IdP-initiated Single Logout using stored pending LogoutRequest state.
    ///
    /// A request sent over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign
    /// accepts a response over any of those bindings that the local metadata
    /// publishes. A SOAP request accepts only its SOAP response.
    ///
    /// A present `Destination` on a browser response must name the local
    /// `SingleLogoutService` that received it. A SOAP response arrives on the
    /// exchange that sent the request, so its `Destination` is not compared,
    /// whatever URI it holds, and it needs no local SOAP endpoint.
    /// [`LogoutResponse::destination`] returns only an absolute HTTP(S) URL.
    ///
    /// The pending request is borrowed, so this method does not make it single
    /// use. With [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache),
    /// the `ID` of a `Success` response is stored for
    /// [`SamlValidationContext::with_replay_retention`], and a repeated `ID`
    /// returns [`SamlError::ReplayDetected`]. A response with another status is
    /// not stored. [`ReplayPolicy::NoCache`](crate::ReplayPolicy::NoCache)
    /// skips only that storage. It is enough when your store hands out each
    /// pending request once, for example by removing it before this call, and
    /// for a SOAP response, which arrives on the exchange that sent the request.
    /// Supply a cache when the same pending state can come back, as from a
    /// client-side session.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the response does not match the pending
    /// request, including issuer, relay state, destination, or
    /// `InResponseTo` mismatches; [`SamlError::UnsupportedBinding`] for a SOAP
    /// response to a front-channel request or a front-channel response to a
    /// SOAP request; when SP metadata cannot be parsed; when XML,
    /// signature, trust, status, or time validation fails; when the receiving
    /// URL is unpublished or multiple local endpoints have no explicit
    /// receiving URL; or when replay validation fails for a `Success`
    /// response: [`SamlError::ReplayDetected`] for a stored `ID`, and
    /// [`SamlError::TimeWindowInvalid`] when the context has no positive replay
    /// retention. Browser responses require a verified signature, and a SOAP
    /// response is authenticated as [`Inbound::soap`](crate::Inbound::soap)
    /// describes.
    /// A status other than `Success` returns [`SamlError::StatusNotSuccess`]
    /// after authentication and the issuer, correlation, and recipient checks.
    /// The error carries the peer's operator diagnostic when present.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     FormField, IdentityProvider, Inbound, PendingLogoutRequest, ReplayPolicy,
    ///     SamlValidationContext, SpDescriptor,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn finish(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     pending: &PendingLogoutRequest,
    /// #     fields: Vec<FormField>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::NoCache,
    /// );
    /// let completed = idp.finish_slo(
    ///     sp,
    ///     pending,
    ///     Inbound::post(fields),
    ///     validation,
    /// )?;
    ///
    /// let peer = completed.peer_entity_id().as_str();
    /// # let _ = peer;
    /// # Ok(()) }
    /// ```
    pub fn finish_slo(
        &self,
        sp: &SpDescriptor,
        pending: &PendingLogoutRequest,
        input: Inbound<LogoutResponse>,
        validation: SamlValidationContext<'_>,
    ) -> Result<LogoutCompleted, SamlError> {
        let peer = Peer::from_sp(sp, validation.now())?;
        finish_slo_impl(
            &self.engine().setting,
            self.engine().metadata.as_metadata(),
            peer,
            pending,
            input,
            validation,
        )
    }
}

#[derive(Debug, Clone, Copy)]
enum StartSloRole {
    SessionParticipant { asynchronous: bool },
    SessionAuthority { issuance_lifetime: time::Duration },
}

fn start_slo_impl(
    local_setting: &EntitySetting,
    local_metadata: &Metadata,
    peer: Peer<'_>,
    now: SystemTime,
    subject: &LogoutSubject,
    options: StartSlo,
    role: StartSloRole,
) -> Result<Started<LogoutRequest>, SamlError> {
    let created = issue_logout_request(
        local_setting,
        local_metadata,
        peer,
        now,
        subject,
        &options,
        role,
    )?;
    let outbound = Outbound::<LogoutRequest>::from_context(created.context)?;
    let pending = PendingLogoutRequest::new(
        outbound.id().clone(),
        options.relay_state,
        peer.entity_id.clone(),
        options.binding,
        created
            .not_on_or_after
            .map(SamlInstant::try_new)
            .transpose()?,
    );
    Ok(Started { pending, outbound })
}

fn issue_logout_request(
    local_setting: &EntitySetting,
    local_metadata: &Metadata,
    peer: Peer<'_>,
    now: SystemTime,
    subject: &LogoutSubject,
    options: &StartSlo,
    role: StartSloRole,
) -> Result<CreatedLogoutRequest, SamlError> {
    if let Some(relay_state) = &options.relay_state {
        relay_state.ensure_sendable()?;
    }
    let receiver = peer_logout_endpoint(
        peer.metadata,
        options.binding,
        EndpointDirection::Request,
        options.transport(),
    )?;
    let (issue_instant, not_on_or_after, request_validation) = match role {
        StartSloRole::SessionParticipant { .. } => (
            issue_instant_at(now)?,
            None,
            LogoutRequestValidation::SessionParticipant,
        ),
        StartSloRole::SessionAuthority { issuance_lifetime } => {
            let window = idp_issuance_window(now, issuance_lifetime)?;
            (
                window.issue_instant,
                Some(window.expiration),
                LogoutRequestValidation::SessionAuthority,
            )
        }
    };
    let name_id = subject.name_id();
    let name_id_format = name_id.format().map(NameIdFormat::as_uri);
    let name_id_format = match role {
        StartSloRole::SessionParticipant { .. } => name_id_format,
        StartSloRole::SessionAuthority { .. } => {
            name_id_format.or_else(|| local_setting.default_name_id_format())
        }
    };
    let request_subject = LogoutRequestSubject {
        name_id: name_id.value(),
        qualifiers: OutboundNameIdQualifiers::from(name_id),
        session_indexes: subject
            .session_indexes()
            .iter()
            .map(SessionIndex::as_str)
            .collect(),
    };
    create_logout_request_for_subject_inner(&LogoutRequestInput {
        init_setting: local_setting,
        init_meta: local_metadata,
        target_meta: peer.metadata,
        target_role: receiver.role,
        binding: Binding::from(options.binding),
        destination: &receiver.location,
        subject: &request_subject,
        relay_state: options.relay_state.as_ref().map(RelayState::as_str),
        name_id_format,
        issue_instant: &issue_instant,
        not_on_or_after: not_on_or_after.as_deref(),
        reason: options.reason.as_deref(),
        asynchronous: matches!(
            role,
            StartSloRole::SessionParticipant { asynchronous: true }
        ),
        validation: request_validation,
        name_id_encryption: options.identifier_encryption,
    })
}

#[derive(Clone, Copy)]
enum SloReceiveMode {
    Standard,
    RecognizeAsynchronous,
}

fn receive_slo_impl(
    local_setting: &EntitySetting,
    local_metadata: &Metadata,
    peer: Peer<'_>,
    input: Inbound<LogoutRequest>,
    mut validation: SamlValidationContext<'_>,
    mode: SloReceiveMode,
) -> Result<(Received<LogoutRequest>, bool), SamlError> {
    let relay_state = relay_state_from_input(&input)?;
    let binding = LogoutBinding::try_from(input.binding())?;
    let (expected_recipient, unresolved_recipient) = match binding {
        LogoutBinding::Soap => {
            let locations =
                local_logout_locations(local_metadata, binding, EndpointDirection::Request)?;
            match validation.resolve_recipient_endpoint(&locations) {
                Ok(recipient) => (Some(recipient), None),
                Err(SamlError::RecipientEndpointAmbiguous) => {
                    (None, Some(SamlError::RecipientEndpointAmbiguous))
                }
                Err(error) => return Err(error),
            }
        }
        LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => (
            Some(logout_recipient_endpoint(
                local_metadata,
                binding,
                EndpointDirection::Request,
                &validation,
            )?),
            None,
        ),
    };
    let attested_soap_envelope = input.attested_soap_envelope().map(str::to_owned);
    let (receipt, request) =
        input.into_logout_receipt(local_setting.xml_limits, local_setting.schema_validator)?;
    let flow = parse_logout_request_at(
        local_setting,
        peer,
        &receipt,
        &request,
        LogoutFlowValidation::typed(
            expected_recipient.as_deref(),
            validation.now(),
            validation.clock_skew(),
        ),
    )
    .map_err(|error| {
        attested_soap_envelope
            .as_deref()
            .and_then(|envelope| {
                refuse_failed_signature(
                    envelope,
                    local_setting,
                    peer.entity_id,
                    peer.metadata,
                    peer.hmac_secret,
                    expected_recipient.as_deref(),
                )
            })
            .map_or(error, |refusal| SamlError::LogoutRequestRefused {
                refusal: Box::new(refusal),
            })
    })?;
    if let Some(error) = unresolved_recipient {
        if flow.extract.get_str(fields::request::DESTINATION).is_some() {
            return Err(error);
        }
    }
    let recognizes_async = matches!(
        (mode, binding),
        (
            SloReceiveMode::RecognizeAsynchronous,
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign
        )
    );
    let document = parse_saml_with_limits(&flow.saml_content, local_setting.xml_limits)?;
    let asynchronous = recognizes_async && has_async_slo_marker(&document);
    let refused = |refusal: RefusedLogoutRequest| {
        if asynchronous {
            return SamlError::ProtocolProfile(
                "Asynchronous LogoutRequest is refused, and Async SLO sends no LogoutResponse"
                    .into(),
            );
        }
        SamlError::LogoutRequestRefused {
            refusal: Box::new(refusal),
        }
    };
    if let Some(refusal) =
        RefusedLogoutRequest::for_request(&document, peer.entity_id, relay_state.as_ref(), binding)?
    {
        return Err(refused(refusal));
    }
    let replay_deadline = crate::validator::logout_request_not_on_or_after_deadline(
        &flow.extract,
        validation.clock_skew().not_on_or_after_millis(),
    )?;
    let now = validation.now_offset()?;
    if replay_deadline.is_some_and(|deadline| now >= deadline) {
        if asynchronous {
            return Err(SamlError::TimeWindowInvalid {
                field: TimeWindowField::LogoutRequestNotOnOrAfter,
            });
        }
        return Err(SamlError::LogoutRequestRefused {
            refusal: Box::new(RefusedLogoutRequest::expired(
                &document,
                peer.entity_id,
                relay_state.as_ref(),
                binding,
            )),
        });
    }
    let reason = document.attr("Reason").map(str::to_owned);
    let logout = LogoutRequest::from_flow(flow, reason)?;
    validation.check_and_store_logout_request(
        ReplayKey::LogoutRequest(logout.id().clone()),
        logout.issue_instant(),
        replay_deadline,
    )?;
    let id = logout.id().clone();
    let logout = match decrypt_encrypted_id(logout, local_setting, &document)? {
        LogoutRequestContent::Readable(logout) => *logout,
        LogoutRequestContent::Malformed(error) => {
            return Err(refused(RefusedLogoutRequest::malformed(
                Some(id),
                peer.entity_id,
                relay_state.as_ref(),
                binding,
                error,
            )));
        }
    };
    Ok((
        Received::new(
            logout,
            binding.into(),
            relay_state,
            MessageAuthentication::Authenticated,
        ),
        asynchronous,
    ))
}

#[derive(Clone, Copy)]
enum LogoutResponseTo<'a> {
    Request {
        request: &'a Received<LogoutRequest>,
        status: &'a Status,
    },
    Refusal(&'a RefusedLogoutRequest),
}

fn respond_slo_impl(
    local_setting: &EntitySetting,
    local_metadata: &Metadata,
    peer: Peer<'_>,
    now: SystemTime,
    response_to: LogoutResponseTo<'_>,
    options: RespondSlo,
) -> Result<Outbound<LogoutResponse>, SamlError> {
    let (request_binding, issuer, in_response_to, relay_state, status) = match response_to {
        LogoutResponseTo::Request { request, status } => (
            LogoutBinding::try_from(request.binding())?,
            request.message().issuer(),
            Some(request.message().id()),
            request.relay_state(),
            status,
        ),
        LogoutResponseTo::Refusal(refusal) => (
            refusal.binding,
            &refusal.issuer,
            refusal.id.as_ref(),
            refusal.relay_state.as_ref(),
            refusal.status(),
        ),
    };
    let binding = logout_response_binding(options.binding.into(), request_binding)?;
    ensure_entity_id(issuer, peer.entity_id)?;
    let destination = match binding {
        LogoutBinding::Soap => None,
        LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => Some(
            peer_logout_endpoint(
                peer.metadata,
                binding,
                EndpointDirection::Response,
                options.transport(),
            )?
            .location,
        ),
    };
    let status_message = options.status_message;
    let context = create_logout_response_inner(&LogoutResponseInput {
        init_setting: local_setting,
        init_meta: local_metadata,
        issued_at: now,
        binding: binding.into(),
        destination: destination.as_deref(),
        in_response_to: in_response_to.map(MessageId::as_str),
        relay_state: relay_state.map(RelayState::as_str),
        status,
        status_message: status_message.as_deref(),
    })?;
    Outbound::<LogoutResponse>::echoing_received_relay_state(context)
}

fn finish_slo_impl(
    local_setting: &EntitySetting,
    local_metadata: &Metadata,
    peer: Peer<'_>,
    pending: &PendingLogoutRequest,
    input: Inbound<LogoutResponse>,
    mut validation: SamlValidationContext<'_>,
) -> Result<LogoutCompleted, SamlError> {
    ensure_entity_id(pending.peer_entity_id(), peer.entity_id)?;
    let binding = logout_response_binding(input.binding(), pending.request_binding())?;
    let relay_state = relay_state_from_input(&input)?;
    ensure_relay_state(pending.relay_state(), relay_state.as_ref())?;
    let expected_recipient = match binding {
        LogoutBinding::Soap => None,
        binding @ (LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign) => {
            Some(logout_recipient_endpoint(
                local_metadata,
                binding,
                EndpointDirection::Response,
                &validation,
            )?)
        }
    };
    let (receipt, request) =
        input.into_logout_receipt(local_setting.xml_limits, local_setting.schema_validator)?;
    let parsed = parse_logout_response_at(
        local_setting,
        peer,
        &receipt,
        &request,
        pending.request_id().as_str(),
        LogoutFlowValidation::typed(
            expected_recipient.as_deref(),
            validation.now(),
            validation.clock_skew(),
        ),
    )?;
    let response = LogoutResponse::from_flow(&parsed.flow, parsed.status, parsed.status_message)?;
    validation.check_and_store_message_replay(ReplayKey::LogoutResponse(response.id().clone()))?;
    Ok(LogoutCompleted::new(response, relay_state))
}

fn peer_logout_endpoint(
    peer_metadata: &Metadata,
    binding: LogoutBinding,
    direction: EndpointDirection,
    transport: PeerEndpointTransport,
) -> Result<RoleLocation, SamlError> {
    let endpoints = peer_metadata.single_logout_services(Binding::from(binding), direction);
    match binding {
        LogoutBinding::Soap => endpoints
            .into_iter()
            .next()
            .ok_or_else(|| SamlError::MissingMetadata("SingleLogoutService".into())),
        LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign => {
            choose_peer_endpoint(
                endpoints,
                |endpoint| endpoint.location.as_str(),
                transport,
                "Single Logout",
                "SingleLogoutService",
            )
        }
    }
}

fn logout_response_binding(
    actual: Binding,
    request: LogoutBinding,
) -> Result<LogoutBinding, SamlError> {
    let response = LogoutBinding::try_from(actual)?;
    match (request, response) {
        (LogoutBinding::Soap, LogoutBinding::Soap)
        | (
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign,
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign,
        ) => Ok(response),
        (
            LogoutBinding::Soap,
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign,
        )
        | (
            LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign,
            LogoutBinding::Soap,
        ) => Err(SamlError::UnsupportedBinding { binding: actual }),
    }
}

fn logout_recipient_endpoint(
    local_metadata: &Metadata,
    binding: LogoutBinding,
    direction: EndpointDirection,
    validation: &SamlValidationContext<'_>,
) -> Result<String, SamlError> {
    validation.resolve_recipient_endpoint(&local_logout_locations(
        local_metadata,
        binding,
        direction,
    )?)
}

fn local_logout_locations(
    local_metadata: &Metadata,
    binding: LogoutBinding,
    direction: EndpointDirection,
) -> Result<Vec<String>, SamlError> {
    let locations =
        local_metadata.single_logout_service_locations(Binding::from(binding), direction);
    if locations.is_empty() {
        return Err(SamlError::MissingMetadata("SingleLogoutService".into()));
    }
    Ok(locations)
}
