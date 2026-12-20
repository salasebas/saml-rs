use crate::artifact::{self, ArtifactStore};
use crate::browser::{ArtifactDelivery, Inbound, Outbound, SsoRequestBinding, SsoResponseBinding};
use crate::config::{IdpConfig, SpDescriptor};
use crate::constants::Binding;
use crate::discovery::{self, CommonDomainCookie, RememberIdentityProvider};
use crate::flow::{MessageAuthentication, Peer};
use crate::idp::{self, LoginResponseOptions, LoginResponseOverrides};
use crate::model::{
    later_request_version, AuthnRequest, EndpointUrl, ReadAuthnRequest, Received, Refusal,
    RefusedAuthnRequest, RelayState, RequestAge, RequestVersionMismatch, SamlValidationContext,
    SsoResponse,
};
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::SystemTime;

use super::clock::ProviderClock;
use super::peer::{ensure_entity_id, sp_engine_at};
use super::requested_subject::decrypt_requested_subject;
use super::response_acs::{
    resolve_response_acs, sso_assertion_location, ResponseContent, SsoAssertionLocation,
};
use super::sso_outcome::OutcomeParts;
use super::{RespondSso, SamlError, SsoOutcome};

pub(super) enum ResponseTransport<'a> {
    Browser,
    Artifact(ArtifactDelivery, &'a mut dyn ArtifactStore),
}

#[derive(Debug)]
pub(super) enum SsoResponseTo<'a> {
    Request(&'a Received<AuthnRequest>, SsoOutcome),
    Refusal(&'a RefusedAuthnRequest),
    Unsolicited(SsoOutcome),
}

/// A SAML identity provider built from an [`IdpConfig`].
///
/// It answers and initiates Web Browser SSO, single logout, artifact
/// resolution, and name identifier management with the service providers it
/// is given as [`SpDescriptor`]s.
///
/// # Examples
///
/// ```no_run
/// use saml_rs::{
///     FormField, IdentityProvider, Inbound, NameId, ReplayPolicy, RespondSso,
///     SamlValidationContext, SpDescriptor, SsoAssertion,
/// };
/// use std::time::SystemTime;
///
/// # fn respond(
/// #     idp: &IdentityProvider,
/// #     sp: &SpDescriptor,
/// #     request_fields: Vec<FormField>,
/// # ) -> Result<(), saml_rs::SamlError> {
/// let validation = SamlValidationContext::new(
///     SystemTime::now(),
///     ReplayPolicy::NoCache,
/// );
/// let request = idp.receive_sso(
///     sp,
///     Inbound::post(request_fields),
///     validation,
/// )?;
/// let response = idp.respond_sso(
///     sp,
///     &request,
///     SsoAssertion::new(
///         NameId::email_address("alice@example.com"),
///         SystemTime::now(),
///     ),
///     RespondSso::post(),
/// )?;
/// let form = response.post_form()?;
/// # let _ = form;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct IdentityProvider {
    pub(super) config: IdpConfig,
    pub(super) clock: ProviderClock,
}

impl IdentityProvider {
    /// An identity provider that runs on `config` and reads [`SystemTime::now`].
    ///
    /// [`IdpConfigBuilder::build`](crate::IdpConfigBuilder::build) has
    /// already validated `config`, so this cannot fail.
    pub fn new(config: IdpConfig) -> Self {
        Self {
            config,
            clock: ProviderClock::default(),
        }
    }

    /// Replace the time source this provider reads, [`SystemTime::now`] by
    /// default.
    ///
    /// An operation that takes no [`SamlValidationContext`] reads `clock`
    /// once and checks the service provider's metadata `validUntil` at that
    /// instant. Every operation writes the `IssueInstant` of the message it
    /// sends from `clock`, and an assertion's validity window starts there.
    /// An operation that takes a context checks what it receives at
    /// [`SamlValidationContext::now`], so build each context from the same
    /// time source. A closure can read a shared test clock without sleeps.
    ///
    /// An operation returns [`SamlError::Invalid`] when `clock` reads a time
    /// outside the years 1 through 9999.
    pub fn with_clock(
        mut self,
        clock: impl Fn() -> SystemTime + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) -> Self {
        self.clock = ProviderClock::new(clock);
        self
    }

    pub(super) fn now(&self) -> SystemTime {
        self.clock.now()
    }

    /// Borrow the ranking used by [`Self::respond_sso`] to check authentication contexts.
    ///
    /// Use [`crate::AuthnContextStrengths::satisfies`] before choosing a method.
    /// `None` means the application must handle non-exact comparisons itself.
    pub fn authn_context_strengths(&self) -> Option<&crate::AuthnContextStrengths> {
        self.config.authn_context_strengths()
    }

    /// Local IdP metadata XML.
    pub fn metadata_xml(&self) -> &str {
        self.engine().metadata_xml()
    }

    /// Sign a copy of [`Self::metadata_xml`] with the publisher's RSA key.
    ///
    /// Give peers the publisher certificate through a trusted channel. The
    /// credential does not change the role's message keys or signing policy.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Unsupported`] without a crypto provider. Fails if
    /// the key is shorter than 2048 bits, the certificate does not match,
    /// or RSA-SHA256 signing fails.
    pub fn signed_metadata_xml(
        &self,
        publisher: &crate::X509Credential,
    ) -> Result<String, SamlError> {
        crate::metadata::sign_generated_metadata(self.metadata_xml(), publisher)
    }

    pub(crate) fn engine(&self) -> &idp::Engine {
        &self.config.engine
    }

    pub(crate) fn issuance_lifetime(&self) -> time::Duration {
        self.config.issuance_lifetime
    }

    /// Receive an SP AuthnRequest.
    ///
    /// It returns [`SamlError::AuthnRequestRefused`] for a request it will not
    /// fulfil: an unsigned request when the SP declares `AuthnRequestsSigned`
    /// or this identity provider requires signed requests, a request whose
    /// `Version` is later than `2.0`, a request whose `ProtocolBinding` the
    /// response cannot use or whose content it cannot read (see
    /// [`AuthnRequestRefusalReason`](crate::AuthnRequestRefusalReason)), a
    /// request with more than one `NameIDPolicy`, and a request outside an
    /// enabled [`crate::RequestAgePolicy`] window. The content of a request
    /// whose `Version` is later than `2.0` is not read, whatever the reason
    /// for its refusal.
    /// [`RefusedAuthnRequest::reason`](crate::RefusedAuthnRequest::reason)
    /// names the first of these that applies. Send the refusal as a
    /// correlated error response with [`Self::respond_sso_refusal`] or
    /// [`Self::respond_sso_refusal_artifact`].
    /// Show a local error page only when that call fails because no trusted
    /// assertion consumer service can receive the response.
    ///
    /// Unless the identity provider requires signed requests, it also accepts
    /// an unsigned request. [`Received::authentication`] tells you whether a
    /// verified signature covered it. Treat the content of an
    /// [`MessageAuthentication::Unauthenticated`](crate::MessageAuthentication::Unauthenticated)
    /// request as advice.
    ///
    /// With [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache),
    /// the `ID` of an authenticated request that this method returns is stored
    /// for [`SamlValidationContext::with_replay_retention`]. An unauthenticated
    /// request and a refused request are not stored.
    ///
    /// When the user signs in over several HTTP requests, keep the returned
    /// value, or keep the input and the time of this call on the server, and
    /// use either one once. To answer a kept input, call this method again
    /// with that time and
    /// [`ReplayPolicy::NoCache`](crate::ReplayPolicy::NoCache): a second call
    /// with the same cache returns [`SamlError::ReplayDetected`] for an
    /// authenticated request.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the inbound message or relay state is invalid, the
    /// request binding is unsupported, SP metadata cannot be parsed, XML
    /// parsing or signature/trust validation fails, the request destination
    /// does not match the receiving `SingleSignOnService` location for the
    /// binding, the receiving URL is unpublished, multiple local endpoints
    /// have no explicit receiving URL, or replay validation fails for an
    /// authenticated request: [`SamlError::ReplayDetected`] for a stored `ID`,
    /// and [`SamlError::TimeWindowInvalid`] when the context has no positive
    /// replay retention. A request whose `Destination` does not match returns
    /// [`SamlError::DestinationMismatch`], not a refusal, even when it is
    /// unsigned, has content it would refuse, or is outside the age window.
    /// A request that breaks the protocol profile, such as a qualified
    /// attribute or an element in a foreign namespace, returns
    /// [`SamlError::ProtocolProfile`] before its signature is checked, and a
    /// request whose `ID`, `IssueInstant`, `Issuer`, or `Destination` cannot
    /// be read returns its parsing error. A request whose `ID` is not an
    /// `xs:NCName` returns [`SamlError::ProtocolProfile`] before replay
    /// detection and before any refusal, because no response can name it in
    /// `InResponseTo`. [`SamlError::ProtocolProfile`] is also the error for a `Version` that is not `major.minor` or declares a
    /// major version below 2, which no SAML 2.0 response can answer, and for
    /// an unsigned request of a later major version that must be signed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     FormField, IdentityProvider, Inbound, NameId, ReplayPolicy, RespondSso,
    ///     SamlValidationContext, SpDescriptor, SsoAssertion,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     fields: Vec<FormField>,
    /// #     name_id: NameId,
    /// #     authenticated_at: SystemTime,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::NoCache,
    /// );
    /// let input = Inbound::post(fields);
    /// let request = idp.receive_sso(sp, input, validation)?;
    /// let assertion = SsoAssertion::new(name_id, authenticated_at);
    /// let response = idp.respond_sso(sp, &request, assertion, RespondSso::post())?;
    ///
    /// let form = response.post_form()?;
    /// # let _ = form;
    /// # Ok(()) }
    /// ```
    pub fn receive_sso(
        &self,
        sp: &SpDescriptor,
        input: Inbound<AuthnRequest>,
        validation: SamlValidationContext<'_>,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        let relay_state = input.unverified_relay_state()?;
        let binding = SsoRequestBinding::try_from(input.binding())?;
        let peer_sp = Peer::from_sp(sp, validation.now())?;
        let (encoding, request) = input.into_http_request(self.engine().setting.xml_limits)?;
        let decoded = self.engine().decode_login_request(encoding, request)?;
        self.validate_sso_request(sp, peer_sp, decoded, binding, relay_state, validation)
    }

    /// Receives an `AuthnRequest` at a login URL shared by several SPs.
    ///
    /// Look up the exact, unauthenticated issuer in local trusted metadata.
    /// Never fetch a URL supplied by the request. The selected SP and request
    /// pass the same checks as in [`Self::receive_sso`]. An unsigned request
    /// can still pass when both parties allow it.
    ///
    /// Pass the returned descriptor and request to [`Self::respond_sso`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::SpResolution`] for a missing, ambiguous, invalid
    /// or unknown issuer, [`SamlError::IssuerMismatch`] for a descriptor
    /// naming another SP, or an error from [`Self::receive_sso`].
    pub fn receive_sso_with_resolver<'sp>(
        &self,
        input: Inbound<AuthnRequest>,
        validation: SamlValidationContext<'_>,
        resolve_sp: impl FnOnce(&str) -> Option<&'sp SpDescriptor>,
    ) -> Result<(&'sp SpDescriptor, Received<AuthnRequest>), SamlError> {
        let relay_state = input.unverified_relay_state()?;
        let binding = SsoRequestBinding::try_from(input.binding())?;
        let engine = self.engine();
        let (encoding, request) = input.into_http_request(engine.setting.xml_limits)?;
        let mut decoded = engine.decode_login_request(encoding, request)?;
        let issuer = crate::flow::issuer_for_sp_resolution(
            decoded.root_for_resolution(engine.setting.xml_limits)?,
        )?;
        let sp = resolve_sp(issuer).ok_or(SamlError::SpResolution {
            reason: crate::SpResolutionReason::UnknownEntityId,
        })?;
        if issuer != sp.entity_id().as_str() {
            return Err(SamlError::issuer_mismatch(
                sp.entity_id().as_str(),
                Some(issuer),
            ));
        }
        let peer = Peer::from_sp(sp, validation.now())?;
        let received =
            self.validate_sso_request(sp, peer, decoded, binding, relay_state, validation)?;
        Ok((sp, received))
    }

    pub(super) fn validate_sso_request(
        &self,
        sp: &SpDescriptor,
        peer_sp: Peer<'_>,
        decoded: crate::flow::ReceivedMessage,
        binding: SsoRequestBinding,
        relay_state: Option<RelayState>,
        validation: SamlValidationContext<'_>,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        let received = self.engine().parse_login_request_at(
            peer_sp,
            decoded,
            validation.now(),
            validation.clock_skew(),
        )?;
        let authentication = received.authentication();
        let unsigned_refusal = authentication == MessageAuthentication::Unauthenticated
            && (sp.metadata().authn_requests_signed()
                || self.engine().metadata.want_authn_requests_signed());
        let authentication = if binding == SsoRequestBinding::Artifact {
            MessageAuthentication::Authenticated
        } else {
            authentication
        };
        let mut root = received.root.ok_or(SamlError::SignedReferenceMismatch)?;
        let mut xml = received.flow_result.saml_content;
        let later_version = later_request_version(&root)?;
        let ReadAuthnRequest {
            request: authn,
            refusal: content_refusal,
        } = match later_version {
            Some(_) => ReadAuthnRequest {
                request: AuthnRequest::without_content(&root)?,
                refusal: None,
            },
            None => {
                if !unsigned_refusal {
                    decrypt_requested_subject(
                        &mut xml,
                        &mut root,
                        &self.engine().setting,
                        authentication,
                    )?;
                }
                AuthnRequest::read(&root, &xml)?
            }
        };
        if authn.destination().is_some() || authentication == MessageAuthentication::Authenticated {
            let mut locations = self
                .engine()
                .metadata
                .single_sign_on_locations(Binding::from(binding))
                .peekable();
            if locations.peek().is_none() {
                return Err(SamlError::MissingMetadata("SingleSignOnService".into()));
            }
            let expected = validation.resolve_recipient_endpoint(locations)?;
            let actual = authn.destination().map(EndpointUrl::as_str);
            let required = binding != SsoRequestBinding::Artifact;
            if actual.map_or(required, |url| url != expected) {
                return Err(SamlError::destination_mismatch(expected, actual));
            }
        }
        let mut validation = validation;
        let refusal = match (unsigned_refusal, later_version) {
            (true, Some(RequestVersionMismatch::NewerMajor)) => {
                return Err(SamlError::ProtocolProfile(
                    "AuthnRequest declares a later SAML major version and is not signed as required"
                        .into(),
                ));
            }
            (true, Some(RequestVersionMismatch::SameMajor) | None) => Some(Refusal::Unsigned),
            (false, Some(mismatch)) => Some(Refusal::Version(mismatch)),
            (false, None) => match content_refusal {
                Some(refusal) => Some(refusal),
                None => match validation.authn_request_issue_instant_age(authn.issue_instant())? {
                    RequestAge::WithinWindow => None,
                    RequestAge::OutsideWindow => Some(Refusal::OutsideAgeWindow),
                },
            },
        };
        if let Some(refusal) = refusal {
            return Err(SamlError::AuthnRequestRefused {
                refusal: Box::new(RefusedAuthnRequest::new(authn, relay_state, refusal)),
            });
        }
        if authentication == MessageAuthentication::Authenticated {
            validation.check_and_store_authn_request(&authn)?;
        }
        Ok(Received::new(
            authn,
            binding.into(),
            relay_state,
            authentication,
        ))
    }

    /// Where a success response to `request` would go with `binding`.
    ///
    /// Call it after [`Self::receive_sso`] and before you authenticate the
    /// user. When the request names an assertion consumer service or a
    /// `ProtocolBinding` that the SP metadata does not publish, an assertion
    /// consumer service that the metadata publishes only with HTTP-Redirect or
    /// SOAP, which cannot carry the `Response`, or an ACS index whose service
    /// has another location than the request's
    /// `AssertionConsumerServiceURL`, it returns
    /// [`SsoAssertionLocation::UnpublishedAcs`] or
    /// [`SsoAssertionLocation::UnpublishedProtocolBinding`], for every
    /// `binding`. [`Self::respond_sso`] cannot send an assertion for such a
    /// request: skip the login and answer with the status the variant names
    /// in [`SsoOutcome::Failure`], which goes to the metadata default ACS.
    ///
    /// It resolves the location as [`Self::respond_sso`] and
    /// [`Self::respond_sso_artifact`] do for an assertion, with the same
    /// issuer check and SP metadata validity at the identity provider clock.
    /// Pass the same `binding` in [`RespondSso`] later. A
    /// [`SsoAssertionLocation::Published`] location does not promise that the
    /// response succeeds: [`Self::respond_sso`] resolves the location again
    /// from the descriptor and clock it is given, and checks the assertion
    /// itself.
    ///
    /// # Errors
    ///
    /// Returns the error that [`Self::respond_sso`] returns for an assertion
    /// when the request issuer does not match `sp`, the SP metadata has
    /// expired, several SAML 2.0 SP roles publish the request's ACS index,
    /// `binding` differs from that of the selected ACS, or the SP
    /// metadata publishes no ACS with `binding` when the request selects none.
    /// When you support more than one response binding, try the next one on
    /// such an error.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     AuthnRequest, IdentityProvider, Received, RespondSso, SpDescriptor,
    ///     SsoAssertionLocation, SsoOutcome, SsoResponseBinding, Status, SubordinateStatusCode,
    /// };
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     request: &Received<AuthnRequest>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let status = match idp.sso_assertion_location(sp, request, SsoResponseBinding::Post)? {
    ///     SsoAssertionLocation::Published(_) => {
    ///         // Authenticate the user, then answer with an assertion.
    ///         return Ok(());
    ///     }
    ///     SsoAssertionLocation::UnpublishedProtocolBinding => {
    ///         Status::requester().with_subordinate(SubordinateStatusCode::unsupported_binding())
    ///     }
    ///     _ => Status::requester(),
    /// };
    /// let response = idp.respond_sso(
    ///     sp,
    ///     request,
    ///     SsoOutcome::Failure(status),
    ///     RespondSso::post(),
    /// )?;
    /// let form = response.post_form()?;
    /// # let _ = form;
    /// # Ok(()) }
    /// ```
    pub fn sso_assertion_location(
        &self,
        sp: &SpDescriptor,
        request: &Received<AuthnRequest>,
        binding: SsoResponseBinding,
    ) -> Result<SsoAssertionLocation, SamlError> {
        let request = request.message();
        ensure_entity_id(request.issuer(), sp.entity_id())?;
        let peer_sp = sp_engine_at(sp, self.now())?;
        sso_assertion_location(&peer_sp.metadata, request, binding)
    }

    /// Resolve the attributes requested for the SP role that would receive
    /// a successful response. Use the same SP descriptor and response binding
    /// as in [`Self::respond_sso`].
    ///
    /// Trust the mapping only if you authenticated the metadata. Check
    /// [`Received::authentication`] before relying on who sent the index.
    /// Your release policy decides which attributes to include, even when
    /// the SP marks one as required. An unknown index reports the metadata
    /// default separately from an exact match. To narrow authorized text
    /// values to the selected service's requests, use
    /// [`crate::metadata::AttributeConsumingService::filter_text_attributes`].
    ///
    /// # Errors
    ///
    /// Returns an error for an issuer mismatch, expired metadata, or an
    /// unusable assertion consumer endpoint. Returns [`SamlError::Invalid`]
    /// for missing, invalid or duplicate service indices, invalid default flags,
    /// or missing required fields or invalid flags in the selected service.
    /// Reading the selected attribute values can also fail.
    pub fn attribute_consuming_service(
        &self,
        sp: &SpDescriptor,
        request: &Received<AuthnRequest>,
        binding: SsoResponseBinding,
    ) -> Result<crate::metadata::AttributeConsumingServiceSelection, SamlError> {
        let request = request.message();
        ensure_entity_id(request.issuer(), sp.entity_id())?;
        let metadata = &sp_engine_at(sp, self.now())?.metadata;
        let acs =
            resolve_response_acs(metadata, Some(request), binding, ResponseContent::Assertion)?;
        EndpointUrl::try_new(acs.location.as_str())?;
        metadata.attribute_consuming_service(&acs, request.attribute_consuming_service_index())
    }

    /// Respond to a received SP AuthnRequest.
    ///
    /// `outcome` says what the response reports: an
    /// [`SsoAssertion`](crate::SsoAssertion) or [`SsoOutcome::Success`] writes
    /// a `Success` response with that assertion, and [`SsoOutcome::Failure`]
    /// writes a response with that error status and no assertion. `options`
    /// selects the delivery method. Set
    /// [`RespondSso::status_message`] to include a diagnostic on failure.
    ///
    /// If one SAML 2.0 SP role repeats the requested ACS index, the first
    /// match in metadata order determines the location and binding. A later
    /// match cannot override it, even with `isDefault="true"`.
    ///
    /// A request without an ACS URL, ACS index, or `ProtocolBinding` is
    /// answered at the SP metadata's default ACS for the binding that
    /// `options` selects: the `isDefault` choice among the endpoints of that
    /// binding in the first SAML 2.0 `SPSSODescriptor` that publishes one.
    /// Endpoints of other bindings, and their `isDefault` marks, do not
    /// change the choice. If the request names no ACS that current SP
    /// metadata publishes, an error response uses that default ACS, and a
    /// success response fails. Such a request carries an ACS
    /// index or `AssertionConsumerServiceURL` that the metadata does not
    /// publish with the request's `ProtocolBinding`, or, for a request without
    /// one, publishes only with HTTP-Redirect or SOAP; an ACS index whose
    /// service has another location than the request's
    /// `AssertionConsumerServiceURL`; or only a `ProtocolBinding` that the
    /// metadata does not publish. The error never
    /// goes to a location that only the request names. To learn this before
    /// you authenticate the user, call [`Self::sso_assertion_location`]. The
    /// status is the one you pass. When the metadata does not publish the request's
    /// `ProtocolBinding` at the requested location, or at all, or publishes
    /// the requested location only with HTTP-Redirect or SOAP for a request
    /// without `ProtocolBinding`, Core §3.2.2.2
    /// defines `Requester` with the subordinate status `UnsupportedBinding`:
    /// pass [`Status::requester`](crate::Status::requester) with
    /// [`SubordinateStatusCode::unsupported_binding`](crate::SubordinateStatusCode::unsupported_binding).
    ///
    /// This does not write the Identity Provider Discovery cookie. Call
    /// [`Self::common_domain_cookie`] after authentication when the
    /// caller wants this identity provider remembered.
    ///
    /// The assertion `Subject` uses the assertion's `NameId`,
    /// with its value, `Format`, `NameQualifier`, `SPNameQualifier`, and
    /// `SPProvidedID`, and the bearer `SubjectConfirmation` this identity
    /// provider writes. A `NameId` without a format is written with the first
    /// configured NameID format; with none configured, `Format` is omitted.
    /// When `NameIDPolicy` requests `encrypted`, this response encrypts the
    /// subject identifier with the service provider's key even under the
    /// default policy. Pass the `NameId` in its underlying format.
    /// If you cannot meet the requested policy, answer with
    /// [`SsoOutcome::Failure`] and an error status.
    /// After a service provider sets its alternative identifier through
    /// [`Self::receive_name_id_management`], pass that value with
    /// [`NameId::with_sp_provided_id`](crate::NameId::with_sp_provided_id).
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when `outcome` is
    /// [`SsoOutcome::Failure`] with a top-level `Success` status or a
    /// subordinate code that is not an absolute URI reference, an error
    /// diagnostic contains characters XML 1.0 forbids or has no
    /// non-whitespace character.
    /// Returns [`SamlError`] when the request issuer does not match the SP
    /// descriptor, relay state is invalid, the request ACS selection conflicts
    /// with the response binding or SP metadata, required metadata or signing
    /// keys are missing, the SP metadata publishes no ACS with the chosen
    /// response binding for a request without ACS or binding selection, the
    /// configured issuance expiration overflows the
    /// supported timestamp range, or response creation fails.
    /// Returns [`SamlError::Invalid`] when more than one SAML 2.0
    /// `SPSSODescriptor` publishes the request's ACS index.
    /// Returns [`SamlError::NameIdPolicyFormatMismatch`] if the effective
    /// identifier format differs from a specific standard format in the
    /// request's `NameIDPolicy`. Returns
    /// [`SamlError::NameIdPolicyRequiresEncryptedId`] if the request asks for
    /// `encrypted` and the default identifier policy cannot encrypt for the
    /// service provider. With [`crate::IdentifierEncryptionPolicy::EncryptIdentifiers`],
    /// the key errors in [`crate::XmlEncryptionPolicy`] apply instead.
    ///
    /// For an assertion, it also returns [`SamlError`] when an attribute
    /// breaks the rules of
    /// [`SsoAssertion::attributes`](crate::SsoAssertion::attributes), the
    /// `NameId` value or a qualifier is made only of XML whitespace, the
    /// persistent or transient `NameId` is longer than 256 characters, also
    /// when the format is the first configured NameID format, an `entity`
    /// `NameId` breaks the rules of [`NameId`](crate::NameId), the
    /// NameID format is not an absolute URI reference,
    /// a context reference is not absolute, an authenticating authority is
    /// the assertion issuer, the context does not meet an exact
    /// `RequestedAuthnContext`, or another comparison under
    /// [`IdpConfigBuilder::authn_context_strengths`](crate::IdpConfigBuilder::authn_context_strengths),
    /// the authentication instant passed to
    /// [`SsoAssertion::new`](crate::SsoAssertion::new) is more than 180
    /// seconds later than the response `IssueInstant`, or is before year 1,
    /// or the issued `Subject` does not strongly match the request's
    /// `Subject`, in its identifier or its `SubjectConfirmation` (see
    /// [`RequestedSubject`](crate::RequestedSubject)).
    /// When `NameIDPolicy` requests an `SPNameQualifier`, a specific standard
    /// format requires the issued `NameId` to carry that qualifier. An omitted
    /// or `unspecified` format requires the identifier to belong to the
    /// requested namespace. A persistent or pairwise transient identifier
    /// can omit the qualifier when the namespace is the direct recipient.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     AuthnRequest, IdentityProvider, NameId, Received, RespondSso, SpDescriptor,
    ///     SsoAssertion, SsoOutcome, Status,
    /// };
    /// use std::time::SystemTime;
    ///
    /// // The subject and the time it authenticated, from the identity
    /// // provider's login session.
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     request: &Received<AuthnRequest>,
    /// #     authenticated: Option<(NameId, SystemTime)>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let outcome = match authenticated {
    ///     Some((name_id, authenticated_at)) => {
    ///         SsoOutcome::Success(SsoAssertion::new(name_id, authenticated_at))
    ///     }
    ///     None => SsoOutcome::Failure(Status::responder()),
    /// };
    /// let response = idp.respond_sso(sp, request, outcome, RespondSso::post())?;
    /// let form = response.post_form()?;
    /// # let _ = form;
    /// # Ok(()) }
    /// ```
    pub fn respond_sso(
        &self,
        sp: &SpDescriptor,
        request: &Received<AuthnRequest>,
        outcome: impl Into<SsoOutcome>,
        options: RespondSso,
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        self.issue_sso(
            sp,
            SsoResponseTo::Request(request, outcome.into()),
            options.delivered(ResponseTransport::Browser),
        )
    }

    /// Send a signed, correlated error response for a refused AuthnRequest.
    ///
    /// Pass the refusal from [`SamlError::AuthnRequestRefused`] and the same
    /// SP descriptor used to receive the request. The response returns the
    /// RelayState the request carried, or the one set with
    /// [`RespondSso::relay_state`] when it carried none, and has no assertion.
    /// Its status is `Requester`, with the subordinate code `RequestDenied`
    /// for [`Unsigned`](crate::AuthnRequestRefusalReason::Unsigned) and
    /// [`OutsideAgeWindow`](crate::AuthnRequestRefusalReason::OutsideAgeWindow),
    /// and `UnsupportedBinding` for
    /// [`UnsupportedProtocolBinding`](crate::AuthnRequestRefusalReason::UnsupportedProtocolBinding).
    /// For [`VersionMismatch`](crate::AuthnRequestRefusalReason::VersionMismatch),
    /// it is `VersionMismatch`, with `RequestVersionTooHigh` for a later major
    /// version. When the refused request's `AssertionConsumerServiceURL`,
    /// `ProtocolBinding`, or `AssertionConsumerServiceIndex` cannot be read,
    /// and when its `Version` is later than `2.0`, also for
    /// [`Unsigned`](crate::AuthnRequestRefusalReason::Unsigned), the response
    /// goes to the SP metadata's default assertion consumer service for the
    /// binding that `options` selects. So does the
    /// response to a request that names no ACS the SP metadata publishes, as
    /// [`Self::respond_sso`] describes.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     AuthnRequest, IdentityProvider, Inbound, RespondSso, SamlError,
    ///     SamlValidationContext, SpDescriptor,
    /// };
    ///
    /// # fn receive(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     input: Inbound<AuthnRequest>,
    /// #     validation: SamlValidationContext<'_>,
    /// # ) -> Result<(), SamlError> {
    /// match idp.receive_sso(sp, input, validation) {
    ///     Err(SamlError::AuthnRequestRefused { refusal, .. }) => {
    ///         let response = idp.respond_sso_refusal(sp, &refusal, RespondSso::post())?;
    ///         let form = response.post_form()?;
    /// #         let _ = form;
    ///     }
    ///     Ok(request) => {
    ///         // Continue with user authentication.
    /// #         let _ = request;
    ///     }
    ///     Err(error) => return Err(error),
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the descriptor or delivery endpoint cannot
    /// be used, the selected binding conflicts with the ACS, the caller sets
    /// RelayState for a request that carried one, or the response cannot be
    /// created or signed.
    pub fn respond_sso_refusal(
        &self,
        sp: &SpDescriptor,
        refusal: &RefusedAuthnRequest,
        options: RespondSso,
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        self.issue_sso(
            sp,
            SsoResponseTo::Refusal(refusal),
            options.delivered(ResponseTransport::Browser),
        )
    }

    /// Initiate IdP-initiated SSO.
    ///
    /// `outcome` says what the unsolicited response reports, as for
    /// [`Self::respond_sso`]. An [`SsoOutcome::Failure`] writes an error
    /// response with no `InResponseTo` and no assertion. Use it for a login
    /// this identity provider started, or for a request whose `ID` cannot be
    /// read. Answer a request that [`Self::receive_sso`] returned with
    /// [`Self::respond_sso`], and one it refused with
    /// [`Self::respond_sso_refusal`]; both write the request `ID` as
    /// `InResponseTo`. The response goes to the default ACS for the selected
    /// binding that [`Self::respond_sso`] describes.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when `outcome` is
    /// [`SsoOutcome::Failure`] with a top-level `Success` status or a
    /// subordinate code that is not an absolute URI reference, or an error
    /// diagnostic contains characters XML 1.0 forbids or has no
    /// non-whitespace character. Returns
    /// [`SamlError`] when relay state is invalid, SP metadata cannot be
    /// parsed, the metadata publishes no ACS with the selected response
    /// binding, a signing key is missing, the
    /// selected binding is unsupported, the configured issuance expiration
    /// overflows the supported timestamp range, or response creation fails.
    ///
    /// For an assertion, it also returns [`SamlError`] when an attribute
    /// breaks the rules of
    /// [`SsoAssertion::attributes`](crate::SsoAssertion::attributes),
    /// a context reference is not absolute, an authenticating authority is
    /// the assertion issuer,
    /// the authentication instant passed to
    /// [`SsoAssertion::new`](crate::SsoAssertion::new) is more than 180
    /// seconds later than the response `IssueInstant`, or is before year 1,
    /// the `NameId` value or a qualifier is made only of XML whitespace, the
    /// persistent or transient `NameId` is longer than 256 characters, or an
    /// `entity` `NameId` breaks the rules of
    /// [`NameId`](crate::NameId).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     FormField, IdentityProvider, IdpDescriptor, Inbound, NameId, ReplayPolicy, RespondSso,
    ///     SamlValidationContext, ServiceProvider, SpDescriptor, SsoAssertion,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn initiate(
    /// #     idp: &IdentityProvider,
    /// #     sp: &ServiceProvider,
    /// #     sp_descriptor: &SpDescriptor,
    /// #     idp_descriptor: &IdpDescriptor,
    /// #     name_id: NameId,
    /// #     authenticated_at: SystemTime,
    /// #     form_fields: Vec<FormField>,
    /// #     replay_cache: &mut dyn saml_rs::ReplayCache,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let response = idp.initiate_sso(
    ///     sp_descriptor,
    ///     SsoAssertion::new(name_id, authenticated_at),
    ///     RespondSso::post(),
    /// )?;
    /// let form = response.post_form()?;
    /// # let _ = form;
    ///
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::RequireCache(replay_cache),
    /// );
    /// let session = sp.accept_unsolicited_sso(
    ///     idp_descriptor,
    ///     Inbound::post(form_fields),
    ///     validation,
    /// )?;
    /// let issuer = session.issuer().as_str();
    /// # let _ = issuer;
    /// # Ok(()) }
    /// ```
    pub fn initiate_sso(
        &self,
        sp: &SpDescriptor,
        outcome: impl Into<SsoOutcome>,
        options: RespondSso,
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        self.issue_sso(
            sp,
            SsoResponseTo::Unsolicited(outcome.into()),
            options.delivered(ResponseTransport::Browser),
        )
    }

    pub(super) fn issue_sso(
        &self,
        sp: &SpDescriptor,
        response_to: SsoResponseTo<'_>,
        options: RespondSso<ResponseTransport<'_>>,
    ) -> Result<Outbound<SsoResponse>, SamlError> {
        let (request, received_relay_state, mut outcome) = match response_to {
            SsoResponseTo::Request(request, outcome) => {
                (Some(request.message()), request.relay_state(), outcome)
            }
            SsoResponseTo::Refusal(refusal) => (
                Some(&refusal.request),
                refusal.relay_state.as_ref(),
                SsoOutcome::Failure(refusal.status.clone()),
            ),
            SsoResponseTo::Unsolicited(outcome) => (None, None, outcome),
        };
        let content = ResponseContent::from(&outcome);
        let OutcomeParts {
            user,
            name_id_format,
            name_id_qualifiers,
            status,
            typed_attributes,
            allow_null_attribute_values,
            authn_context,
            authn_instant,
            session_not_on_or_after,
            bearer_address,
        } = outcome.take_parts()?;
        if let Some(request) = request {
            ensure_entity_id(request.issuer(), sp.entity_id())?;
        }
        let idp_setting = &self.engine().setting;
        let relay_state = match (received_relay_state, options.relay_state) {
            (Some(_), Some(_)) => {
                return Err(SamlError::ProtocolProfile(
                    "a response returns the RelayState its AuthnRequest carried".into(),
                ))
            }
            (Some(received), None) => Some(received.clone()),
            (None, Some(chosen)) => {
                chosen.ensure_sendable()?;
                Some(chosen)
            }
            (None, None) => None,
        };
        let now = self.now();
        let peer_sp = sp_engine_at(sp, now)?;
        let binding = options.binding;
        let acs = resolve_response_acs(&peer_sp.metadata, request, binding, content)?;
        idp_setting.check_login_signing_role(acs.role)?;
        let in_response_to = request.map(|request| request.id().as_str());
        let overrides = LoginResponseOverrides {
            #[cfg(crypto)]
            encrypt_identifier: options.encrypt_identifier,
            #[cfg(crypto)]
            encrypt_assertion: options.encrypt_assertion,
            acs: Some(&acs),
            name_id_format,
            name_id_qualifiers,
            issuance_lifetime: Some(self.issuance_lifetime()),
            status,
            status_message: options.status_message.as_deref(),
            typed_attributes,
            allow_null_attribute_values,
            authn_context,
            authn_instant,
            session_not_on_or_after,
            bearer_address,
            requested_authn_context: request.and_then(AuthnRequest::requested_authn_context),
            authn_context_strengths: self.authn_context_strengths(),
            requested_name_id_policy: request.and_then(AuthnRequest::name_id_policy),
            requested_subject: request.and_then(AuthnRequest::requested_subject),
            transformation_algorithms: None,
        };
        match options.delivery {
            ResponseTransport::Browser => {
                let issued = self.engine().create_login_response_with_overrides(
                    peer_sp,
                    now,
                    Binding::from(binding),
                    &user,
                    &LoginResponseOptions {
                        in_response_to,
                        relay_state: relay_state.as_ref().map(RelayState::as_str),
                    },
                    LoginResponseOverrides {
                        transformation_algorithms: Some(&idp_setting.transformation_algorithms),
                        ..overrides
                    },
                )?;
                Outbound::<SsoResponse>::echoing_received_relay_state(issued.context)
                    .map(|outbound| outbound.with_session_index(issued.session_index))
            }
            ResponseTransport::Artifact(delivery, issued) => {
                let rendered = self.engine().render_posted_sso_response(
                    peer_sp,
                    now,
                    &user,
                    in_response_to,
                    overrides,
                )?;
                let (artifact, entry) = artifact::prepare_sso_response(
                    &self.engine().metadata,
                    sp,
                    &rendered.xml,
                    delivery.endpoint_index(),
                    issued,
                    idp_setting,
                )?;
                let outbound = Outbound::<SsoResponse>::artifact(
                    rendered.id,
                    relay_state,
                    &acs.location,
                    &artifact,
                    delivery.encoding(),
                )?
                .with_session_index(rendered.session_index);
                issued.store(&artifact, entry)?;
                Ok(outbound)
            }
        }
    }

    /// Build the `_saml_idp` cookie that remembers this identity provider.
    ///
    /// The caller writes the cookie. [`Self::respond_sso`] does not. Pass the
    /// current cookie value when the browser sent one; this identity provider
    /// is appended, or moved to the end when it is already listed. An existing
    /// entry that cannot be read as an entity identifier is skipped, as
    /// [`RememberIdentityProvider::existing_cookie`] describes. The oldest
    /// entries are dropped when the cookie name and value together would be
    /// larger than 4096 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the common domain is not a hostname,
    /// has a leading period, or has a last label that is a number, the
    /// persistent lifetime is not a whole number of seconds, is shorter than
    /// one second, or is longer than 2147483647 seconds, the existing cookie
    /// is larger than 8192 bytes, or this identity provider's entity
    /// identifier cannot be stored in that list.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{
    ///     CommonDomainCookieLifetime, EntityId, IdentityProvider, IdpConfig,
    ///     RememberIdentityProvider, SsoEndpoint,
    /// };
    ///
    /// # if cfg!(not(crypto)) { return Ok::<(), saml_rs::SamlError>(()); }
    /// let idp = IdentityProvider::new(
    ///     IdpConfig::builder(EntityId::try_new("https://idp.example.com/metadata")?, SsoEndpoint::post("https://idp.example.com/sso")?)
    ///         .build()?,
    /// );
    /// let cookie = idp.common_domain_cookie(RememberIdentityProvider::new(
    ///     "example.org",
    ///     CommonDomainCookieLifetime::Session,
    /// ))?;
    ///
    /// assert_eq!(cookie.domain(), ".example.org");
    /// assert!(cookie
    ///     .set_cookie_header()
    ///     .ends_with("; Path=/; Domain=.example.org; Secure"));
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    pub fn common_domain_cookie(
        &self,
        options: RememberIdentityProvider<'_>,
    ) -> Result<CommonDomainCookie, SamlError> {
        discovery::common_domain_cookie(&self.engine().entity_id(), options)
    }
}
