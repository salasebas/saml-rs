use crate::browser::{
    AcsEndpoint, Inbound, Outbound, PendingAuthnRequest, SsoResponseBinding, Started, Transport,
};
use crate::config::{EntityId, IdpDescriptor, MetadataAggregate, SpConfig};
use crate::constants::Binding;
use crate::error::IdpResolutionReason;
use crate::flow::{
    issuer_for_idp_resolution, FlowResultWithSignatureEvidence, HttpRequest, Peer, ReceivedMessage,
    SignedMessageDestination,
};
use crate::model::{
    AuthnContextComparison, AuthnContextReference, AuthnRequest, OutstandingLogout,
    ParsedSsoSession, RelayState, SamlValidationContext, SsoResponse, SsoSession,
    VerifiedXmlSignature,
};
use crate::sp::{self, AuthnRequestPreferences, LoginRequestOptions, LoginResponseParseOptions};
use crate::xml::XmlLimits;
use crate::AttributeAuthority;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::SystemTime;

use super::clock::ProviderClock;
use super::options::AuthnContextSelection;
use super::peer::{
    ensure_entity_id, ensure_relay_state, ensure_sso_response_binding, idp_engine_at, selected_acs,
};
use super::{AttributeAuthorityPeer, ForceAuthn, SamlError, StartSso};

fn ensure_required_authn_context(
    required: Option<&[AuthnContextReference]>,
    session: &SsoSession,
) -> Result<(), SamlError> {
    let Some(expected) = required else {
        return Ok(());
    };
    let actual: Vec<AuthnContextReference> = session
        .authn_statements()
        .iter()
        .flat_map(|statement| {
            let context = statement.authn_context();
            context
                .class_reference()
                .into_iter()
                .chain(context.declaration_reference())
                .cloned()
        })
        .collect();
    if actual.iter().any(|reference| expected.contains(reference)) {
        return Ok(());
    }
    Err(SamlError::AuthnContextMismatch {
        expected: expected.to_vec(),
        actual,
    })
}

pub(super) fn session_from_verified_flow(
    result: FlowResultWithSignatureEvidence,
    relay_state: Option<RelayState>,
) -> Result<ParsedSsoSession, SamlError> {
    let FlowResultWithSignatureEvidence {
        root,
        flow_result,
        verified_xml_signatures: evidence,
        assertion_digest,
        ..
    } = result;
    let root = root.ok_or(SamlError::AssertionMissing);
    let verified_xml_signatures = evidence
        .into_iter()
        .filter_map(|signature| {
            VerifiedXmlSignature::from_verified_coverage(
                signature.algorithm_uri().to_string(),
                signature.response_covered(),
                signature.assertion_directly_covered(),
            )
        })
        .collect();
    let mut parsed =
        ParsedSsoSession::from_response(root, flow_result, verified_xml_signatures, relay_state)?;
    parsed.session.assertion_digest = assertion_digest;
    Ok(parsed)
}

struct ResponseParseInput {
    binding: Binding,
    request: HttpRequest,
    signed_destination: SignedMessageDestination,
}

impl ResponseParseInput {
    fn try_new(
        idp: &IdpDescriptor,
        input: Inbound<SsoResponse>,
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        let (delivered, resolved) = match input.transport {
            Transport::Artifact {
                delivered,
                resolved,
            } => (delivered, resolved),
            Transport::Soap { .. } => {
                return Err(SamlError::UnsupportedBinding {
                    binding: Binding::Soap,
                })
            }
            Transport::Redirect { .. } | Transport::Post { .. } | Transport::SimpleSign { .. } => {
                return Ok(Self {
                    binding: input.binding(),
                    request: input.into_http_request(limits)?,
                    signed_destination: SignedMessageDestination::Required,
                });
            }
        };
        if resolved.identity_provider() != idp.entity_id().as_str() {
            return Err(SamlError::issuer_mismatch(
                idp.entity_id().as_str(),
                Some(resolved.identity_provider()),
            ));
        }
        if resolved.artifact() != delivered.artifact().as_str() {
            return Err(SamlError::Invalid(
                "resolved message does not belong to the delivered artifact".into(),
            ));
        }
        if resolved.local_name() != "Response" {
            return Err(SamlError::ProtocolProfile(
                "artifact must resolve to a protocol Response".into(),
            ));
        }
        Ok(Self {
            binding: Binding::Post,
            request: HttpRequest::post(vec![(
                crate::constants::url_params::SAML_RESPONSE.into(),
                crate::binding::encode_base64(resolved.xml().as_bytes()),
            )]),
            signed_destination: SignedMessageDestination::Optional,
        })
    }

    fn options<'a>(
        &self,
        validation: &SamlValidationContext<'_>,
        expected_recipient: &'a str,
    ) -> LoginResponseParseOptions<'a> {
        LoginResponseParseOptions::at(validation.now(), validation.clock_skew())
            .signed_destination(self.signed_destination)
            .expected_recipient(expected_recipient)
    }
}

/// A SAML service provider built from an [`SpConfig`].
///
/// It starts and finishes Web Browser SSO, single logout, artifact
/// resolution, and name identifier management with the identity providers it
/// is given as [`IdpDescriptor`]s. It can also query an [`AttributeAuthority`].
#[derive(Debug)]
pub struct ServiceProvider {
    pub(super) config: SpConfig,
    pub(super) clock: ProviderClock,
}

impl ServiceProvider {
    /// A service provider that runs on `config` and reads [`SystemTime::now`].
    ///
    /// [`SpConfigBuilder::build`](crate::SpConfigBuilder::build) has already
    /// validated `config`, so this cannot fail.
    pub fn new(config: SpConfig) -> Self {
        Self {
            config,
            clock: ProviderClock::default(),
        }
    }

    /// Replace the time source this provider reads, [`SystemTime::now`] by
    /// default.
    ///
    /// Each operation with an IdP that takes no [`SamlValidationContext`] reads
    /// `clock` once and checks the IdP's metadata `validUntil` at that instant.
    /// An attribute query reads the clock and checks the authority's metadata
    /// when you create the query and again when you finish it.
    ///
    /// Every operation writes the `IssueInstant` of the message it sends
    /// from `clock`. An operation that takes a context checks what it
    /// receives at [`SamlValidationContext::now`], so build each context from
    /// the same time source. A closure can read a shared test clock without
    /// sleeps.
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

    /// Read this provider's [configured clock](Self::with_clock).
    ///
    /// Use it to build a [validation context](SamlValidationContext::with_cache)
    /// or set a pending request deadline on the same clock as outgoing messages.
    pub fn now(&self) -> SystemTime {
        self.clock.now()
    }

    /// Select an authority you trust for the subject and attribute you want to query.
    ///
    /// The SP applies its XML signature profile to signed replies.
    /// Use [`AttributeAuthority::query`] or [`AttributeAuthority::query_many`]
    /// to supply your own requester and times.
    ///
    /// # Examples
    ///
    /// ```
    /// # use saml_rs::{Attribute, AttributeAuthority, NameId, SamlError, ServiceProvider, SoapChannel, SoapRequest};
    /// # fn mail(sp: &ServiceProvider, authority: &AttributeAuthority, subject: NameId,
    /// #     post_mtls: impl FnOnce(&SoapRequest) -> Result<(String, SoapChannel), SamlError>,
    /// # ) -> Result<Option<Attribute>, SamlError> {
    /// let peer = sp.attribute_authority(authority);
    /// let query = peer.query(subject, "urn:oid:0.9.2342.19200300.100.1.3")?;
    /// let (envelope, channel) = post_mtls(query.request())?;
    /// query.finish(&envelope, channel)
    /// # }
    /// ```
    pub fn attribute_authority<'a>(
        &'a self,
        authority: &'a AttributeAuthority,
    ) -> AttributeAuthorityPeer<'a> {
        AttributeAuthorityPeer {
            requester: self.config.entity_id(),
            clock: &self.clock,
            profile: self.config.validation().xml_signatures,
            authority,
        }
    }

    fn discovery_service(&self) -> Result<&crate::DiscoveryService, SamlError> {
        self.config
            .metadata()
            .discovery_service()
            .ok_or_else(|| SamlError::Invalid("no discovery service configured".into()))
    }

    /// Redirect the browser to this GET URL for interactive single-IdP discovery.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] unless you set a [discovery service](crate::ServiceProviderBuilder::discovery_service).
    pub fn discovery_request(&self) -> Result<String, SamlError> {
        Ok(self.discovery_service()?.request(self.config.entity_id()))
    }

    /// Read the untrusted IdP hint from the raw GET query after the first `?`.
    ///
    /// On `None`, stop discovery. Look up a selection only in configured peers,
    /// or use [`Self::discovered_idp`] with your metadata aggregate.
    /// Never fetch the returned identifier. Pass the matching peer to [`Self::start_sso`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if discovery is disabled or the selection
    /// is repeated, blank or invalid UTF-8.
    pub fn discovery_response(&self, query: &str) -> Result<Option<crate::EntityId>, SamlError> {
        self.discovery_service()?.response(query)
    }

    /// Resolve the raw discovery callback query against only the supplied aggregate.
    ///
    /// Returns `None` when the user made no selection. The identifier is an
    /// unauthenticated hint and is never fetched. Supply an aggregate you trust.
    /// The lookup preserves its trust policy and leaves expiry checks to the login flow.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::discovery_response`] errors and
    /// [`MetadataAggregate::idp_descriptor`] errors, including unknown or duplicate IDs.
    pub fn discovered_idp(
        &self,
        query: &str,
        peers: &MetadataAggregate,
    ) -> Result<Option<IdpDescriptor>, SamlError> {
        self.discovery_response(query)?
            .map(|id| peers.idp_descriptor(&id))
            .transpose()
    }

    /// Suggest one current IdP for the user to confirm (Profiles §4.3.4).
    ///
    /// Pass all raw `_saml_idp` values before URL decoding and only the
    /// trusted peers allowed for this login. A cookie proves neither an
    /// authenticated session nor permission to access a tenant.
    ///
    /// Ask the user to choose on `None`. This includes missing or repeated
    /// cookies, values over 8192 bytes, malformed or multiple entries, and
    /// any lookup or validity failure. The SP checks metadata expiry with
    /// its clock. The cookie itself carries no timestamp.
    pub fn suggested_idp_from_cookie(
        &self,
        values: &[&str],
        peers: &MetadataAggregate,
    ) -> Option<IdpDescriptor> {
        let id = crate::discovery::single_cookie_id(values)?;
        let idp = peers.idp_descriptor(&id).ok()?;
        idp.ensure_valid_at(self.now()).ok()?;
        Some(idp)
    }

    /// Local SP metadata XML.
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

    pub(crate) fn engine(&self) -> &sp::Engine {
        &self.config.engine
    }

    /// Check which local assertion consumer a login will select before issuing a request.
    ///
    /// # Errors
    /// Returns an error if the endpoint is missing or its binding conflicts with the index.
    pub fn selected_acs(&self, options: &StartSso) -> Result<AcsEndpoint, SamlError> {
        selected_acs(self.engine(), options.response_binding, options.acs_index)
    }

    /// Start SP-initiated Web SSO.
    ///
    /// For [`StartSso::artifact`], use [`Self::start_sso_artifact`] instead.
    /// This method rejects artifact delivery with [`SamlError::Invalid`].
    ///
    /// The request goes to the identity provider's first `SingleSignOnService`
    /// for the binding with an `https` `Location`. When none is `https`, it
    /// goes to the first one for the binding, even an `http` one.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MissingMetadata`] when the identity provider
    /// publishes no `SingleSignOnService` for the binding. When none for the
    /// binding is `https` and [`StartSso::require_https`] is selected, the
    /// first endpoint decides the error: [`SamlError::ProtocolProfile`] for a
    /// URL that is not `https`, [`SamlError::Invalid`] for a value that is not
    /// a URL.
    /// Returns [`SamlError::Invalid`] for invalid [`StartSso::scoping`] values,
    /// including relative URIs and a `GetComplete` without providers.
    /// Returns [`SamlError`] when relay state is invalid, the IdP metadata
    /// cannot be parsed or trusted, the requested ACS is missing or conflicts
    /// with the selected binding, a requested authentication reference is not an absolute URI,
    /// [`StartSso::require_exact_authn_context`] is repeated, uses a non-exact
    /// comparison, or is combined with [`StartSso::requested_authn_context`],
    /// `ProviderName` contains invalid XML characters or no non-whitespace
    /// character, the requested
    /// [`StartSso::sp_name_qualifier`] is invalid or cannot be combined with
    /// the configured NameID format, [`StartSso::omit_name_id_policy`] or
    /// [`StartSso::require_subject`], the requested identifier is invalid, or request creation fails
    /// because required metadata, signing keys, or supported bindings are unavailable.
    /// Returns [`SamlError::SignedContentOnRedirect`] for
    /// [`StartSso::redirect`] when a [`StartSso::extension`] element holds an
    /// XML signature. Returns [`SamlError::Invalid`] for a request signed on
    /// HTTP-POST with exclusive canonicalization, the default reference
    /// transform, when an `xsi:type` prefix in a [`StartSso::extension`]
    /// element holds U+1680 OGHAM SPACE MARK.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{
    ///     AcsEndpoint, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, MetadataTrustPolicy,
    ///     RelayState, ServiceProvider, SpConfig, SsoEndpoint, StartSso,
    /// };
    ///
    /// # fn main() -> Result<(), saml_rs::SamlError> {
    /// # if cfg!(not(crypto)) { return Ok(()); }
    /// let sp_config = SpConfig::builder(EntityId::try_new("https://sp.example.com/metadata")?, AcsEndpoint::post("https://sp.example.com/acs")?)
    ///     .build()?;
    /// let idp_config = IdpConfig::builder(EntityId::try_new("https://idp.example.com/metadata")?, SsoEndpoint::redirect("https://idp.example.com/sso")?)
    ///     .build()?;
    ///
    /// let sp = ServiceProvider::new(sp_config);
    /// let idp = IdentityProvider::new(idp_config);
    /// let idp = IdpDescriptor::from_metadata_xml(
    ///     EntityId::try_new("https://idp.example.com/metadata")?,
    ///     idp.metadata_xml(),
    ///     MetadataTrustPolicy::Unverified,
    /// )?;
    /// let relay_state = RelayState::try_new("state")?;
    /// let started = sp.start_sso(&idp, StartSso::redirect().relay_state(relay_state))?;
    ///
    /// let redirect_url = started.outbound.redirect_url()?;
    /// # let _ = redirect_url;
    /// # Ok(()) }
    /// ```
    pub fn start_sso(
        &self,
        idp: &IdpDescriptor,
        options: StartSso,
    ) -> Result<Started<AuthnRequest>, SamlError> {
        let super::options::RequestDelivery::Browser(binding) = options.delivery else {
            return Err(SamlError::Invalid(
                "request artifacts require start_sso_artifact and a store".into(),
            ));
        };
        self.start_request(idp, binding.into(), options, |context, _| {
            Outbound::<AuthnRequest>::from_context(context)
        })
    }

    pub(super) fn start_request(
        &self,
        idp: &IdpDescriptor,
        binding: Binding,
        options: StartSso,
        deliver: impl FnOnce(
            crate::entity::BindingContext,
            Option<RelayState>,
        ) -> Result<Outbound<AuthnRequest>, SamlError>,
    ) -> Result<Started<AuthnRequest>, SamlError> {
        if let Some(relay_state) = &options.relay_state {
            relay_state.ensure_sendable()?;
        }
        let requested_authn_context = match &options.authn_context {
            AuthnContextSelection::None => None,
            AuthnContextSelection::Requested(context) => Some(context),
            AuthnContextSelection::RequiredExact(context) => {
                if context.comparison() != AuthnContextComparison::Exact {
                    return Err(SamlError::Invalid(
                        "require_exact_authn_context requires RequestedAuthnContext with exact comparison".into(),
                    ));
                }
                Some(context)
            }
            AuthnContextSelection::Conflict => {
                return Err(SamlError::Invalid(
                    "require_exact_authn_context must be the only authentication context selection"
                        .into(),
                ));
            }
        };
        let now = self.now();
        let peer_idp = idp_engine_at(idp, now)?;
        let acs = self.selected_acs(&options)?;
        let response_binding = acs.binding();
        let raw_options = LoginRequestOptions {
            relay_state: options.relay_state.as_ref().map(RelayState::as_str),
            force_authn: options.force_authn.map(ForceAuthn::as_bool),
            assertion_consumer_service_index: options.acs_index,
            assertion_consumer_service_url: Some(acs.location().as_str()),
            omit_acs_url: options.omit_acs_url,
            response_binding: Some(Binding::from(response_binding)),
            endpoint_transport: options.transport,
        };
        let context = self.engine().create_typed_login_request(
            peer_idp,
            now,
            binding,
            &raw_options,
            &AuthnRequestPreferences {
                spid_issuer: options.spid_issuer,
                is_passive: options.passive.map(super::IsPassive::as_bool),
                provider_name: options.provider_name.as_deref(),
                required_subject: options.required_subject.as_ref(),
                omit_name_id_policy: options.omit_name_id_policy,
                sp_name_qualifier: options.sp_name_qualifier.as_ref().map(EntityId::as_str),
                attribute_consuming_service_index: options.attribute_consuming_service_index,
                requested_authn_context,
                scoping: options.scoping.as_deref(),
                extensions: &options.extensions,
            },
        )?;
        let outbound = deliver(context, options.relay_state.clone())?;
        let pending = PendingAuthnRequest::new(
            outbound.id().clone(),
            options.relay_state,
            idp.entity_id().clone(),
            acs,
            options.required_subject,
            if let AuthnContextSelection::RequiredExact(context) = options.authn_context {
                Some(context.into_references())
            } else {
                None
            },
        );
        Ok(Started { pending, outbound })
    }

    /// Finish SP-initiated SSO using stored pending AuthnRequest state.
    ///
    /// With [`StartSso::require_subject`], a missing or different identifier
    /// in the selected assertion returns [`SamlError::ProtocolProfile`].
    ///
    /// This accepts the response without applying an outstanding logout. Use
    /// [`Self::finish_sso_with_outstanding_logout`] to reject a later assertion
    /// that matches one.
    ///
    /// The service provider verifies every signature on the response and its
    /// assertions, including any embedded signatures on HTTP-POST-SimpleSign.
    /// With a decryption credential, it decrypts each `EncryptedAssertion`
    /// and checks the decrypted assertion as a plaintext one, so an unsigned
    /// response needs a signature on each assertion, inside its encryption
    /// for an encrypted one. Without a decryption credential, it neither
    /// decrypts nor uses an `EncryptedAssertion`, and the session and the
    /// assertion checks below use only the plaintext assertions.
    ///
    /// The session reads the assertion that [`SsoSession`] describes. Its
    /// bearer confirmation, audience, conditions, and session expiry decide
    /// whether the response is accepted. Every other assertion must name the
    /// same issuer and have its own `ID`. Its `Subject`, bearer confirmation,
    /// audience, conditions, and session expiry do not reject the response,
    /// and the session accessors read none of its values. With a replay
    /// cache, a deadline more than 48 hours ahead on any assertion, computed
    /// as below, rejects the response. A response holds at most 16 assertions.
    ///
    /// The bearer confirmation is accepted until its `NotOnOrAfter` or 24
    /// hours after the assertion's `IssueInstant`, whichever is earlier, plus
    /// the clock-skew allowance. `NotOnOrAfter` applies alone when the
    /// `IssueInstant` cannot be represented as a time on this platform. A
    /// deadline that, before the allowance, is more than 48 hours ahead leaves
    /// the confirmation unsatisfied.
    ///
    /// A present `Destination` and the bearer `Recipient` must name the
    /// assertion consumer that received the response. Supply that URL with
    /// [`SamlValidationContext::with_recipient_endpoint`]; it must be published
    /// for the pending request's binding. Without that URL, validation uses
    /// the location in [`PendingAuthnRequest::acs`], even when the request
    /// omitted the ACS URL. An application whose assertion
    /// consumers differ in what they grant compares the location of
    /// [`PendingAuthnRequest::acs`] with its handler's URL itself.
    ///
    /// HTTP-POST, and an HTTP-POST-SimpleSign response without a `Signature`
    /// field, require [`crate::ReplayPolicy::RequireCache`]. After response
    /// parsing and verification, a missing cache returns
    /// [`SamlError::ReplayCacheRequired`]. A storage failure returns
    /// [`SamlError::ReplayCacheUnavailable`].
    ///
    /// A response delivered as an HTTP-Artifact is passed as
    /// [`Inbound::artifact`], after [`Self::resolve_artifact`]. It needs
    /// an XML signature on the `Response` or on each assertion, as an
    /// HTTP-POST response does. So does an HTTP-POST-SimpleSign response
    /// without a `Signature` field.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the response does not match the pending
    /// request, including issuer, binding, relay state, destination, recipient,
    /// `InResponseTo`, or required authentication context mismatches; when an
    /// artifact input pairs the artifact with a message resolved from another
    /// artifact or another identity provider; when XML, signature, certificate
    /// trust, audience, condition, or time validation fails; when no bearer
    /// assertion has an `AuthnStatement` ([`SamlError::ProtocolProfile`]); when the
    /// assertions do not share one issuer, or repeat an `ID`, or when an
    /// unsigned response carries several assertions, a decrypted one
    /// included, and at least one of them is covered by a verified signature
    /// while another is not ([`SamlError::PotentialWrappingAttack`]); when it
    /// holds more than 16 assertions ([`SamlError::LimitExceeded`]); or when
    /// replay
    /// validation fails. When `pending` carries
    /// [`PendingAuthnRequest::required_authn_context`], returns
    /// [`SamlError::AuthnContextMismatch`] unless a validated `AuthnStatement`
    /// of the consumed assertion carries a matching class or declaration
    /// reference. See [`crate::ReplayCache`] for replay storage errors. A status
    /// other than `Success` returns [`SamlError::StatusNotSuccess`] once all present
    /// signatures verify and the issuer and destination checks pass. An error
    /// response can omit `InResponseTo`. If present, it must match the pending
    /// request ID. An error response can be unsigned. Its operator diagnostic
    /// requires a signature over the response, a matching `InResponseTo`,
    /// and the pending request's `RelayState` if it carried one. A successful
    /// HTTP-Artifact response, or HTTP-POST-SimpleSign response without
    /// `Signature`, with no XML signature on the `Response` or on each
    /// assertion returns [`SamlError::SignatureMissing`].
    /// Returns [`SamlError::RecipientEndpointNotPublished`] when the supplied
    /// recipient endpoint is not an assertion consumer published for the
    /// pending request's binding.
    /// An `Attribute` without an unqualified `Name`, and an `AttributeValue`
    /// whose `xsi:nil` is not an `xs:boolean` or is true on an element with
    /// content, return [`SamlError::ProtocolProfile`]. A consumed assertion
    /// whose `Subject` names the principal with a `BaseID`, or with an
    /// `EncryptedID` that was not decrypted because no decryption key is
    /// configured, returns [`SamlError::Unsupported`]. So does a consumed
    /// assertion with an `EncryptedAttribute` in an `AttributeStatement` when
    /// no decryption key is configured. A `Subject` without a `NameID` that
    /// has a
    /// child other than `SubjectConfirmation`, `BaseID`, or `EncryptedID`
    /// returns [`SamlError::ProtocolProfile`], and so does an `EncryptedID`
    /// whose plaintext is not one `NameID` with a character other than XML
    /// whitespace. An encrypted element that [`crate::XmlEncryptionPolicy`]
    /// refuses returns the error that the policy names. The `Conditions` time
    /// window returns
    /// [`SamlError::TimeWindowInvalid`] when both bounds are present and
    /// `NotBefore` is at or after `NotOnOrAfter`. The same bounds in bearer
    /// `SubjectConfirmationData` leave that confirmation unsatisfied.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     FormField, IdpDescriptor, Inbound, PendingAuthnRequest, ReplayPolicy,
    ///     SamlValidationContext, ServiceProvider,
    /// };
    /// use std::time::SystemTime;
    ///
    /// # fn finish(
    /// #     sp: &ServiceProvider,
    /// #     idp: &IdpDescriptor,
    /// #     pending: &PendingAuthnRequest,
    /// #     fields: Vec<FormField>,
    /// #     replay_cache: &mut dyn saml_rs::ReplayCache,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::RequireCache(replay_cache),
    /// );
    /// let input = Inbound::post(fields);
    /// let session = sp.finish_sso(idp, pending, input, validation)?;
    ///
    /// let display_id = session.name_id_value();
    /// # let _ = display_id;
    /// # Ok(()) }
    /// ```
    ///
    /// A pending logout request cannot complete SSO.
    ///
    /// ```compile_fail
    /// use saml_rs::{
    ///     IdpDescriptor, Inbound, PendingLogoutRequest, SamlValidationContext, ServiceProvider,
    ///     SsoResponse,
    /// };
    ///
    /// fn wrong(
    ///     sp: &ServiceProvider,
    ///     idp: &IdpDescriptor,
    ///     pending: &PendingLogoutRequest,
    ///     input: Inbound<SsoResponse>,
    ///     validation: SamlValidationContext<'_>,
    /// ) -> Result<(), saml_rs::SamlError> {
    ///     let _ = sp.finish_sso(idp, pending, input, validation)?;
    ///     Ok(())
    /// }
    /// ```
    pub fn finish_sso(
        &self,
        idp: &IdpDescriptor,
        pending: &PendingAuthnRequest,
        input: Inbound<SsoResponse>,
        validation: SamlValidationContext<'_>,
    ) -> Result<SsoSession, SamlError> {
        self.finish_sso_with_outstanding_logout(idp, pending, input, validation, &[])
    }

    /// Finish SP-initiated SSO and apply all outstanding logouts.
    ///
    /// Pass all [outstanding logouts](OutstandingLogout) for the IdP. An empty
    /// slice skips this check. If any unexpired record matches, the SP rejects
    /// the sign-in and still records the assertion ID in the replay cache.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::AssertionMatchesOutstandingLogout`] when any logout
    /// matches. Also returns the errors documented on [`Self::finish_sso`].
    pub fn finish_sso_with_outstanding_logout(
        &self,
        idp: &IdpDescriptor,
        pending: &PendingAuthnRequest,
        input: Inbound<SsoResponse>,
        mut validation: SamlValidationContext<'_>,
        outstanding_logouts: &[OutstandingLogout],
    ) -> Result<SsoSession, SamlError> {
        let session = self.parsed_sso_session(idp, pending, input, &validation)?;
        self.finish_validated_session(session, &mut validation, outstanding_logouts, Some(pending))
    }

    /// Accept an IdP-initiated SSO response explicitly.
    ///
    /// This accepts the response without applying an outstanding logout. Use
    /// [`Self::accept_unsolicited_sso_with_outstanding_logout`] to reject a
    /// later assertion that matches one.
    ///
    /// The same signature and replay checks apply as in [`Self::finish_sso`].
    ///
    /// A present `Destination` and the bearer `Recipient` must name the
    /// assertion consumer that received the response. Supply that URL with
    /// [`SamlValidationContext::with_recipient_endpoint`]; it must be published
    /// for the incoming binding. When omitted, the expected URL is this service
    /// provider's default assertion consumer for the incoming binding, and the
    /// default HTTP-Artifact consumer for a [`Inbound::artifact`] response.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{FormField, IdpDescriptor, Inbound, ReplayPolicy, SamlValidationContext, ServiceProvider};
    /// use std::time::SystemTime;
    ///
    /// # fn accept(
    /// #     sp: &ServiceProvider,
    /// #     idp: &IdpDescriptor,
    /// #     form_fields: Vec<FormField>,
    /// #     replay_cache: &mut dyn saml_rs::ReplayCache,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let validation = SamlValidationContext::new(
    ///     SystemTime::now(),
    ///     ReplayPolicy::RequireCache(replay_cache),
    /// );
    /// let session = sp.accept_unsolicited_sso(
    ///     idp,
    ///     Inbound::post(form_fields),
    ///     validation,
    /// )?;
    /// let issuer = session.issuer().as_str();
    /// # let _ = issuer;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the browser binding is not valid for SSO
    /// responses, `RelayState` exceeds
    /// [`MAX_RECEIVED_RELAY_STATE_BYTES`](crate::MAX_RECEIVED_RELAY_STATE_BYTES),
    /// the IdP metadata cannot be parsed or trusted, XML parsing or signature
    /// verification fails, destination, recipient, audience, condition, or
    /// time validation fails, no bearer assertion has an `AuthnStatement`
    /// ([`SamlError::ProtocolProfile`]),
    /// the assertions do not share one issuer or repeat an `ID`, or an
    /// unsigned response carries several assertions and at least one of them
    /// is covered by a verified signature while another is not
    /// ([`SamlError::PotentialWrappingAttack`]), or replay
    /// validation fails. After response parsing and verification, HTTP-POST,
    /// or HTTP-POST-SimpleSign without a `Signature` field, returns
    /// [`SamlError::ReplayCacheRequired`] if the cache is absent. Returns
    /// [`SamlError::InResponseToMismatch`] when a successful response carries an
    /// `InResponseTo` attribute, including an empty one. A bearer
    /// `SubjectConfirmationData` that carries one leaves its confirmation
    /// unsatisfied. When no other bearer confirmation of the selected assertion
    /// is satisfied, returns [`SamlError::SubjectConfirmationInvalid`] with the
    /// reason of the last confirmation checked. A status
    /// other than `Success` returns
    /// [`SamlError::StatusNotSuccess`] once all present signatures verify and
    /// the issuer and destination checks pass. An error response can be
    /// unsigned. Its operator diagnostic requires a signature over the response
    /// and an absent `InResponseTo`.
    /// Returns [`SamlError::RecipientEndpointNotPublished`] when
    /// the supplied recipient endpoint is not an assertion consumer published
    /// for the incoming binding. An `Attribute` without an unqualified `Name`
    /// returns [`SamlError::ProtocolProfile`]. The attribute value,
    /// `EncryptedAttribute`, assertion `Subject`, and time window rules are the
    /// same as for [`Self::finish_sso`].
    pub fn accept_unsolicited_sso(
        &self,
        idp: &IdpDescriptor,
        input: Inbound<SsoResponse>,
        validation: SamlValidationContext<'_>,
    ) -> Result<SsoSession, SamlError> {
        self.accept_unsolicited_sso_with_outstanding_logout(idp, input, validation, &[])
    }

    /// Accept an IdP-initiated HTTP-POST response from a configured identity provider.
    ///
    /// The resolver receives the exact, unauthenticated entity ID from the
    /// response issuer, also one that is not a URI or is longer than 1024
    /// characters. When an unsigned response omits its issuer and contains
    /// only plaintext assertions, each assertion must name the same issuer.
    /// Use the ID only to select a descriptor from an existing trust
    /// configuration. The normal unsolicited SSO checks authenticate the response
    /// or its assertions with that descriptor before returning a session.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{collections::HashMap, time::SystemTime};
    /// use saml_rs::{
    ///     FormField, IdpDescriptor, InMemoryReplayCache, Inbound, ReplayPolicy,
    ///     SamlError, SamlValidationContext, ServiceProvider, SsoSession,
    /// };
    ///
    /// fn receive_login(
    ///     sp: &ServiceProvider,
    ///     trusted_idps: &HashMap<String, IdpDescriptor>,
    ///     fields: Vec<FormField>,
    ///     replay_cache: &mut InMemoryReplayCache,
    /// ) -> Result<SsoSession, SamlError> {
    ///     let validation =
    ///         SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(replay_cache));
    ///     sp.accept_unsolicited_sso_with_resolver(
    ///         Inbound::post(fields),
    ///         validation,
    ///         |issuer| trusted_idps.get(issuer),
    ///     )
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::UnsupportedBinding`] for bindings other than
    /// HTTP-POST and [`SamlError::IdpResolution`] when the issuer is missing,
    /// ambiguous, invalid, or absent from the resolver. Returns
    /// [`SamlError::IssuerMismatch`] if the returned descriptor has a different
    /// entity ID. The validation errors of [`Self::accept_unsolicited_sso`]
    /// also apply.
    pub fn accept_unsolicited_sso_with_resolver<'idp>(
        &self,
        input: Inbound<SsoResponse>,
        mut validation: SamlValidationContext<'_>,
        resolve_idp: impl FnOnce(&str) -> Option<&'idp IdpDescriptor>,
    ) -> Result<SsoSession, SamlError> {
        let binding = input.binding();
        if binding != Binding::Post {
            return Err(SamlError::UnsupportedBinding { binding });
        }
        let relay_state = input.unverified_relay_state()?;
        let engine = self.engine();
        let request = input.into_http_request(engine.setting.xml_limits)?;
        let mut received = engine.decode_login_response(binding, request)?;
        let issuer =
            issuer_for_idp_resolution(received.root_for_resolution(engine.setting.xml_limits)?)?;
        let idp = resolve_idp(issuer).ok_or(SamlError::IdpResolution {
            reason: IdpResolutionReason::UnknownEntityId,
        })?;
        if issuer != idp.entity_id().as_str() {
            return Err(SamlError::issuer_mismatch(
                idp.entity_id().as_str(),
                Some(issuer),
            ));
        }
        let peer_idp = Peer::from_idp(idp, validation.now())?;
        let binding = SsoResponseBinding::Post;
        let expected_recipient = self.unsolicited_recipient(binding, &validation)?;
        let session = self.validate_unsolicited_response(
            peer_idp,
            received,
            LoginResponseParseOptions::at(validation.now(), validation.clock_skew())
                .expected_recipient(&expected_recipient),
            binding,
            relay_state,
            &validation,
        )?;
        self.finish_validated_session(session, &mut validation, &[], None)
    }

    /// Accept an IdP-initiated SSO response and apply all outstanding logouts.
    ///
    /// Uses the same matching and replay rules as
    /// [`Self::finish_sso_with_outstanding_logout`].
    ///
    /// # Errors
    ///
    /// Returns the errors documented on [`Self::finish_sso_with_outstanding_logout`]
    /// and [`Self::accept_unsolicited_sso`].
    pub fn accept_unsolicited_sso_with_outstanding_logout(
        &self,
        idp: &IdpDescriptor,
        input: Inbound<SsoResponse>,
        mut validation: SamlValidationContext<'_>,
        outstanding_logouts: &[OutstandingLogout],
    ) -> Result<SsoSession, SamlError> {
        let session = self.parsed_unsolicited_session(idp, input, &validation)?;
        self.finish_validated_session(session, &mut validation, outstanding_logouts, None)
    }

    pub(super) fn finish_validated_session(
        &self,
        parsed: ParsedSsoSession,
        validation: &mut SamlValidationContext<'_>,
        outstanding_logouts: &[OutstandingLogout],
        pending: Option<&PendingAuthnRequest>,
    ) -> Result<SsoSession, SamlError> {
        let session = &parsed.session;
        let mut matches_outstanding_logout = false;
        for logout in outstanding_logouts {
            if logout.matches_unexpired(session, validation)? {
                matches_outstanding_logout = true;
                break;
            }
        }
        if let Some(pending) = pending.filter(|_| !matches_outstanding_logout) {
            ensure_required_authn_context(pending.required_authn_context(), session)?;
            if let Some(expected) = pending.required_subject()
                && !session
                    .name_id()
                    .is_some_and(|actual| expected.strongly_matches(actual))
            {
                return Err(SamlError::ProtocolProfile(
                    "the selected assertion must carry the requested subject NameID".into(),
                ));
            }
        }
        parsed.check_and_store_replay(validation, self.engine().setting.xml_limits)?;
        if matches_outstanding_logout {
            return Err(SamlError::AssertionMatchesOutstandingLogout);
        }
        Ok(parsed.session)
    }

    fn parsed_sso_session(
        &self,
        idp: &IdpDescriptor,
        pending: &PendingAuthnRequest,
        input: Inbound<SsoResponse>,
        validation: &SamlValidationContext<'_>,
    ) -> Result<ParsedSsoSession, SamlError> {
        ensure_entity_id(pending.idp_entity_id(), idp.entity_id())?;
        ensure_sso_response_binding(input.binding(), pending.acs().binding())?;
        let relay_state = input.unverified_relay_state()?;
        let peer_idp = Peer::from_idp(idp, validation.now())?;
        let expected_recipient = self.solicited_recipient(pending.acs(), validation)?;
        let parse = ResponseParseInput::try_new(idp, input, self.engine().setting.xml_limits)?;
        let options = parse.options(validation, &expected_recipient);
        let parsed = self.engine().parse_login_response_with_request_id_at(
            peer_idp,
            self.engine()
                .decode_login_response(parse.binding, parse.request)?,
            pending.request_id().as_str(),
            options,
        );
        let relay_state_check = ensure_relay_state(pending.relay_state(), relay_state.as_ref());
        let flow = parsed.map_err(|error| match relay_state_check {
            Ok(()) => error,
            Err(_) => error.with_status_message(None),
        })?;
        relay_state_check?;
        validation.check_sso_replay_policy(pending.acs().binding(), &flow)?;
        session_from_verified_flow(flow, relay_state)
    }

    fn parsed_unsolicited_session(
        &self,
        idp: &IdpDescriptor,
        input: Inbound<SsoResponse>,
        validation: &SamlValidationContext<'_>,
    ) -> Result<ParsedSsoSession, SamlError> {
        let relay_state = input.unverified_relay_state()?;
        let binding = SsoResponseBinding::try_from(input.binding())?;
        let peer_idp = Peer::from_idp(idp, validation.now())?;
        let expected_recipient = self.unsolicited_recipient(binding, validation)?;
        let parse = ResponseParseInput::try_new(idp, input, self.engine().setting.xml_limits)?;
        let options = parse.options(validation, &expected_recipient);
        self.validate_unsolicited_response(
            peer_idp,
            self.engine()
                .decode_login_response(parse.binding, parse.request)?,
            options,
            binding,
            relay_state,
            validation,
        )
    }

    fn solicited_recipient(
        &self,
        requested: &AcsEndpoint,
        validation: &SamlValidationContext<'_>,
    ) -> Result<String, SamlError> {
        match validation.recipient_endpoint() {
            Some(_) => validation.resolve_recipient_endpoint(
                self.engine()
                    .metadata
                    .assertion_consumer_service_locations(Binding::from(requested.binding())),
            ),
            None => Ok(requested.location().as_str().to_string()),
        }
    }

    fn unsolicited_recipient(
        &self,
        binding: SsoResponseBinding,
        validation: &SamlValidationContext<'_>,
    ) -> Result<String, SamlError> {
        let metadata = &self.engine().metadata;
        match validation.recipient_endpoint() {
            Some(_) => validation.resolve_recipient_endpoint(
                metadata.assertion_consumer_service_locations(Binding::from(binding)),
            ),
            None => metadata
                .assertion_consumer_location(Binding::from(binding))
                .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into())),
        }
    }

    fn validate_unsolicited_response(
        &self,
        peer_idp: Peer<'_>,
        received: ReceivedMessage,
        options: LoginResponseParseOptions<'_>,
        binding: SsoResponseBinding,
        relay_state: Option<RelayState>,
        validation: &SamlValidationContext<'_>,
    ) -> Result<ParsedSsoSession, SamlError> {
        let flow = self
            .engine()
            .parse_unsolicited_login_response_at(peer_idp, received, options)?;
        validation.check_sso_replay_policy(binding, &flow)?;
        session_from_verified_flow(flow, relay_state)
    }
}
