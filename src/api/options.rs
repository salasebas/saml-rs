use crate::browser::{ArtifactDelivery, LogoutBinding, SsoRequestBinding, SsoResponseBinding};
use crate::config::{EntityId, IdentifierEncryptionPolicy};
use crate::model::{
    ExtensionElement, NameId, PeerEndpointTransport, RelayState, RequestedAuthnContext,
};

pub use crate::model::{ForceAuthn, IsPassive};

#[derive(Debug, Clone)]
pub(super) enum AuthnContextSelection {
    None,
    Requested(RequestedAuthnContext),
    RequiredExact(RequestedAuthnContext),
    Conflict,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RequestDelivery {
    Browser(SsoRequestBinding),
    Artifact(ArtifactDelivery),
}

/// Options for starting SP-initiated Web SSO.
///
/// ```
/// use saml_rs::StartSso;
/// let _set_relay_state = StartSso::relay_state;
/// ```
///
/// A request for a transient identifier omits `AllowCreate`.
#[derive(Debug, Clone)]
pub struct StartSso {
    pub(super) delivery: RequestDelivery,
    pub(super) response_binding: Option<SsoResponseBinding>,
    pub(super) relay_state: Option<RelayState>,
    pub(super) force_authn: Option<ForceAuthn>,
    pub(super) acs_index: Option<u16>,
    pub(super) omit_acs_url: bool,
    pub(super) spid_issuer: bool,
    pub(super) attribute_consuming_service_index: Option<u16>,
    pub(super) passive: Option<IsPassive>,
    pub(super) provider_name: Option<String>,
    pub(super) required_subject: Option<NameId>,
    pub(super) omit_name_id_policy: bool,
    pub(super) sp_name_qualifier: Option<EntityId>,
    pub(super) scoping: Option<Box<crate::Scoping>>,
    pub(super) authn_context: AuthnContextSelection,
    pub(super) extensions: Vec<ExtensionElement>,
    pub(super) transport: PeerEndpointTransport,
}

impl StartSso {
    /// Start SSO with HTTP-Redirect AuthnRequest dispatch.
    pub fn redirect() -> Self {
        Self::new(RequestDelivery::Browser(SsoRequestBinding::Redirect))
    }

    /// Start SSO with HTTP-POST AuthnRequest dispatch.
    pub fn post() -> Self {
        Self::new(RequestDelivery::Browser(SsoRequestBinding::Post))
    }

    /// Start SSO with HTTP-POST-SimpleSign AuthnRequest dispatch.
    ///
    /// A request that the
    /// [`AuthnRequestSigningPolicy`](crate::AuthnRequestSigningPolicy) signs
    /// carries the `SigAlg` and `Signature` form fields, and the signature
    /// covers the request and its [`Self::relay_state`]. A request that the
    /// policy leaves unsigned has neither field.
    pub fn simple_sign() -> Self {
        Self::new(RequestDelivery::Browser(SsoRequestBinding::SimpleSign))
    }

    /// Deliver an artifact through [`crate::ServiceProvider::start_sso_artifact`].
    pub fn artifact(delivery: ArtifactDelivery) -> Self {
        Self::new(RequestDelivery::Artifact(delivery))
    }

    /// The browser delivery for a request artifact, if selected.
    pub fn artifact_delivery(&self) -> Option<ArtifactDelivery> {
        match self.delivery {
            RequestDelivery::Artifact(delivery) => Some(delivery),
            RequestDelivery::Browser(_) => None,
        }
    }

    fn new(delivery: RequestDelivery) -> Self {
        Self {
            delivery,
            response_binding: None,
            relay_state: None,
            force_authn: None,
            acs_index: None,
            omit_acs_url: false,
            spid_issuer: false,
            attribute_consuming_service_index: None,
            passive: None,
            provider_name: None,
            required_subject: None,
            omit_name_id_policy: false,
            sp_name_qualifier: None,
            scoping: None,
            authn_context: AuthnContextSelection::None,
            extensions: Vec::new(),
            transport: PeerEndpointTransport::default(),
        }
    }

    /// Refuse to send the AuthnRequest to an `http` endpoint.
    ///
    /// By default the request goes to the identity provider's first
    /// `SingleSignOnService` for the binding with an `https` `Location`, and
    /// to the first one when none is `https`. With this option,
    /// [`ServiceProvider::start_sso`](crate::ServiceProvider::start_sso)
    /// returns an error instead of using an `http` endpoint.
    pub fn require_https(mut self) -> Self {
        self.transport = PeerEndpointTransport::RequireHttps;
        self
    }

    /// Include the supplied [scope](crate::Scoping) unchanged. By default the request omits it.
    /// This does not select a peer or decrement the proxy count.
    pub fn scoping(mut self, scoping: crate::Scoping) -> Self {
        self.scoping = Some(Box::new(scoping));
        self
    }

    /// Set the expected SAML Response binding.
    pub fn response_binding(mut self, binding: SsoResponseBinding) -> Self {
        self.response_binding = Some(binding);
        self
    }

    /// Set the RelayState the AuthnRequest carries. The request carries none
    /// by default.
    ///
    /// [`ServiceProvider::finish_sso`](crate::ServiceProvider::finish_sso) requires the response
    /// to return it unchanged, or to return none when it is empty. A value longer than
    /// [`MAX_RELAY_STATE_BYTES`](crate::MAX_RELAY_STATE_BYTES) fails
    /// [`ServiceProvider::start_sso`](crate::ServiceProvider::start_sso).
    pub fn relay_state(mut self, relay_state: RelayState) -> Self {
        self.relay_state = Some(relay_state);
        self
    }

    /// Set the exact `ForceAuthn` value.
    pub fn force_authn(mut self, force_authn: ForceAuthn) -> Self {
        self.force_authn = Some(force_authn);
        self
    }

    /// Set `IsPassive`. When required, the IdP and user agent must not take
    /// visible control of the user interface. Omitted by default.
    pub fn passive(mut self, passive: IsPassive) -> Self {
        self.passive = Some(passive);
        self
    }

    /// Write the Italian SPID issuer on this authentication request.
    ///
    /// The default issuer has no attributes. SPID requires the entity format
    /// and a `NameQualifier` set here to the service provider's entity ID.
    /// This qualifier violates SAML Core §8.3.6. Other peers may reject it.
    /// This option changes neither the binding nor the signing policy.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::StartSso;
    ///
    /// let options = StartSso::post().spid_issuer();
    /// ```
    pub fn spid_issuer(mut self) -> Self {
        self.spid_issuer = true;
        self
    }

    /// Set the requester's human-readable `ProviderName`. Omitted by default.
    ///
    /// The name may contain any character XML 1.0 allows.
    /// [`ServiceProvider::start_sso`](crate::ServiceProvider::start_sso) returns
    /// [`SamlError::Invalid`](crate::SamlError::Invalid) for a name with a
    /// character XML 1.0 forbids, and for a name that is empty or has only
    /// spaces, tabs, carriage returns, and line feeds.
    pub fn provider_name(mut self, provider_name: impl Into<String>) -> Self {
        self.provider_name = Some(provider_name.into());
        self
    }

    /// Request a known account and require its exact identifier on return.
    ///
    /// Sends a plaintext `Subject` with this `NameID` and omits `NameIDPolicy`
    /// so the IdP cannot substitute another format. Do not combine this with
    /// [`Self::sp_name_qualifier`]. Put qualifiers on the identifier itself.
    /// Use a stable identifier from a trusted source. Some IdPs reject a
    /// requested subject. HTTP-Redirect exposes it in the URL.
    /// Starting login rejects a transient identifier or the special
    /// `encrypted` policy format with [`crate::SamlError::Invalid`].
    ///
    /// [`ServiceProvider::finish_sso`](crate::ServiceProvider::finish_sso)
    /// requires [`NameId::strongly_matches`]. Upgrade all consumers of pending
    /// requests before enabling this option. Older versions ignore it.
    pub fn require_subject(mut self, subject: NameId) -> Self {
        self.required_subject = Some(subject);
        self.omit_name_id_policy = true;
        self
    }

    /// Omit the entire `NameIDPolicy` for this login, including `AllowCreate`.
    ///
    /// By default the request includes a policy even without a configured format.
    /// Omission leaves metadata and response validation unchanged. The IdP may
    /// refuse a first login if it needs permission to create an identifier.
    /// Combining this with [`Self::sp_name_qualifier`] makes
    /// [`start_sso`](crate::ServiceProvider::start_sso) return [`SamlError::Invalid`](crate::SamlError::Invalid).
    pub fn omit_name_id_policy(mut self) -> Self {
        self.omit_name_id_policy = true;
        self
    }

    /// Set the SP or affiliation whose namespace the IdP uses for the `NameID`.
    ///
    /// The request omits `SPNameQualifier` by default. If set, the qualifier
    /// must be an absolute URI reference of at most 1024 characters with
    /// collapsed whitespace. [`ServiceProvider::start_sso`](crate::ServiceProvider::start_sso)
    /// returns [`SamlError::Invalid`](crate::SamlError::Invalid) for an invalid
    /// qualifier or when the configured NameID format is `entity`, since an
    /// issued entity identifier cannot carry a qualifier.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{EntityId, StartSso};
    ///
    /// # fn main() -> Result<(), saml_rs::SamlError> {
    /// let affiliation = EntityId::try_new("https://federation.example.com/research")?;
    /// let options = StartSso::post().sp_name_qualifier(affiliation);
    /// # let _ = options;
    /// # Ok(())
    /// # }
    /// ```
    pub fn sp_name_qualifier(mut self, qualifier: EntityId) -> Self {
        self.sp_name_qualifier = Some(qualifier);
        self
    }

    /// Set the contexts to request in preference order without local enforcement.
    ///
    /// Even an exact comparison only asks the identity provider to match.
    /// To check the response locally, use [`Self::require_exact_authn_context`]
    /// instead. [`crate::ServiceProvider::start_sso`] rejects both options together.
    pub fn requested_authn_context(mut self, context: RequestedAuthnContext) -> Self {
        self.authn_context = match self.authn_context {
            AuthnContextSelection::None | AuthnContextSelection::Requested(_) => {
                AuthnContextSelection::Requested(context)
            }
            AuthnContextSelection::RequiredExact(_) | AuthnContextSelection::Conflict => {
                AuthnContextSelection::Conflict
            }
        };
        self
    }

    /// Request these contexts from the identity provider and require an exact match locally.
    ///
    /// [`crate::ServiceProvider::finish_sso`] rejects the response unless a validated
    /// authentication statement in the consumed assertion matches one of
    /// the requested contexts exactly.
    ///
    /// [`crate::ServiceProvider::start_sso`] returns [`crate::SamlError::Invalid`]
    /// unless the comparison is [`crate::AuthnContextComparison::Exact`]. It also
    /// rejects repeated requirements and calls to [`Self::requested_authn_context`]
    /// in either order.
    /// The required references are stored in
    /// [`PendingAuthnRequest`](crate::PendingAuthnRequest) and preserved in its
    /// snapshot. Older releases ignore those snapshot fields when reading JSON,
    /// so upgrade every instance that can finish a login before enabling this
    /// option and drain or invalidate pending step-up logins before rolling
    /// back.
    pub fn require_exact_authn_context(mut self, context: RequestedAuthnContext) -> Self {
        self.authn_context = match self.authn_context {
            AuthnContextSelection::None => AuthnContextSelection::RequiredExact(context),
            AuthnContextSelection::Requested(_)
            | AuthnContextSelection::RequiredExact(_)
            | AuthnContextSelection::Conflict => AuthnContextSelection::Conflict,
        };
        self
    }

    /// Ask the IdP to use its registered default for the response binding.
    ///
    /// The request carries only `ProtocolBinding` unless [an index](Self::acs_index)
    /// is set, in which case it carries only the index. The pending request
    /// keeps the local default for the binding when no index is set. If the
    /// IdP uses a different registered endpoint, pass the receiving URL to
    /// [`crate::ServiceProvider::finish_sso`] with
    /// [`crate::SamlValidationContext::with_recipient_endpoint`].
    pub fn omit_acs_url(mut self) -> Self {
        self.omit_acs_url = true;
        self
    }

    /// Set the `AssertionConsumerServiceIndex` of the AuthnRequest.
    pub fn acs_index(mut self, acs_index: u16) -> Self {
        self.acs_index = Some(acs_index);
        self
    }

    /// Set the `AttributeConsumingServiceIndex` of the AuthnRequest. Omitted
    /// by default.
    ///
    /// The identity provider needs a trusted means to map the index to the
    /// attributes the service provider requests (Core §3.4.1). The means
    /// SAML defines is an `<AttributeConsumingService>` with that index in
    /// the service provider metadata it trusts (Metadata §2.4.4.1). Publish
    /// one with [`crate::SpConfigBuilder::attribute_consuming_service`].
    /// This option does not require a locally published index.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::StartSso;
    ///
    /// let options = StartSso::post().attribute_consuming_service_index(2);
    /// # let _ = options;
    /// ```
    pub fn attribute_consuming_service_index(mut self, index: u16) -> Self {
        self.attribute_consuming_service_index = Some(index);
        self
    }

    /// Append an element to the AuthnRequest's `<Extensions>`.
    ///
    /// The request carries the elements in the order you add them. By default
    /// it omits `<Extensions>`.
    ///
    /// With exclusive canonicalization, the default, the HTTP-POST signature
    /// lists the prefix of every `xsi:type` value in the request, and signs
    /// the declarations of a listed prefix wherever it is in scope. The
    /// signer finds prefixes in `xsi:type` values only. A QName in another
    /// attribute value or in text keeps its declaration in the signature when
    /// an `xsi:type` value uses the same prefix, or when the element that
    /// holds it uses that prefix in its own name or in one of its attribute
    /// names.
    ///
    /// HTTP-Redirect does not carry an element that holds an XML signature,
    /// a `ds:Signature` at any depth:
    /// [`ServiceProvider::start_sso`](crate::ServiceProvider::start_sso)
    /// returns [`SamlError::SignedContentOnRedirect`](crate::SamlError::SignedContentOnRedirect)
    /// for [`StartSso::redirect`]. Send such a request with [`StartSso::post`].
    pub fn extension(mut self, element: ExtensionElement) -> Self {
        self.extensions.push(element);
        self
    }
}

/// Delivery of a `<Response>` the browser carries itself.
///
/// This is the delivery of [`RespondSso::post`] and
/// [`RespondSso::simple_sign`]. [`RespondSso::artifact`] uses
/// [`ArtifactDelivery`] in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a marker with no values for a Response that the browser carries"
)]
pub struct MessageDelivery;

/// Options for issuing SAML Responses from an IdP.
///
/// The IdP signs the response with an embedded XML signature for HTTP-POST
/// and HTTP-Artifact, or a detached signature for HTTP-POST-SimpleSign.
/// It also signs each assertion when the SP sets `WantAssertionsSigned`
/// to `true` or `1` in its metadata.
/// [`SsoOutcome`](crate::SsoOutcome) specifies the outcome of the login.
/// A successful response carries an authentication statement. An IdP that
/// advertises Single Logout includes the assertion ID as its session index.
/// [`Self::require_encrypted_id`] and [`Self::require_encrypted_assertion`]
/// add to the IdP policy and the request’s `NameIDPolicy` for this response.
/// Error responses carry no assertion and need no encryption key.
/// `Delivery` is [`MessageDelivery`] when the browser carries the response,
/// and [`ArtifactDelivery`] when it carries an artifact for a stored one.
#[derive(Debug, Clone)]
pub struct RespondSso<Delivery = MessageDelivery> {
    pub(super) encrypt_identifier: bool,
    pub(super) encrypt_assertion: bool,
    pub(super) binding: SsoResponseBinding,
    pub(super) delivery: Delivery,
    pub(super) relay_state: Option<RelayState>,
    pub(super) status_message: Option<String>,
}

impl RespondSso {
    /// Respond with HTTP-POST.
    pub fn post() -> Self {
        Self::new(SsoResponseBinding::Post)
    }

    /// Respond with HTTP-POST-SimpleSign.
    pub fn simple_sign() -> Self {
        Self::new(SsoResponseBinding::SimpleSign)
    }

    fn new(binding: SsoResponseBinding) -> Self {
        Self {
            binding,
            delivery: MessageDelivery,
            encrypt_identifier: false,
            encrypt_assertion: false,
            relay_state: None,
            status_message: None,
        }
    }
}

impl RespondSso<ArtifactDelivery> {
    /// Respond with HTTP-Artifact.
    ///
    /// Pass these options to
    /// [`IdentityProvider::respond_sso_artifact`](crate::IdentityProvider::respond_sso_artifact),
    /// [`IdentityProvider::respond_sso_refusal_artifact`](crate::IdentityProvider::respond_sso_refusal_artifact),
    /// and
    /// [`IdentityProvider::initiate_sso_artifact`](crate::IdentityProvider::initiate_sso_artifact).
    /// These methods store the response until the service
    /// provider resolves the artifact. The stored response is signed the way
    /// an HTTP-POST response is.
    pub fn artifact(delivery: ArtifactDelivery) -> Self {
        RespondSso::new(SsoResponseBinding::Artifact).delivered(delivery)
    }
}

impl<Delivery> RespondSso<Delivery> {
    /// Require an `EncryptedID` in the assertion subject for this response.
    ///
    /// This also applies inside an encrypted assertion. Without a usable SP
    /// key, issuance fails with the key error in [`crate::XmlEncryptionPolicy`].
    #[must_use]
    pub fn require_encrypted_id(mut self) -> Self {
        self.encrypt_identifier = true;
        self
    }

    /// Require an `EncryptedAssertion` for this response.
    ///
    /// This preserves any requirement to encrypt the subject identifier.
    /// Without a usable SP key, issuance fails with the key error in
    /// [`crate::XmlEncryptionPolicy`].
    #[must_use]
    pub fn require_encrypted_assertion(mut self) -> Self {
        self.encrypt_assertion = true;
        self
    }

    /// Set the plain-text `StatusMessage` for a failed login response.
    ///
    /// Choose text suitable for disclosure to the service provider and the
    /// browser. A later call replaces the message. An empty string clears it.
    /// Only error responses include it. Issuing an error response with text
    /// outside XML 1.0's character set, or with only spaces, tabs, carriage
    /// returns, and line feeds, returns
    /// [`SamlError::Invalid`](crate::SamlError::Invalid).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{
    ///     AuthnRequest, IdentityProvider, Received, RespondSso, SpDescriptor,
    ///     SsoOutcome, Status, SubordinateStatusCode,
    /// };
    ///
    /// # fn respond(
    /// #     idp: &IdentityProvider,
    /// #     sp: &SpDescriptor,
    /// #     request: &Received<AuthnRequest>,
    /// # ) -> Result<(), saml_rs::SamlError> {
    /// let status = Status::responder().with_subordinate(SubordinateStatusCode::no_authn_context());
    /// let response = idp.respond_sso(
    ///     sp,
    ///     request,
    ///     SsoOutcome::Failure(status),
    ///     RespondSso::post().status_message("Passkey authentication is unavailable."),
    /// )?;
    /// let form = response.post_form()?;
    /// # let _ = form;
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn status_message(mut self, message: impl Into<String>) -> Self {
        let message = message.into();
        self.status_message = (!message.is_empty()).then_some(message);
        self
    }

    pub(super) fn delivered<Other>(self, delivery: Other) -> RespondSso<Other> {
        RespondSso {
            binding: self.binding,
            delivery,
            encrypt_identifier: self.encrypt_identifier,
            encrypt_assertion: self.encrypt_assertion,
            relay_state: self.relay_state,
            status_message: self.status_message,
        }
    }

    /// Set the RelayState of a response whose request carried none, or of an
    /// unsolicited response.
    ///
    /// A response to an `AuthnRequest` that carried RelayState returns that
    /// value unchanged, up to
    /// [`MAX_RECEIVED_RELAY_STATE_BYTES`](crate::MAX_RECEIVED_RELAY_STATE_BYTES),
    /// and setting one here returns [`SamlError::ProtocolProfile`](crate::SamlError::ProtocolProfile).
    /// The same holds for the error response to a refused request.
    /// A value set here must not exceed
    /// [`MAX_RELAY_STATE_BYTES`](crate::MAX_RELAY_STATE_BYTES).
    pub fn relay_state(mut self, relay_state: RelayState) -> Self {
        self.relay_state = Some(relay_state);
        self
    }
}

/// Options for issuing a signed LogoutRequest. A service provider must
/// include at least one session index. A session authority includes an expiration.
#[derive(Debug, Clone)]
pub struct StartSlo {
    pub(super) binding: LogoutBinding,
    pub(super) relay_state: Option<RelayState>,
    pub(super) identifier_encryption: IdentifierEncryptionPolicy,
    pub(super) reason: Option<String>,
    transport: PeerEndpointTransport,
}

impl StartSlo {
    /// Start SLO with HTTP-Redirect.
    pub fn redirect() -> Self {
        Self::new(LogoutBinding::Redirect)
    }

    /// Start SLO with HTTP-POST.
    pub fn post() -> Self {
        Self::new(LogoutBinding::Post)
    }

    /// Start SLO with HTTP-POST-SimpleSign.
    pub fn simple_sign() -> Self {
        Self::new(LogoutBinding::SimpleSign)
    }

    /// Start SLO over SOAP.
    ///
    /// A service provider whose user is at the browser should prefer
    /// [`Self::redirect`] or [`Self::post`]: a SOAP request reaches the
    /// identity provider without the browser, so it can propagate the logout
    /// to other service providers only over SOAP.
    ///
    /// The request carries an XML signature. A service provider includes at
    /// least one `SessionIndex`.
    /// The request carries no RelayState, so a present
    /// [`Self::relay_state`] is rejected. The `https` endpoint preference and
    /// [`Self::require_https`] apply only to the browser bindings.
    ///
    /// POST [`Outbound::soap_request`](crate::Outbound::soap_request) with the
    /// deployment's HTTP client, then pass the SOAP response body to
    /// `finish_slo` as [`Inbound::soap`](crate::Inbound::soap).
    pub fn soap() -> Self {
        Self::new(LogoutBinding::Soap)
    }

    fn new(binding: LogoutBinding) -> Self {
        Self {
            binding,
            relay_state: None,
            identifier_encryption: IdentifierEncryptionPolicy::PlaintextIdentifiers,
            reason: None,
            transport: PeerEndpointTransport::default(),
        }
    }

    /// Set the reason URI on the signed `LogoutRequest`.
    ///
    /// The request omits `Reason` by default. Supply an absolute URI
    /// reference such as `urn:oasis:names:tc:SAML:2.0:logout:user`. The writer
    /// collapses XML whitespace, and `start_slo` returns [`crate::SamlError::Invalid`]
    /// for an invalid reference.
    ///
    /// Only the session authority sends
    /// `urn:oasis:names:tc:SAML:2.0:logout:global-timeout` and
    /// `urn:oasis:names:tc:SAML:2.0:logout:sp-timeout`.
    /// [`ServiceProvider::start_slo`](crate::ServiceProvider::start_slo) and
    /// [`ServiceProvider::start_async_slo`](crate::ServiceProvider::start_async_slo)
    /// return [`crate::SamlError::Invalid`] for either value.
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Set the RelayState the LogoutRequest carries. The request carries none
    /// by default.
    ///
    /// The value travels through the browser and the peer. Send an opaque
    /// reference to local state rather than the state itself, unless the
    /// deployment needs no privacy.
    ///
    /// `finish_slo` requires the response to return it unchanged, or to
    /// return none when it is empty. A value longer than
    /// [`MAX_RELAY_STATE_BYTES`](crate::MAX_RELAY_STATE_BYTES) fails
    /// `start_slo`.
    pub fn relay_state(mut self, relay_state: RelayState) -> Self {
        self.relay_state = Some(relay_state);
        self
    }

    /// Set whether the subject `<NameID>` is sent as an `<EncryptedID>`.
    ///
    /// The default is [`IdentifierEncryptionPolicy::PlaintextIdentifiers`].
    /// [`IdentifierEncryptionPolicy::EncryptIdentifiers`] encrypts the
    /// `<NameID>` before the request is signed, with the configured data and
    /// key encryption algorithms, for the first encryption key those
    /// algorithms can use in the peer role that publishes the receiving
    /// `SingleLogoutService`. Keys of the peer's other roles are not used. A
    /// key that does not load or that the crypto provider refuses, such as an
    /// EC key, is skipped. With a crypto provider, a receiving role without an
    /// encryption certificate returns [`crate::SamlError::MissingMetadata`],
    /// and one without a usable key returns [`crate::SamlError::Crypto`] with
    /// the first key's error.
    /// Without one, encryption returns [`crate::SamlError::Unsupported`].
    pub fn identifier_encryption(mut self, policy: IdentifierEncryptionPolicy) -> Self {
        self.identifier_encryption = policy;
        self
    }

    /// Refuse to deliver this LogoutRequest to an `http` endpoint.
    ///
    /// By default a browser request goes to the peer's first
    /// `SingleLogoutService` for the binding with an `https` `Location`, and
    /// to the first one when none is `https`. With this option, `start_slo`
    /// returns an error instead of using an `http` endpoint. It has no effect
    /// over SOAP.
    pub fn require_https(mut self) -> Self {
        self.transport = PeerEndpointTransport::RequireHttps;
        self
    }

    pub(super) fn transport(&self) -> PeerEndpointTransport {
        self.transport
    }
}

/// Options for issuing a LogoutResponse.
///
/// The response carries the exact RelayState received with the
/// `LogoutRequest`.
#[derive(Debug, Clone)]
pub struct RespondSlo {
    pub(super) binding: LogoutBinding,
    pub(super) status_message: Option<String>,
    transport: PeerEndpointTransport,
}

impl RespondSlo {
    /// Respond with HTTP-Redirect.
    pub fn redirect() -> Self {
        Self::new(LogoutBinding::Redirect)
    }

    /// Respond with HTTP-POST.
    pub fn post() -> Self {
        Self::new(LogoutBinding::Post)
    }

    /// Respond with HTTP-POST-SimpleSign.
    pub fn simple_sign() -> Self {
        Self::new(LogoutBinding::SimpleSign)
    }

    /// Respond over SOAP to a request received as
    /// [`Inbound::soap`](crate::Inbound::soap).
    ///
    /// The response is signed and carries no `Destination` and no RelayState.
    /// A request received with RelayState cannot be answered over SOAP.
    /// Return [`Outbound::soap_response`](crate::Outbound::soap_response) as the
    /// HTTP 200 body of that SOAP request.
    pub fn soap() -> Self {
        Self::new(LogoutBinding::Soap)
    }

    fn new(binding: LogoutBinding) -> Self {
        Self {
            binding,
            status_message: None,
            transport: PeerEndpointTransport::default(),
        }
    }

    /// Set the plain-text `StatusMessage` sent to the peer.
    ///
    /// Choose text suitable for the peer to see. The element is omitted by
    /// default. A later call replaces the previous message, and an empty
    /// string clears it. The text must contain only XML 1.0 characters.
    /// Responding with only spaces, tabs, carriage returns, and line feeds
    /// returns [`SamlError::Invalid`](crate::SamlError::Invalid).
    #[must_use]
    pub fn status_message(mut self, message: impl Into<String>) -> Self {
        let message = message.into();
        self.status_message = (!message.is_empty()).then_some(message);
        self
    }

    /// Refuse to deliver this LogoutResponse to an `http` endpoint.
    ///
    /// By default a browser response goes to the peer's first
    /// `SingleLogoutService` for the binding whose response URL is `https`,
    /// and to the first one when none is `https`. With this option,
    /// `respond_slo` and `respond_slo_refusal` return an error instead of
    /// using an `http` endpoint. It has no effect over SOAP.
    pub fn require_https(mut self) -> Self {
        self.transport = PeerEndpointTransport::RequireHttps;
        self
    }

    pub(super) fn transport(&self) -> PeerEndpointTransport {
        self.transport
    }
}

/// Options for issuing a `ManageNameIDRequest` over HTTP-Redirect.
///
/// The request is always signed and goes to the first peer `ManageNameIDService`
/// with an `https` `Location`, or to the first one when none is `https`.
#[derive(Debug, Clone, Default)]
pub struct StartNameIdManagement {
    pub(super) relay_state: Option<RelayState>,
    pub(super) identifier_encryption: IdentifierEncryptionPolicy,
    transport: PeerEndpointTransport,
}

impl StartNameIdManagement {
    /// Start with no RelayState, plaintext identifiers, and an `https` peer
    /// endpoint when the peer publishes one.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the RelayState the ManageNameIDRequest carries. The request
    /// carries none by default.
    ///
    /// The response must return it unchanged, or may return none when it is
    /// empty. A value longer than
    /// [`MAX_RELAY_STATE_BYTES`](crate::MAX_RELAY_STATE_BYTES) fails the start
    /// operation.
    pub fn relay_state(mut self, relay_state: RelayState) -> Self {
        self.relay_state = Some(relay_state);
        self
    }

    /// Set whether the `<NameID>` and `<NewID>` are sent as `<EncryptedID>`
    /// and `<NewEncryptedID>`.
    ///
    /// The default is [`IdentifierEncryptionPolicy::PlaintextIdentifiers`].
    /// [`IdentifierEncryptionPolicy::EncryptIdentifiers`] encrypts both with
    /// the configured data and key encryption algorithms, for the first
    /// encryption key those algorithms can use in the peer role that
    /// publishes the receiving `ManageNameIDService`. Keys of the peer's other
    /// roles are not used. A key that does not load or that the crypto
    /// provider refuses, such as an EC key, is skipped. Encryption happens
    /// before the request is signed. With a crypto provider, a
    /// receiving role without an encryption certificate returns
    /// [`crate::SamlError::MissingMetadata`], and one without a usable key
    /// returns [`crate::SamlError::Crypto`] with the first key's error. Without one, encryption returns
    /// [`crate::SamlError::Unsupported`].
    pub fn identifier_encryption(mut self, policy: IdentifierEncryptionPolicy) -> Self {
        self.identifier_encryption = policy;
        self
    }

    /// Refuse to deliver the request over HTTP-Redirect to an `http`
    /// `ManageNameIDService`.
    ///
    /// The start operation then returns an error when no peer endpoint for
    /// the binding is `https`.
    pub fn require_https(mut self) -> Self {
        self.transport = PeerEndpointTransport::RequireHttps;
        self
    }

    pub(super) fn transport(&self) -> PeerEndpointTransport {
        self.transport
    }
}

/// Options for reading a `<ManageNameIDRequest>` over HTTP-Redirect.
///
/// A request that the provider answers without processing it, see
/// [`crate::NameIdManagementRefusal`], gets a signed response at the first peer
/// `ManageNameIDService` whose response URL is `https`, or at the first one
/// when none is `https`.
#[derive(Debug, Clone, Default)]
pub struct ReceiveNameIdManagement {
    transport: PeerEndpointTransport,
}

impl ReceiveNameIdManagement {
    /// Answer a refused request at an `https` peer endpoint when the peer
    /// publishes one.
    pub fn new() -> Self {
        Self::default()
    }

    /// Refuse to send the response to a refused request to an `http`
    /// `ManageNameIDService`.
    ///
    /// Reading the request then returns an error, in place of the refusal,
    /// when no peer endpoint for the binding is `https`.
    pub fn require_https(mut self) -> Self {
        self.transport = PeerEndpointTransport::RequireHttps;
        self
    }

    pub(super) fn into_transport(self) -> PeerEndpointTransport {
        self.transport
    }
}

/// Options for answering a `<ManageNameIDRequest>` over HTTP-Redirect.
///
/// The response is always signed, carries the exact RelayState received with
/// the request, and goes to the first peer `ManageNameIDService` whose response
/// URL is `https`, or to the first one when none is `https`.
#[derive(Debug, Clone, Default)]
pub struct RespondNameIdManagement {
    transport: PeerEndpointTransport,
}

impl RespondNameIdManagement {
    /// Answer at an `https` peer endpoint when the peer publishes one.
    pub fn new() -> Self {
        Self::default()
    }

    /// Refuse to deliver the response to an `http` `ManageNameIDService`.
    ///
    /// Responding then returns an error when no peer endpoint for the
    /// binding is `https`.
    pub fn require_https(mut self) -> Self {
        self.transport = PeerEndpointTransport::RequireHttps;
        self
    }

    pub(super) fn into_transport(self) -> PeerEndpointTransport {
        self.transport
    }
}
