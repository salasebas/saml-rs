use core::marker::PhantomData;

use super::bindings::{LogoutBinding, SsoResponseBinding};
use super::endpoints::AcsEndpoint;
use super::outbound::Outbound;
use crate::config::EntityId;
use crate::constants::Binding;
use crate::error::SamlError;
use crate::model::{
    AuthnContextReference, AuthnContextReferenceKind, AuthnRequest, EndpointUrl, LogoutRequest,
    MessageId, NameId, RelayState, SamlInstant,
};
use crate::name_id_management::ManageNameIdRequest;

mod sealed {
    pub trait Sealed {}
}

/// Message marker support for typed pending state.
#[doc(hidden)]
pub trait PendingMessage: sealed::Sealed {
    /// Private storage for protocol-specific pending fields.
    type Details: Clone + core::fmt::Debug + PartialEq + Eq;
}

/// Protocol-specific pending AuthnRequest details.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthnPendingDetails {
    acs: AcsEndpoint,
    required_subject: Option<NameId>,
    required_authn_context: Option<Vec<AuthnContextReference>>,
}

/// Protocol-specific pending LogoutRequest details.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutPendingDetails {
    request_binding: LogoutBinding,
    not_on_or_after: Option<SamlInstant>,
}

impl sealed::Sealed for AuthnRequest {}

impl PendingMessage for AuthnRequest {
    type Details = AuthnPendingDetails;
}

impl sealed::Sealed for LogoutRequest {}

impl PendingMessage for LogoutRequest {
    type Details = LogoutPendingDetails;
}

impl sealed::Sealed for ManageNameIdRequest {}

impl PendingMessage for ManageNameIdRequest {
    type Details = ();
}

/// State a requester keeps until the response to its request arrives.
///
/// The start operation returns it in [`Started`]. Store its snapshot with the
/// user's session and rebuild it with `from_snapshot` for the finish
/// operation, which checks that the response answers this request.
///
/// The finish operation checks the response against the pending state you
/// pass it: the request ID, the peer entity ID, the RelayState, and for SSO
/// the assertion consumer service the required subject and any required authentication context. It
/// trusts that state, so the stored snapshot must come back unchanged and stay
/// tied to the browser session that started the request. Keep it in
/// server-side session storage. If the browser carries it, for example in a
/// cookie, authenticate the value so that a changed snapshot is refused. A
/// snapshot holds no key material.
#[derive(Debug, Clone)]
pub struct Pending<Message: PendingMessage> {
    request_id: MessageId,
    relay_state: Option<RelayState>,
    peer_entity_id: EntityId,
    details: Message::Details,
    _message: PhantomData<Message>,
}

impl<Message: PendingMessage> PartialEq for Pending<Message> {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            request_id,
            relay_state,
            peer_entity_id,
            details,
            _message,
        } = self;
        *request_id == other.request_id
            && *relay_state == other.relay_state
            && *peer_entity_id == other.peer_entity_id
            && *details == other.details
    }
}

impl<Message: PendingMessage> Eq for Pending<Message> {}

/// Pending AuthnRequest correlation state.
pub type PendingAuthnRequest = Pending<AuthnRequest>;

/// Pending LogoutRequest correlation state.
pub type PendingLogoutRequest = Pending<LogoutRequest>;

/// Pending ManageNameIDRequest correlation state.
pub type PendingManageNameIdRequest = Pending<ManageNameIdRequest>;

impl<Message: PendingMessage> Pending<Message> {
    fn with_details(
        request_id: MessageId,
        relay_state: Option<RelayState>,
        peer_entity_id: EntityId,
        details: Message::Details,
    ) -> Self {
        Self {
            request_id,
            relay_state,
            peer_entity_id,
            details,
            _message: PhantomData,
        }
    }

    /// `ID` of the request. The response's `InResponseTo` must equal it.
    pub fn request_id(&self) -> &MessageId {
        &self.request_id
    }

    /// RelayState the request carried. The response must return it unchanged,
    /// or may return none when it is empty.
    pub fn relay_state(&self) -> Option<&RelayState> {
        self.relay_state.as_ref()
    }

    fn stored_relay_state(&self) -> Option<String> {
        self.relay_state
            .as_ref()
            .map(|relay_state| relay_state.as_str().to_string())
    }
}

impl Pending<AuthnRequest> {
    pub(crate) fn new(
        request_id: MessageId,
        relay_state: Option<RelayState>,
        idp_entity_id: EntityId,
        acs: AcsEndpoint,
        required_subject: Option<NameId>,
        required_authn_context: Option<Vec<AuthnContextReference>>,
    ) -> Self {
        Self::with_details(
            request_id,
            relay_state,
            idp_entity_id,
            AuthnPendingDetails {
                acs,
                required_subject,
                required_authn_context,
            },
        )
    }

    /// Entity ID of the identity provider the AuthnRequest went to. The
    /// response must come from it.
    pub fn idp_entity_id(&self) -> &EntityId {
        &self.peer_entity_id
    }

    /// Local assertion consumer selected by index or by default for the
    /// response binding, even if the request omits the ACS URL. The response
    /// must arrive on its binding. `finish_sso` expects its location unless
    /// the caller supplies the receiving URL with
    /// [`SamlValidationContext::with_recipient_endpoint`](crate::SamlValidationContext::with_recipient_endpoint).
    pub fn acs(&self) -> &AcsEndpoint {
        &self.details.acs
    }

    /// Exact authentication context references required when finishing SSO, in
    /// request order.
    ///
    /// Returns `None` when the request did not opt in to exact matching with
    /// [`StartSso::require_exact_authn_context`](crate::StartSso::require_exact_authn_context).
    pub fn required_authn_context(&self) -> Option<&[AuthnContextReference]> {
        self.details.required_authn_context.as_deref()
    }

    /// Identifier the selected assertion must carry, if required at login.
    pub fn required_subject(&self) -> Option<&NameId> {
        self.details.required_subject.as_ref()
    }

    /// Fields to store until the response arrives.
    ///
    /// With the `serde` feature, the snapshot serializes to JSON for your session
    /// store.
    pub fn snapshot(&self) -> PendingAuthnRequestSnapshot {
        self.clone().into_snapshot()
    }

    /// Consume the pending request and move its owned values into the same
    /// stored format as [`Self::snapshot`].
    pub fn into_snapshot(self) -> PendingAuthnRequestSnapshot {
        let acs = self.details.acs;
        let (required_authn_context_class_refs, required_authn_context_decl_refs) = {
            let references = self.details.required_authn_context.unwrap_or_default();
            let kind = references.first().map(AuthnContextReference::kind);
            let uris = references
                .into_iter()
                .map(AuthnContextReference::into_uri)
                .collect();
            match kind {
                Some(AuthnContextReferenceKind::Declaration) => (Vec::new(), uris),
                Some(AuthnContextReferenceKind::Class) | None => (uris, Vec::new()),
            }
        };
        PendingAuthnRequestSnapshot {
            request_id: self.request_id.into_string(),
            relay_state: self.relay_state.map(RelayState::into_string),
            idp_entity_id: self.peer_entity_id.into_string(),
            acs_binding: Binding::from(acs.binding()).short_name().to_string(),
            acs_index: acs.index(),
            acs_is_default: acs.is_default(),
            acs_url: acs.into_location().into_string(),
            required_subject: self.details.required_subject,
            required_authn_context_class_refs,
            required_authn_context_decl_refs,
        }
    }

    /// Rebuild pending AuthnRequest state from stored fields.
    ///
    /// A deserialized snapshot gets the same checks as one built with
    /// [`PendingAuthnRequestSnapshot::new`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when a field fails the check of its type:
    /// [`MessageId::try_new`], [`RelayState::try_new`], [`EntityId::try_new`],
    /// [`EndpointUrl::try_new`], [`AuthnContextReference::class`], or
    /// [`AuthnContextReference::declaration`]. Returns [`SamlError::Invalid`]
    /// when `acs_binding` is not a binding name or when both
    /// `required_authn_context_class_refs` and
    /// `required_authn_context_decl_refs` are non-empty, and
    /// [`SamlError::UnsupportedBinding`] when `acs_binding` names a binding an
    /// SSO response cannot use.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{PendingAuthnRequest, PendingAuthnRequestSnapshot};
    ///
    /// let mut snapshot = PendingAuthnRequestSnapshot::new(
    ///     "_request123",
    ///     "https://idp.example.com/metadata",
    ///     "post",
    ///     "https://sp.example.com/acs",
    /// );
    /// snapshot.relay_state = Some("return-to-cart".to_string());
    /// let pending = PendingAuthnRequest::from_snapshot(snapshot.clone())?;
    ///
    /// assert_eq!(pending.idp_entity_id().as_str(), "https://idp.example.com/metadata");
    /// assert_eq!(pending.snapshot(), snapshot);
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    pub fn from_snapshot(snapshot: PendingAuthnRequestSnapshot) -> Result<Self, SamlError> {
        let binding: SsoResponseBinding = snapshot_binding(&snapshot.acs_binding)?;
        let mut acs = AcsEndpoint::new(binding, EndpointUrl::try_new(snapshot.acs_url)?);
        if let Some(index) = snapshot.acs_index {
            acs = acs.with_index(index);
        }
        if snapshot.acs_is_default {
            acs = acs.with_default();
        }
        if let Some(subject) = &snapshot.required_subject {
            subject.validate_requested_subject()?;
        }
        let required_authn_context = snapshot_required_authn_context(
            snapshot.required_authn_context_class_refs,
            snapshot.required_authn_context_decl_refs,
        )?;
        Ok(Self::new(
            MessageId::try_new(snapshot.request_id)?,
            snapshot.relay_state.map(RelayState::try_new).transpose()?,
            EntityId::try_new(snapshot.idp_entity_id)?,
            acs,
            snapshot.required_subject,
            required_authn_context,
        ))
    }
}

impl Pending<LogoutRequest> {
    pub(crate) fn new(
        request_id: MessageId,
        relay_state: Option<RelayState>,
        peer_entity_id: EntityId,
        request_binding: LogoutBinding,
        not_on_or_after: Option<SamlInstant>,
    ) -> Self {
        Self::with_details(
            request_id,
            relay_state,
            peer_entity_id,
            LogoutPendingDetails {
                request_binding,
                not_on_or_after,
            },
        )
    }

    /// Entity ID of the peer the LogoutRequest went to. The response must
    /// come from it.
    pub fn peer_entity_id(&self) -> &EntityId {
        &self.peer_entity_id
    }

    /// Binding the LogoutRequest was sent with.
    ///
    /// `finish_slo` accepts the response over SOAP when this is
    /// [`LogoutBinding::Soap`], and otherwise over any front-channel binding.
    pub fn request_binding(&self) -> LogoutBinding {
        self.details.request_binding
    }

    /// `NotOnOrAfter` saml-rs wrote on a session authority's LogoutRequest,
    /// after which the peer discards the request.
    ///
    /// `None` for a session participant.
    pub fn not_on_or_after(&self) -> Option<&SamlInstant> {
        self.details.not_on_or_after.as_ref()
    }

    /// Fields to store until the response arrives.
    ///
    /// With the `serde` feature, the snapshot serializes to JSON for your session
    /// store.
    pub fn snapshot(&self) -> PendingLogoutRequestSnapshot {
        self.clone().into_snapshot()
    }

    /// Consume the pending request and move its owned values into the same
    /// stored format as [`Self::snapshot`].
    pub fn into_snapshot(self) -> PendingLogoutRequestSnapshot {
        PendingLogoutRequestSnapshot {
            request_id: self.request_id.into_string(),
            relay_state: self.relay_state.map(RelayState::into_string),
            peer_entity_id: self.peer_entity_id.into_string(),
            request_binding: Binding::from(self.details.request_binding)
                .short_name()
                .to_string(),
            not_on_or_after: self.details.not_on_or_after.map(SamlInstant::into_string),
        }
    }

    /// Rebuild pending LogoutRequest state from stored fields.
    ///
    /// A deserialized snapshot gets the same checks as one built with
    /// [`PendingLogoutRequestSnapshot::new`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when a field fails the check of its type:
    /// [`MessageId::try_new`], [`RelayState::try_new`], [`EntityId::try_new`],
    /// or [`SamlInstant::try_new`]. Returns [`SamlError::Invalid`] when
    /// `request_binding` is not a binding name,
    /// [`SamlError::UnsupportedBinding`] when it names a binding logout cannot
    /// use, and [`SamlError::ProtocolProfile`] when a SOAP request has
    /// RelayState.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{LogoutBinding, PendingLogoutRequest, PendingLogoutRequestSnapshot};
    ///
    /// let pending = PendingLogoutRequest::from_snapshot(PendingLogoutRequestSnapshot::new(
    ///     "_logout123",
    ///     "https://idp.example.com/metadata",
    ///     "post",
    /// ))?;
    ///
    /// assert_eq!(pending.request_binding(), LogoutBinding::Post);
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    pub fn from_snapshot(snapshot: PendingLogoutRequestSnapshot) -> Result<Self, SamlError> {
        let request_binding: LogoutBinding = snapshot_binding(&snapshot.request_binding)?;
        let relay_state = snapshot.relay_state.map(RelayState::try_new).transpose()?;
        crate::logout::reject_soap_relay_state(
            Binding::from(request_binding),
            relay_state.as_ref().map(RelayState::as_str),
        )?;
        Ok(Self::new(
            MessageId::try_new(snapshot.request_id)?,
            relay_state,
            EntityId::try_new(snapshot.peer_entity_id)?,
            request_binding,
            snapshot
                .not_on_or_after
                .map(SamlInstant::try_new)
                .transpose()?,
        ))
    }
}

impl Pending<ManageNameIdRequest> {
    pub(crate) fn new(
        request_id: MessageId,
        relay_state: Option<RelayState>,
        peer_entity_id: EntityId,
    ) -> Self {
        Self::with_details(request_id, relay_state, peer_entity_id, ())
    }

    /// Entity ID of the peer the ManageNameIDRequest went to. The response
    /// must come from it.
    pub fn peer_entity_id(&self) -> &EntityId {
        &self.peer_entity_id
    }

    /// Fields to store until the response arrives.
    ///
    /// With the `serde` feature, the snapshot serializes to JSON for your session
    /// store.
    pub fn snapshot(&self) -> PendingManageNameIdRequestSnapshot {
        PendingManageNameIdRequestSnapshot {
            request_id: self.request_id.as_str().to_string(),
            relay_state: self.stored_relay_state(),
            peer_entity_id: self.peer_entity_id.as_str().to_string(),
        }
    }

    /// Rebuild pending HTTP-Redirect ManageNameIDRequest state from stored
    /// fields.
    ///
    /// A deserialized snapshot gets the same checks as one built with
    /// [`PendingManageNameIdRequestSnapshot::new`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when a field fails the check of its type:
    /// [`MessageId::try_new`], [`RelayState::try_new`], or
    /// [`EntityId::try_new`].
    pub fn from_snapshot(snapshot: PendingManageNameIdRequestSnapshot) -> Result<Self, SamlError> {
        Ok(Self::new(
            MessageId::try_new(snapshot.request_id)?,
            snapshot.relay_state.map(RelayState::try_new).transpose()?,
            EntityId::try_new(snapshot.peer_entity_id)?,
        ))
    }
}

/// Stored fields of a [`PendingAuthnRequest`].
///
/// Build one with [`Self::new`], or take one from
/// [`PendingAuthnRequest::snapshot`]. The optional fields are public: assign
/// them directly. The struct is non-exhaustive, so a later release can add an
/// optional field without breaking your code.
///
/// [`PendingAuthnRequest::snapshot`] writes the binding as its short name.
/// [`PendingAuthnRequest::from_snapshot`] reads a short name or a binding URN.
///
/// With the `serde` feature, the snapshot implements `Serialize` and
/// `Deserialize`. In JSON it reads:
///
/// ```json
/// {
///   "request_id": "_request123",
///   "relay_state": "return-to-cart",
///   "idp_entity_id": "https://idp.example.com/metadata",
///   "acs_binding": "post",
///   "acs_url": "https://sp.example.com/acs",
///   "acs_index": null,
///   "acs_is_default": false,
///   "required_subject": null,
///   "required_authn_context_class_refs": [],
///   "required_authn_context_decl_refs": []
/// }
/// ```
///
/// Reading JSON requires `request_id`, `idp_entity_id`, `acs_binding`, and
/// `acs_url`. A missing `relay_state`, `acs_index` or `required_subject` reads as `None`, a
/// missing `acs_is_default` reads as `false`, and a missing
/// `required_authn_context_class_refs` or `required_authn_context_decl_refs`
/// reads as an empty list. Unknown fields are ignored. Because an older
/// release ignores `required_authn_context_class_refs` and
/// `required_authn_context_decl_refs`, upgrade every instance that can finish
/// a login before enabling
/// [`StartSso::require_exact_authn_context`](crate::StartSso::require_exact_authn_context),
/// and drain or invalidate pending step-up logins before rolling back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PendingAuthnRequestSnapshot {
    /// `ID` of the AuthnRequest.
    pub request_id: String,
    /// RelayState the request carried. `None` when it carried none, and an
    /// empty string when it carried an empty one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub relay_state: Option<String>,
    /// Entity ID of the identity provider the request went to.
    pub idp_entity_id: String,
    /// Binding of the local assertion consumer service.
    pub acs_binding: String,
    /// Location of the local assertion consumer service.
    pub acs_url: String,
    /// Index of the local assertion consumer service, if it has one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub acs_index: Option<u16>,
    /// Whether the local assertion consumer service is the default one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub acs_is_default: bool,
    /// NameID required on return. Older readers ignore this field.
    #[cfg_attr(feature = "serde", serde(default))]
    pub required_subject: Option<NameId>,
    /// Exact `<AuthnContextClassRef>` URIs required when finishing SSO, in
    /// request order. Empty when none are required.
    #[cfg_attr(feature = "serde", serde(default))]
    pub required_authn_context_class_refs: Vec<String>,
    /// Exact `<AuthnContextDeclRef>` URIs required when finishing SSO, in
    /// request order. Empty when none are required.
    #[cfg_attr(feature = "serde", serde(default))]
    pub required_authn_context_decl_refs: Vec<String>,
}

impl PendingAuthnRequestSnapshot {
    /// Build a snapshot from the request ID, the identity-provider entity ID,
    /// and the binding and location of the assertion consumer service.
    ///
    /// `relay_state`, `required_subject` and `acs_index` start as `None`, `acs_is_default` starts
    /// as `false`, and `required_authn_context_class_refs` and
    /// `required_authn_context_decl_refs` start empty. Assign them to match
    /// the request. `new` does not check the values.
    /// [`PendingAuthnRequest::from_snapshot`] checks them.
    pub fn new(
        request_id: impl Into<String>,
        idp_entity_id: impl Into<String>,
        acs_binding: impl Into<String>,
        acs_url: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            relay_state: None,
            idp_entity_id: idp_entity_id.into(),
            acs_binding: acs_binding.into(),
            acs_url: acs_url.into(),
            acs_index: None,
            acs_is_default: false,
            required_subject: None,
            required_authn_context_class_refs: Vec::new(),
            required_authn_context_decl_refs: Vec::new(),
        }
    }
}

/// Stored fields of a [`PendingLogoutRequest`].
///
/// Build one with [`Self::new`], or take one from
/// [`PendingLogoutRequest::snapshot`]. The optional fields are public: assign
/// them directly. The struct is non-exhaustive, so a later release can add an
/// optional field without breaking your code.
///
/// [`PendingLogoutRequest::snapshot`] writes the binding as its short name.
/// [`PendingLogoutRequest::from_snapshot`] reads a short name or a binding
/// URN.
///
/// With the `serde` feature, the snapshot implements `Serialize` and
/// `Deserialize`. In JSON it reads:
///
/// ```json
/// {
///   "request_id": "_logout123",
///   "relay_state": null,
///   "peer_entity_id": "https://idp.example.com/metadata",
///   "request_binding": "redirect",
///   "not_on_or_after": "2026-01-01T00:05:00Z"
/// }
/// ```
///
/// Reading JSON requires `request_id`, `peer_entity_id`, and
/// `request_binding`. A missing `relay_state` or `not_on_or_after` reads as
/// `None`. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PendingLogoutRequestSnapshot {
    /// `ID` of the LogoutRequest.
    pub request_id: String,
    /// RelayState the request carried. `None` when it carried none, and an
    /// empty string when it carried an empty one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub relay_state: Option<String>,
    /// Entity ID of the peer the request went to.
    pub peer_entity_id: String,
    /// Binding the request was sent with.
    pub request_binding: String,
    /// `NotOnOrAfter` saml-rs wrote on a session authority's request.
    #[cfg_attr(feature = "serde", serde(default))]
    pub not_on_or_after: Option<String>,
}

impl PendingLogoutRequestSnapshot {
    /// Build a snapshot from the request ID, the peer entity ID, and the
    /// binding the request was sent with.
    ///
    /// `relay_state` and `not_on_or_after` start as `None`. Assign them to
    /// match the request. `new` does not check the values.
    /// [`PendingLogoutRequest::from_snapshot`] checks them.
    pub fn new(
        request_id: impl Into<String>,
        peer_entity_id: impl Into<String>,
        request_binding: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            relay_state: None,
            peer_entity_id: peer_entity_id.into(),
            request_binding: request_binding.into(),
            not_on_or_after: None,
        }
    }
}

/// Stored fields of a [`PendingManageNameIdRequest`].
///
/// Build one with [`Self::new`], or take one from
/// [`PendingManageNameIdRequest::snapshot`]. The optional fields are public:
/// assign them directly. The struct is non-exhaustive, so a later release can
/// add an optional field without breaking your code.
///
/// With the `serde` feature, the snapshot implements `Serialize` and
/// `Deserialize`. In JSON it reads:
///
/// ```json
/// {
///   "request_id": "_manage123",
///   "relay_state": null,
///   "peer_entity_id": "https://idp.example.com/metadata"
/// }
/// ```
///
/// Reading JSON requires `request_id` and `peer_entity_id`. A missing
/// `relay_state` reads as `None`. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PendingManageNameIdRequestSnapshot {
    /// `ID` of the ManageNameIDRequest.
    pub request_id: String,
    /// RelayState the request carried. `None` when it carried none, and an
    /// empty string when it carried an empty one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub relay_state: Option<String>,
    /// Entity ID of the peer the request went to.
    pub peer_entity_id: String,
}

impl PendingManageNameIdRequestSnapshot {
    /// Build a snapshot from the request ID and the peer entity ID.
    ///
    /// `relay_state` starts as `None`. Assign it to match the request. `new`
    /// does not check the values. [`PendingManageNameIdRequest::from_snapshot`]
    /// checks them.
    pub fn new(request_id: impl Into<String>, peer_entity_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
            relay_state: None,
            peer_entity_id: peer_entity_id.into(),
        }
    }
}

fn snapshot_required_authn_context(
    class_refs: Vec<String>,
    decl_refs: Vec<String>,
) -> Result<Option<Vec<AuthnContextReference>>, SamlError> {
    match (class_refs.is_empty(), decl_refs.is_empty()) {
        (true, true) => Ok(None),
        (false, false) => Err(SamlError::Invalid(
            "snapshot must not mix AuthnContextClassRef and AuthnContextDeclRef".into(),
        )),
        (false, true) => class_refs
            .into_iter()
            .map(AuthnContextReference::class)
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        (true, false) => decl_refs
            .into_iter()
            .map(AuthnContextReference::declaration)
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
    }
}

fn snapshot_binding<TypedBinding>(value: &str) -> Result<TypedBinding, SamlError>
where
    TypedBinding: TryFrom<Binding, Error = SamlError>,
{
    let binding = Binding::from_short_name(value)
        .or_else(|| Binding::from_urn(value))
        .ok_or_else(|| {
            SamlError::Invalid(format!("snapshot binding `{value}` is not a SAML binding"))
        })?;
    TypedBinding::try_from(binding)
}

/// Started browser flow with pending state and outbound browser action.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Started<Message: PendingMessage> {
    /// Pending correlation state.
    pub pending: Pending<Message>,
    /// Outbound browser action.
    pub outbound: Outbound<Message>,
}
