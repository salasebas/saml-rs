use std::sync::Arc;

use super::extract::{
    name_id_from_extract, optional_endpoint, optional_request_id, required_saml_utc_instant,
    required_str, saml_utc_instant, session_indexes_from_value,
};
use super::identifiers::{MessageId, SamlInstant, SessionIndex};
use super::status::{answerable_statuses, RequestVersionMismatch, Status, StatusMessage};
use super::subject::NameId;
use super::{EndpointUrl, Received, RelayState};
use crate::browser::LogoutBinding;
use crate::config::EntityId;
use crate::constants::namespace;
use crate::error::SamlError;
use crate::flow::FlowResult;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::fields::{logout_request, name_id, request, response, ISSUER};
use crate::xml::protocol_element::SamlElement;

/// How the IdP completes an authenticated SP logout request.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the identity provider owes the initiator a LogoutResponse or it does not"
)]
pub enum IdpLogoutAction {
    /// End the relevant sessions and send a LogoutResponse with the outcome.
    Respond(Received<LogoutRequest>),
    /// End the relevant sessions and present the outcome at the IdP without
    /// sending a LogoutResponse to the initiating SP.
    CompleteLocally(LogoutRequest),
}

/// An authenticated LogoutRequest that this provider answers without
/// processing it.
///
/// Send its `LogoutResponse` with
/// [`ServiceProvider::respond_slo_refusal`](crate::ServiceProvider::respond_slo_refusal)
/// or
/// [`IdentityProvider::respond_slo_refusal`](crate::IdentityProvider::respond_slo_refusal).
#[derive(Debug, Clone)]
pub struct RefusedLogoutRequest {
    pub(crate) id: Option<MessageId>,
    pub(crate) issuer: EntityId,
    pub(crate) relay_state: Option<RelayState>,
    pub(crate) binding: LogoutBinding,
    reason: LogoutRequestRefusalReason,
    status: Status,
    error: Option<Arc<SamlError>>,
}

impl RefusedLogoutRequest {
    /// Read `ID`, `Version`, `IssueInstant`, `NotOnOrAfter`, the principal
    /// identifier, and the `SessionIndex` values of an authenticated request,
    /// and return the refusal they call for, if any.
    ///
    /// A version below 2.0 returns an error, because no SAML 2.0 response can
    /// answer it. A request without an `xs:NCName` `ID` returns an error on a
    /// browser binding, where only `InResponseTo` ties the response to the
    /// request.
    pub(crate) fn for_request(
        request: &SamlElement,
        issuer: &EntityId,
        relay_state: Option<&RelayState>,
        binding: LogoutBinding,
    ) -> Result<Option<Self>, SamlError> {
        answerable_statuses(request.attr("Version"))?;
        let id = match (request_id(request), binding) {
            (Ok(id), _) => Some(id),
            (Err(_), LogoutBinding::Soap) => None,
            (
                Err(error),
                LogoutBinding::Redirect | LogoutBinding::Post | LogoutBinding::SimpleSign,
            ) => {
                return Err(error);
            }
        };
        let content = request
            .required_attr("Version")
            .and_then(|version| RequestVersionMismatch::for_request(&version))
            .and_then(|mismatch| {
                if mismatch.is_none() {
                    request_id(request)?;
                    request.required_issue_instant()?;
                    require_utc_not_on_or_after(request)?;
                    require_one_principal_identifier(request)?;
                    require_nonempty_session_indexes(request)?;
                }
                Ok(mismatch)
            });
        Ok(match content {
            Ok(None) => None,
            Ok(Some(mismatch)) => Some(Self {
                id,
                issuer: issuer.clone(),
                relay_state: relay_state.cloned(),
                binding,
                reason: LogoutRequestRefusalReason::VersionMismatch,
                status: mismatch.status(),
                error: None,
            }),
            Err(error) => Some(Self::malformed(id, issuer, relay_state, binding, error)),
        })
    }

    pub(crate) fn malformed(
        id: Option<MessageId>,
        issuer: &EntityId,
        relay_state: Option<&RelayState>,
        binding: LogoutBinding,
        error: SamlError,
    ) -> Self {
        Self {
            id,
            issuer: issuer.clone(),
            relay_state: relay_state.cloned(),
            binding,
            reason: LogoutRequestRefusalReason::MalformedRequest,
            status: Status::requester(),
            error: Some(Arc::new(error)),
        }
    }

    pub(crate) fn expired(
        request: &SamlElement,
        issuer: &EntityId,
        relay_state: Option<&RelayState>,
        binding: LogoutBinding,
    ) -> Self {
        Self {
            id: request_id(request).ok(),
            issuer: issuer.clone(),
            relay_state: relay_state.cloned(),
            binding,
            reason: LogoutRequestRefusalReason::Expired,
            status: Status::requester().with_request_denied(),
            error: None,
        }
    }

    pub(crate) fn signature_denied(
        request: &SamlElement,
        issuer: &EntityId,
        error: SamlError,
    ) -> Self {
        Self {
            id: request_id(request).ok(),
            issuer: issuer.clone(),
            relay_state: None,
            binding: LogoutBinding::Soap,
            reason: LogoutRequestRefusalReason::RequestDenied,
            status: Status::requester().with_request_denied(),
            error: Some(Arc::new(error)),
        }
    }

    /// Why this provider refuses the request.
    pub fn reason(&self) -> LogoutRequestRefusalReason {
        self.reason
    }

    /// Status the LogoutResponse will report.
    pub fn status(&self) -> &Status {
        &self.status
    }

    /// Borrow the local cause, if any. Use [`Self::reason`] to classify the refusal.
    ///
    /// Keep this diagnostic out of browser responses and operational events.
    pub fn error(&self) -> Option<&SamlError> {
        self.error.as_deref()
    }

    /// What was wrong with the request, for
    /// [`LogoutRequestRefusalReason::MalformedRequest`].
    ///
    /// The error stays local: the response carries only the SAML status.
    pub fn content_error(&self) -> Option<&SamlError> {
        match self.reason {
            LogoutRequestRefusalReason::MalformedRequest => self.error(),
            LogoutRequestRefusalReason::VersionMismatch
            | LogoutRequestRefusalReason::RequestDenied
            | LogoutRequestRefusalReason::Expired => None,
        }
    }

    /// Why the request signature did not verify, for
    /// [`LogoutRequestRefusalReason::RequestDenied`].
    ///
    /// The error stays local: the response carries only the SAML status.
    pub fn signature_error(&self) -> Option<&SamlError> {
        match self.reason {
            LogoutRequestRefusalReason::RequestDenied => self.error(),
            LogoutRequestRefusalReason::VersionMismatch
            | LogoutRequestRefusalReason::MalformedRequest
            | LogoutRequestRefusalReason::Expired => None,
        }
    }
}

/// Why `receive_slo` refuses an authenticated LogoutRequest with a
/// `LogoutResponse` to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LogoutRequestRefusalReason {
    /// The request's `Version` is later than `2.0`, such as `2.1` or `3.0`.
    /// The status is `VersionMismatch`, with `RequestVersionTooHigh` for a
    /// later major version.
    VersionMismatch,
    /// The request has no `Version`, a `Version` that is not a `major.minor`
    /// number, no `ID` that is an `xs:NCName`, no UTC `IssueInstant`, a
    /// `NotOnOrAfter` that is not a UTC `xs:dateTime`, not exactly one
    /// `BaseID`, `NameID`, or `EncryptedID`, a `SessionIndex` that is empty
    /// or has only XML whitespace, or, when this provider has a decryption
    /// key, an `EncryptedID` that does not hold one `EncryptedData` followed
    /// only by `EncryptedKey`. The status is `Requester`, and a response to a request
    /// without such an `ID` has no `InResponseTo`. Only a SOAP request without such an `ID` is refused
    /// this way: on a browser binding, `receive_slo` returns an error instead.
    /// A request that `receive_slo` rejects, as received, for a child or
    /// attribute outside its namespace is not refused either, as its errors
    /// describe.
    /// [`RefusedLogoutRequest::content_error`] says what was wrong.
    MalformedRequest,
    /// The request's present XML signature did not verify. It arrived over SOAP
    /// on a [`SoapChannel`](crate::SoapChannel) that attests mutual
    /// authentication and integrity, its `Issuer` names the peer, any
    /// `Destination` names this endpoint, and its `Version` declares major
    /// version 2 or no `major.minor` version. The status is `Requester` with
    /// `RequestDenied`, and a response to a request whose `ID` is not an
    /// `xs:NCName` has no `InResponseTo`.
    /// [`RefusedLogoutRequest::signature_error`] says why.
    RequestDenied,
    /// The request arrived at or after its `NotOnOrAfter`, after the
    /// clock-skew allowance. With
    /// [`ReplayPolicy::RequireCache`](crate::ReplayPolicy::RequireCache), a
    /// request with `NotOnOrAfter` also expires 24 hours after its
    /// `IssueInstant`, with the same allowance. The status is `Requester`
    /// with `RequestDenied`.
    Expired,
}

/// The request `ID`, when a LogoutResponse can write it as `InResponseTo`.
fn request_id(request: &SamlElement) -> Result<MessageId, SamlError> {
    MessageId::answerable("LogoutRequest", request.required_attr("ID")?)
}

fn require_utc_not_on_or_after(request: &SamlElement) -> Result<(), SamlError> {
    match request.attr("NotOnOrAfter") {
        Some(value) if SamlInstant::parse_utc(value).is_none() => Err(SamlError::ProtocolProfile(
            "LogoutRequest NotOnOrAfter must be a UTC xs:dateTime".into(),
        )),
        Some(_) | None => Ok(()),
    }
}

fn require_one_principal_identifier(request: &SamlElement) -> Result<(), SamlError> {
    let identifiers = request
        .children
        .iter()
        .filter(|child| {
            ["BaseID", "NameID", "EncryptedID"]
                .into_iter()
                .any(|name| child.is(namespace::ASSERTION, name))
        })
        .count();
    if identifiers != 1 {
        return Err(SamlError::ProtocolProfile(
            "LogoutRequest requires one BaseID, NameID, or EncryptedID".into(),
        ));
    }
    Ok(())
}

fn require_nonempty_session_indexes(request: &SamlElement) -> Result<(), SamlError> {
    request
        .children
        .iter()
        .filter(|child| child.is(namespace::PROTOCOL, "SessionIndex"))
        .try_for_each(|index| SessionIndex::try_new(index.text.as_str()).map(drop))
}

/// Subject data used to issue a Single Logout request.
///
/// # Examples
///
/// ```no_run
/// use saml_rs::{
///     FormField, IdpDescriptor, Inbound, ReplayPolicy, SamlValidationContext, ServiceProvider,
///     SsoSession, StartSlo,
/// };
/// use std::time::SystemTime;
///
/// # fn logout(
/// #     sp: &ServiceProvider,
/// #     idp: &IdpDescriptor,
/// #     session: &SsoSession,
/// #     response_fields: Vec<FormField>,
/// # ) -> Result<(), saml_rs::SamlError> {
/// if let Some(subject) = session.logout_subject() {
///     let started = sp.start_slo(idp, &subject, StartSlo::post())?;
///     let validation = SamlValidationContext::new(
///         SystemTime::now(),
///         ReplayPolicy::NoCache,
///     );
///     let completed = sp.finish_slo(
///         idp,
///         &started.pending,
///         Inbound::post(response_fields),
///         validation,
///     )?;
///     let peer = completed.peer_entity_id().as_str();
///     # let _ = peer;
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutSubject {
    name_id: NameId,
    session_indexes: Vec<SessionIndex>,
}

impl LogoutSubject {
    /// Create logout subject data with no SessionIndex values.
    ///
    /// A session authority can omit all indexes to target every applicable
    /// session for the NameID. A service provider must add at least one
    /// index with [`Self::with_session_index`] or [`Self::with_session_indexes`].
    pub fn new(name_id: NameId) -> Self {
        Self {
            name_id,
            session_indexes: Vec::new(),
        }
    }

    /// Append a SessionIndex to include in the logout request.
    pub fn with_session_index(mut self, session_index: SessionIndex) -> Self {
        self.session_indexes.push(session_index);
        self
    }

    /// Append session indexes in iteration order, preserving existing selections and duplicates.
    ///
    /// An empty iterator leaves the selection unchanged.
    pub fn with_session_indexes(
        mut self,
        session_indexes: impl IntoIterator<Item = SessionIndex>,
    ) -> Self {
        self.session_indexes.extend(session_indexes);
        self
    }

    /// Subject NameID.
    pub fn name_id(&self) -> &NameId {
        &self.name_id
    }

    /// SessionIndex values to include in the logout request.
    pub fn session_indexes(&self) -> &[SessionIndex] {
        &self.session_indexes
    }
}

/// Parsed LogoutRequest result.
#[derive(Debug, Clone)]
pub struct LogoutRequest {
    id: MessageId,
    issue_instant: SamlInstant,
    not_on_or_after: Option<SamlInstant>,
    issuer: EntityId,
    name_id: Option<NameId>,
    session_indexes: Vec<SessionIndex>,
    destination: Option<EndpointUrl>,
    reason: Option<String>,
    raw_flow: FlowResult,
}

impl LogoutRequest {
    /// LogoutRequest ID.
    pub fn id(&self) -> &MessageId {
        &self.id
    }

    /// LogoutRequest `IssueInstant`, normalized according to XML Schema whitespace rules.
    pub fn issue_instant(&self) -> &SamlInstant {
        &self.issue_instant
    }

    /// LogoutRequest `NotOnOrAfter`, normalized according to XML Schema whitespace rules.
    pub fn not_on_or_after(&self) -> Option<&SamlInstant> {
        self.not_on_or_after.as_ref()
    }

    /// LogoutRequest issuer.
    pub fn issuer(&self) -> &EntityId {
        &self.issuer
    }

    /// The plaintext or decrypted `NameID`.
    ///
    /// Returns `None` for a `BaseID`, including a decrypted `BaseID`, when
    /// the request's `EncryptedID` could not be decrypted to a readable
    /// `NameID`, or when it carries an `Assertion`. See
    /// [`crate::ServiceProvider::receive_slo`] for the receive contract.
    pub fn name_id(&self) -> Option<&NameId> {
        self.name_id.as_ref()
    }

    /// Session indexes.
    pub fn session_indexes(&self) -> &[SessionIndex] {
        &self.session_indexes
    }

    /// `Destination`, when present, with its XML Schema `anyURI` whitespace
    /// collapsed.
    pub fn destination(&self) -> Option<&EndpointUrl> {
        self.destination.as_ref()
    }

    /// Peer-supplied `Reason` attribute, when present.
    ///
    /// Returns the XML-parsed attribute value without whitespace collapse or
    /// URI validation, or `None` when the attribute was absent.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    #[cfg_attr(not(crypto), allow(dead_code))]
    pub(crate) fn raw_flow(&self) -> &FlowResult {
        &self.raw_flow
    }
}

impl LogoutRequest {
    pub(crate) fn from_flow(
        raw_flow: FlowResult,
        reason: Option<String>,
    ) -> Result<Self, SamlError> {
        let id = MessageId::try_new(required_str(&raw_flow.extract, request::ID)?)?;
        let issue_instant = required_saml_utc_instant(
            raw_flow.extract.get_str(request::ISSUE_INSTANT),
            "LogoutRequest",
            "IssueInstant",
        )?;
        let not_on_or_after = raw_flow
            .extract
            .get_str(request::NOT_ON_OR_AFTER)
            .map(|value| saml_utc_instant(value, "LogoutRequest", "NotOnOrAfter"))
            .transpose()?;
        let issuer = EntityId::try_new(required_str(&raw_flow.extract, ISSUER)?)?;
        let name_id = raw_flow
            .extract
            .get_str(name_id::VALUE)
            .map(|value| name_id_from_extract(&raw_flow.extract, value));
        let session_indexes =
            session_indexes_from_value(raw_flow.extract.get(logout_request::SESSION_INDEXES))?;
        let destination = optional_endpoint(&raw_flow.extract, request::DESTINATION)?;
        Ok(Self {
            id,
            issue_instant,
            not_on_or_after,
            issuer,
            name_id,
            session_indexes,
            destination,
            reason,
            raw_flow,
        })
    }
}

impl Received<LogoutRequest> {
    /// Return whether an authenticated IdP logout names one local SP session.
    ///
    /// Call this on the result of [`crate::ServiceProvider::receive_slo`].
    /// Store the session's assertion issuer and logout subject using
    /// [`crate::SsoSession::issuer`] and [`crate::SsoSession::logout_subject`]
    /// when the SP accepts the sign-in.
    ///
    /// The issuer and the full `NameID` must match, including its qualifiers.
    /// An omitted format is equivalent to `unspecified`. If the request
    /// carries indexes, at least one must match an index in the stored subject.
    /// A request with no indexes can match each session with the same issuer
    /// and `NameID`. A `BaseID`, an `EncryptedID` that did not decrypt to a
    /// readable `NameID`, or one that carries an `Assertion` returns `false`.
    /// The application owns session lookup and invalidation.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{EntityId, LogoutRequest, LogoutSubject, Received};
    ///
    /// fn end_matching_session(
    ///     request: &Received<LogoutRequest>,
    ///     assertion_issuer: &EntityId,
    ///     logout_subject: &LogoutSubject,
    ///     invalidate: impl FnOnce(),
    /// ) {
    ///     if request.matches_sp_session(assertion_issuer, logout_subject) {
    ///         invalidate();
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn matches_sp_session(
        &self,
        assertion_issuer: &EntityId,
        logout_subject: &LogoutSubject,
    ) -> bool {
        let request = self.message();
        request.issuer() == assertion_issuer
            && request
                .name_id()
                .is_some_and(|name_id| name_id.strongly_matches(logout_subject.name_id()))
            && (request.session_indexes().is_empty()
                || request
                    .session_indexes()
                    .iter()
                    .any(|index| logout_subject.session_indexes().contains(index)))
    }
}

/// Parsed LogoutResponse result.
#[derive(Debug, Clone)]
pub struct LogoutResponse {
    id: MessageId,
    issuer: EntityId,
    issue_instant: SamlInstant,
    in_response_to: Option<MessageId>,
    destination: Option<EndpointUrl>,
    status: Status,
    status_message: Option<StatusMessage>,
}

impl LogoutResponse {
    /// LogoutResponse ID.
    pub fn id(&self) -> &MessageId {
        &self.id
    }

    /// LogoutResponse issuer.
    pub fn issuer(&self) -> &EntityId {
        &self.issuer
    }

    /// LogoutResponse `IssueInstant`, normalized according to XML Schema whitespace rules.
    pub fn issue_instant(&self) -> &SamlInstant {
        &self.issue_instant
    }

    /// InResponseTo, when present.
    pub fn in_response_to(&self) -> Option<&MessageId> {
        self.in_response_to.as_ref()
    }

    /// `Destination`, when it passes [`EndpointUrl::try_new`] after XML Schema
    /// `anyURI` whitespace collapse.
    ///
    /// Returns `None` when the response has no `Destination` and when the
    /// `Destination` holds another URI. Only a SOAP response can hold one,
    /// because the other bindings compare a present `Destination` with the
    /// local `SingleLogoutService` that received the response.
    pub fn destination(&self) -> Option<&EndpointUrl> {
        self.destination.as_ref()
    }

    /// Top-level `StatusCode` and the subordinate `StatusCode`, when present.
    ///
    /// A session authority reports `PartialLogout` as the subordinate code
    /// under `Success` when it could not log out every other session
    /// participant.
    pub fn status(&self) -> &Status {
        &self.status
    }

    /// Return the authenticated peer's operator diagnostic, when present.
    ///
    /// Debug output omits this text.
    pub fn status_message(&self) -> Option<&str> {
        self.status_message.as_ref().map(StatusMessage::as_str)
    }
}

impl LogoutResponse {
    pub(crate) fn from_flow(
        raw_flow: &FlowResult,
        status: Status,
        status_message: Option<StatusMessage>,
    ) -> Result<Self, SamlError> {
        let id = MessageId::try_new(required_str(&raw_flow.extract, response::ID)?)?;
        let issue_instant = required_saml_utc_instant(
            raw_flow.extract.get_str(response::ISSUE_INSTANT),
            "LogoutResponse",
            "IssueInstant",
        )?;
        let issuer = EntityId::try_new(required_str(&raw_flow.extract, ISSUER)?)?;
        let in_response_to = optional_request_id(&raw_flow.extract, response::IN_RESPONSE_TO)?;
        let destination = raw_flow
            .extract
            .get_str(response::DESTINATION)
            .and_then(|value| EndpointUrl::try_new(collapse_whitespace(value)).ok());
        Ok(Self {
            id,
            issuer,
            issue_instant,
            in_response_to,
            destination,
            status,
            status_message,
        })
    }
}

/// Result of a completed logout exchange, including the responder's status.
#[derive(Debug, Clone)]
pub struct LogoutCompleted {
    response: LogoutResponse,
    relay_state: Option<RelayState>,
}

impl LogoutCompleted {
    pub(crate) fn new(response: LogoutResponse, relay_state: Option<RelayState>) -> Self {
        Self {
            response,
            relay_state,
        }
    }

    /// Peer entity ID from the completed logout response's issuer.
    pub fn peer_entity_id(&self) -> &EntityId {
        self.response.issuer()
    }

    /// Borrow the response status, including a subordinate code such as
    /// `PartialLogout` under `Success`.
    pub fn status(&self) -> &Status {
        self.response.status()
    }

    /// LogoutResponse received by the completed exchange.
    pub fn response(&self) -> &LogoutResponse {
        &self.response
    }

    /// RelayState received with the LogoutResponse.
    ///
    /// When the request carried RelayState, this is the same value, or `None`
    /// when that value was empty and the responder returned none. When it
    /// carried none, this is whatever the responder supplied, which the caller
    /// interprets by prior agreement.
    pub fn relay_state(&self) -> Option<&RelayState> {
        self.relay_state.as_ref()
    }
}
