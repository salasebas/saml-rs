use super::authn_context::RequestedAuthnContext;
use super::extract::required_saml_utc_instant;
use super::identifiers::{MessageId, SamlInstant};
use super::status::{RequestVersionMismatch, Status, SubordinateStatusCode};
use super::subject::{
    NameIdPolicy, RequestedSubject, RequestedSubjectIdentifier, SubjectConfirmation,
};
use super::{received_name_id, EndpointUrl, Scoping};
use crate::browser::SsoResponseBinding;
use crate::config::{EntityId, NameIdFormat};
use crate::constants::Binding;
use crate::error::SamlError;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::SamlElement;
use crate::xml::{xs_boolean, xs_unsigned_short};
use std::sync::Arc;

/// How the request's `Version` differs from `2.0`, or `None` for `2.0`.
///
/// A declared major version below 2 and a `Version` that is not `major.minor`
/// return an error, because no SAML 2.0 response can answer them.
pub(crate) fn later_request_version(
    root: &SamlElement,
) -> Result<Option<RequestVersionMismatch>, SamlError> {
    RequestVersionMismatch::for_request(
        root.attr("Version")
            .ok_or_else(|| SamlError::Invalid("missing extracted field version".into()))?,
    )
}

/// `ForceAuthn` on an `<AuthnRequest>` (Core §3.4.1).
///
/// [`Self::Required`] is `true`. [`Self::NotRequired`] is `false`. Omission
/// leaves [`AuthnRequest::force_authn`] as `None`. When `ForceAuthn` is
/// required, authenticate the presenter again instead of reusing an identity
/// provider session. When this and [`IsPassive`] are both required, do not
/// freshly authenticate the presenter unless `IsPassive` can be met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "ForceAuthn is an xs:boolean")]
pub enum ForceAuthn {
    /// `ForceAuthn="true"`.
    Required,
    /// `ForceAuthn="false"`.
    NotRequired,
}

impl ForceAuthn {
    pub(crate) fn from_bool(value: bool) -> Self {
        if value {
            Self::Required
        } else {
            Self::NotRequired
        }
    }

    pub(crate) fn as_bool(self) -> bool {
        match self {
            Self::Required => true,
            Self::NotRequired => false,
        }
    }
}

/// `IsPassive` on an `<AuthnRequest>` (Core §3.4.1).
///
/// [`Self::Required`] is `true`: do not take visible control of the user
/// interface. [`Self::NotRequired`] is `false`. Omission leaves
/// [`AuthnRequest::passive`] as `None`.
///
/// A reused session or an authentication method without user interaction can
/// meet it. When neither can, answer with [`crate::SsoOutcome::Failure`] and
/// [`crate::Status::responder`], optionally with
/// [`crate::SubordinateStatusCode::no_passive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "IsPassive is an xs:boolean")]
pub enum IsPassive {
    /// `IsPassive="true"`.
    Required,
    /// `IsPassive="false"`.
    NotRequired,
}

impl IsPassive {
    pub(crate) fn from_bool(value: bool) -> Self {
        if value {
            Self::Required
        } else {
            Self::NotRequired
        }
    }

    pub(crate) fn as_bool(self) -> bool {
        match self {
            Self::Required => true,
            Self::NotRequired => false,
        }
    }
}

/// Parsed AuthnRequest result.
#[derive(Debug, Clone)]
pub struct AuthnRequest {
    id: MessageId,
    issue_instant: SamlInstant,
    issuer: EntityId,
    destination: Option<EndpointUrl>,
    acs_url: Option<EndpointUrl>,
    protocol_binding: Option<SsoResponseBinding>,
    acs_index: Option<u16>,
    attribute_consuming_service_index: Option<u16>,
    name_id_policy: Option<NameIdPolicy>,
    force_authn: Option<ForceAuthn>,
    passive: Option<IsPassive>,
    provider_name: Option<String>,
    requested_subject: Option<RequestedSubject>,
    requested_authn_context: Option<RequestedAuthnContext>,
    scoping: Result<Option<Box<crate::Scoping>>, String>,
}

/// An authentication request the identity provider will not fulfil.
///
/// Pass it to
/// [`IdentityProvider::respond_sso_refusal`](crate::IdentityProvider::respond_sso_refusal)
/// or
/// [`IdentityProvider::respond_sso_refusal_artifact`](crate::IdentityProvider::respond_sso_refusal_artifact)
/// to send a correlated SAML error response.
#[derive(Clone)]
pub struct RefusedAuthnRequest {
    pub(crate) request: AuthnRequest,
    pub(crate) relay_state: Option<super::RelayState>,
    pub(crate) reason: AuthnRequestRefusalReason,
    pub(crate) status: Status,
    pub(crate) content_error: Option<Arc<SamlError>>,
}

impl RefusedAuthnRequest {
    pub(crate) fn new(
        request: AuthnRequest,
        relay_state: Option<super::RelayState>,
        refusal: Refusal,
    ) -> Self {
        let (reason, status, content_error) = match refusal {
            Refusal::Unsigned => (
                AuthnRequestRefusalReason::Unsigned,
                Status::requester().with_request_denied(),
                None,
            ),
            Refusal::Version(mismatch) => (
                AuthnRequestRefusalReason::VersionMismatch,
                mismatch.status(),
                None,
            ),
            Refusal::Content(ContentFault::UnsupportedProtocolBinding(error)) => (
                AuthnRequestRefusalReason::UnsupportedProtocolBinding,
                Status::requester().with_subordinate(SubordinateStatusCode::unsupported_binding()),
                Some(Arc::new(error)),
            ),
            Refusal::Content(ContentFault::Malformed(error)) => (
                AuthnRequestRefusalReason::MalformedRequest,
                Status::requester(),
                Some(Arc::new(error)),
            ),
            Refusal::RepeatedNameIdPolicy => (
                AuthnRequestRefusalReason::RepeatedNameIdPolicy,
                Status::requester(),
                None,
            ),
            Refusal::OutsideAgeWindow => (
                AuthnRequestRefusalReason::OutsideAgeWindow,
                Status::requester().with_request_denied(),
                None,
            ),
        };
        Self {
            request,
            relay_state,
            reason,
            status,
            content_error,
        }
    }

    /// Why the identity provider refuses the request.
    pub fn reason(&self) -> AuthnRequestRefusalReason {
        self.reason
    }

    /// Borrow the local cause, if any. Use [`Self::reason`] to classify the refusal.
    ///
    /// Keep this diagnostic out of browser responses and operational events.
    pub fn error(&self) -> Option<&SamlError> {
        self.content_error.as_deref()
    }

    /// Why the request content was refused, for
    /// [`AuthnRequestRefusalReason::MalformedRequest`] and
    /// [`AuthnRequestRefusalReason::UnsupportedProtocolBinding`].
    ///
    /// The error stays local: the response carries only the SAML status.
    pub fn content_error(&self) -> Option<&SamlError> {
        self.error()
    }
}

impl std::fmt::Debug for RefusedAuthnRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefusedAuthnRequest")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// Why [`IdentityProvider::receive_sso`](crate::IdentityProvider::receive_sso)
/// refuses an authentication request it could otherwise answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthnRequestRefusalReason {
    /// No verified signature covers the request, and the service provider's
    /// metadata sets `AuthnRequestsSigned` or this identity provider requires
    /// signed requests. The status is `Requester` with `RequestDenied`.
    Unsigned,
    /// The request `IssueInstant` is outside the age window that
    /// [`SamlValidationContext::with_authn_request_age`](crate::SamlValidationContext::with_authn_request_age)
    /// sets. The status is `Requester` with `RequestDenied`.
    OutsideAgeWindow,
    /// The request has more than one `NameIDPolicy`, which `AuthnRequestType`
    /// allows once.
    RepeatedNameIdPolicy,
    /// The request's `ProtocolBinding` names a binding that the `Response`
    /// cannot use: HTTP-Redirect, SOAP, or a URI that is not HTTP-POST,
    /// HTTP-POST-SimpleSign, or HTTP-Artifact. The status is `Requester` with
    /// `UnsupportedBinding`, and the response goes to the service provider's
    /// default assertion consumer service.
    UnsupportedProtocolBinding,
    /// The request has content that the identity provider cannot read: a
    /// second `Subject` or `RequestedAuthnContext`, a `Subject` with more than
    /// one identifier, a `RequestedAuthnContext` without references or with
    /// both kinds, a `Comparison`, `ForceAuthn`, `IsPassive`, `AllowCreate`,
    /// `AssertionConsumerServiceIndex`, or `AttributeConsumingServiceIndex`
    /// outside its schema type, or an
    /// `AssertionConsumerServiceURL` that fails [`EndpointUrl::try_new`]. The
    /// status is `Requester`.
    /// [`RefusedAuthnRequest::content_error`] says what was wrong.
    ///
    /// When the fault is in `AssertionConsumerServiceURL` or
    /// `AssertionConsumerServiceIndex`, the response goes to the service
    /// provider's default assertion consumer service.
    MalformedRequest,
    /// The request's `Version` is later than `2.0`, such as `2.1` or `3.0`.
    /// The status is `VersionMismatch`, with `RequestVersionTooHigh` for a
    /// later major version, and the response goes to the service provider's
    /// default assertion consumer service, as every response to a request of
    /// a later version does.
    VersionMismatch,
}

impl std::fmt::Display for AuthnRequestRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsigned => f.write_str("the request is unsigned"),
            Self::OutsideAgeWindow => {
                f.write_str("the request IssueInstant is outside the age window")
            }
            Self::RepeatedNameIdPolicy => f.write_str("the request has more than one NameIDPolicy"),
            Self::UnsupportedProtocolBinding => {
                f.write_str("the request ProtocolBinding cannot carry the response")
            }
            Self::MalformedRequest => f.write_str("the request content is malformed"),
            Self::VersionMismatch => f.write_str("the request Version is later than 2.0"),
        }
    }
}

/// Why `receive_sso` refuses a request, with what its answer needs.
pub(crate) enum Refusal {
    Unsigned,
    Version(RequestVersionMismatch),
    Content(ContentFault),
    RepeatedNameIdPolicy,
    OutsideAgeWindow,
}

/// Request content that the identity provider cannot read or answer.
pub(crate) enum ContentFault {
    UnsupportedProtocolBinding(SamlError),
    Malformed(SamlError),
}

pub(crate) struct ReadAuthnRequest {
    pub(crate) request: AuthnRequest,
    pub(crate) refusal: Option<Refusal>,
}

impl AuthnRequest {
    /// Request ID, with XML whitespace collapsed as for an `xs:ID`.
    pub fn id(&self) -> &MessageId {
        &self.id
    }

    /// Request `IssueInstant`, normalized according to XML Schema whitespace rules.
    pub fn issue_instant(&self) -> &SamlInstant {
        &self.issue_instant
    }

    /// Request issuer.
    pub fn issuer(&self) -> &EntityId {
        &self.issuer
    }

    /// `Destination`, when present, with its XML Schema `anyURI` whitespace
    /// collapsed.
    pub fn destination(&self) -> Option<&EndpointUrl> {
        self.destination.as_ref()
    }

    /// `AssertionConsumerServiceURL`, when present, with its XML Schema
    /// `anyURI` whitespace collapsed.
    pub fn acs_url(&self) -> Option<&EndpointUrl> {
        self.acs_url.as_ref()
    }

    /// Requested browser response binding. Returns `None` for PAOS requests.
    pub fn protocol_binding(&self) -> Option<SsoResponseBinding> {
        self.protocol_binding
    }

    /// Requested `AttributeConsumingServiceIndex`, independent of the response endpoint.
    /// Resolve it with [`crate::ServiceProviderPeer::attribute_consuming_service`]
    /// or [`crate::IdentityProvider::attribute_consuming_service`].
    pub fn attribute_consuming_service_index(&self) -> Option<u16> {
        self.attribute_consuming_service_index
    }

    /// Requested `AssertionConsumerServiceIndex`, when present.
    pub fn acs_index(&self) -> Option<u16> {
        self.acs_index
    }

    /// NameIDPolicy, when present.
    pub fn name_id_policy(&self) -> Option<&NameIdPolicy> {
        self.name_id_policy.as_ref()
    }

    /// `ForceAuthn`, when set. See [`ForceAuthn`].
    pub fn force_authn(&self) -> Option<ForceAuthn> {
        self.force_authn
    }

    /// Whether the SP requires fresh authentication of the presenter.
    ///
    /// Omitted and false `ForceAuthn` both return `false`. Use [`Self::force_authn`]
    /// to distinguish them. Honor [`Self::passive`] even when this returns `true`.
    /// Check [`crate::Received::authentication`] separately to verify who sent the request.
    pub fn requires_fresh_authentication(&self) -> bool {
        self.force_authn == Some(ForceAuthn::Required)
    }

    /// `IsPassive`, when set. See [`IsPassive`].
    pub fn passive(&self) -> Option<IsPassive> {
        self.passive
    }

    /// The requester's human-readable `ProviderName`, when present.
    pub fn provider_name(&self) -> Option<&str> {
        self.provider_name.as_deref()
    }

    /// Requested `<Subject>`, when present. See [`RequestedSubject`].
    pub fn requested_subject(&self) -> Option<&RequestedSubject> {
        self.requested_subject.as_ref()
    }

    /// Read the optional [scope](crate::Scoping) before deciding whether to proxy.
    /// Direct authentication does not require reading it.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for unsupported scope content, including
    /// duplicate scopes and counts outside `u32`. Never forward on error.
    pub fn scoping(&self) -> Result<Option<&crate::Scoping>, SamlError> {
        self.scoping
            .as_ref()
            .map(|value| value.as_deref())
            .map_err(|reason| SamlError::Invalid(reason.clone()))
    }

    /// `<RequestedAuthnContext>`, when present. See [`RequestedAuthnContext`].
    pub fn requested_authn_context(&self) -> Option<&RequestedAuthnContext> {
        self.requested_authn_context.as_ref()
    }
}

impl AuthnRequest {
    /// The request with only its `ID`, `IssueInstant`, `Issuer`, and
    /// `Destination` read, for a request whose other content is not relied on.
    pub(crate) fn without_content(root: &SamlElement) -> Result<Self, SamlError> {
        Ok(Self {
            id: MessageId::answerable(
                "AuthnRequest",
                collapse_whitespace(root.attr("ID").ok_or_else(|| {
                    SamlError::Invalid("missing extracted field request.id".into())
                })?),
            )?,
            issue_instant: required_saml_utc_instant(
                root.attr("IssueInstant"),
                "AuthnRequest",
                "IssueInstant",
            )?,
            issuer: EntityId::try_new(
                root.child_named("Issuer")
                    .ok_or_else(|| SamlError::Invalid("missing extracted field issuer".into()))?
                    .text
                    .as_str(),
            )?,
            destination: optional_endpoint(root.attr("Destination"))?,
            acs_url: None,
            protocol_binding: None,
            acs_index: None,
            attribute_consuming_service_index: None,
            name_id_policy: None,
            force_authn: None,
            passive: None,
            provider_name: None,
            requested_subject: None,
            requested_authn_context: None,
            scoping: Ok(None),
        })
    }

    pub(crate) fn read(root: &SamlElement, xml: &str) -> Result<ReadAuthnRequest, SamlError> {
        Self::read_content(
            root,
            xml,
            RequestedEndpoint::read(root, optional_response_binding(root)),
        )
    }

    pub(crate) fn read_paos(root: &SamlElement, xml: &str) -> Result<ReadAuthnRequest, SamlError> {
        let binding = root.attr("ProtocolBinding");
        let mut read = Self::read_content(root, xml, RequestedEndpoint::read(root, Ok(None)))?;
        let fault = if root.attr("AssertionConsumerServiceIndex").is_some()
            && (root.attr("AssertionConsumerServiceURL").is_some() || binding.is_some())
        {
            Some(ContentFault::Malformed(SamlError::ProtocolProfile(
                "AssertionConsumerServiceIndex excludes AssertionConsumerServiceURL and ProtocolBinding".into(),
            )))
        } else {
            binding
                .filter(|value| collapse_whitespace(value) != crate::metadata::PAOS_BINDING)
                .map(|value| {
                    ContentFault::UnsupportedProtocolBinding(SamlError::Invalid(format!(
                        "unsupported PAOS AuthnRequest ProtocolBinding {value}"
                    )))
                })
        };
        if let Some(fault) = fault {
            read.refusal = Some(Refusal::Content(fault));
        }
        Ok(read)
    }

    fn read_content(
        root: &SamlElement,
        xml: &str,
        endpoint: Result<RequestedEndpoint, ContentFault>,
    ) -> Result<ReadAuthnRequest, SamlError> {
        let addressed = Self::without_content(root)?;
        let (endpoint, mut fault) = match endpoint {
            Ok(endpoint) => (endpoint, None),
            Err(endpoint_fault) => (RequestedEndpoint::default(), Some(endpoint_fault)),
        };
        let mut policies = root.children_named("NameIDPolicy");
        let policy = policies.next();
        let repeated = policies.next().is_some();
        let name_id_policy = if repeated {
            None
        } else {
            policy.and_then(|policy| readable(&mut fault, read_policy(policy)))
        };
        let force_authn =
            readable(&mut fault, optional_flag(root, "ForceAuthn")).map(ForceAuthn::from_bool);
        let passive =
            readable(&mut fault, optional_flag(root, "IsPassive")).map(IsPassive::from_bool);
        let requested_subject = readable(&mut fault, requested_subject(root, xml));
        let requested_authn_context = readable(
            &mut fault,
            single_child(root, "RequestedAuthnContext")
                .and_then(|context| context.map(RequestedAuthnContext::read).transpose()),
        );
        Ok(ReadAuthnRequest {
            request: Self {
                acs_url: endpoint.acs_url,
                protocol_binding: endpoint.protocol_binding,
                acs_index: endpoint.acs_index,
                attribute_consuming_service_index: readable(
                    &mut fault,
                    optional_index(
                        root.attr("AttributeConsumingServiceIndex"),
                        "request.attributeConsumingServiceIndex",
                    ),
                ),
                name_id_policy,
                force_authn,
                passive,
                provider_name: root.attr("ProviderName").map(str::to_string),
                requested_subject,
                requested_authn_context,
                scoping: Scoping::read(root).map_err(|error| error.to_string()),
                ..addressed
            },
            refusal: fault
                .map(Refusal::Content)
                .or(repeated.then_some(Refusal::RepeatedNameIdPolicy)),
        })
    }
}

#[derive(Default)]
struct RequestedEndpoint {
    acs_url: Option<EndpointUrl>,
    protocol_binding: Option<SsoResponseBinding>,
    acs_index: Option<u16>,
}

impl RequestedEndpoint {
    fn read(
        root: &SamlElement,
        binding: Result<Option<SsoResponseBinding>, SamlError>,
    ) -> Result<Self, ContentFault> {
        let acs_url = optional_endpoint(root.attr("AssertionConsumerServiceURL"))
            .map_err(ContentFault::Malformed)?;
        let protocol_binding = binding.map_err(ContentFault::UnsupportedProtocolBinding)?;
        let acs_index = optional_index(
            root.attr("AssertionConsumerServiceIndex"),
            "request.assertionConsumerServiceIndex",
        )
        .map_err(ContentFault::Malformed)?;
        Ok(Self {
            acs_url,
            protocol_binding,
            acs_index,
        })
    }
}

fn readable<T>(fault: &mut Option<ContentFault>, read: Result<Option<T>, SamlError>) -> Option<T> {
    read.unwrap_or_else(|error| {
        fault.get_or_insert(ContentFault::Malformed(error));
        None
    })
}

fn optional_endpoint(value: Option<&str>) -> Result<Option<EndpointUrl>, SamlError> {
    value
        .map(|url| EndpointUrl::try_new(collapse_whitespace(url)))
        .transpose()
}

fn optional_index(value: Option<&str>, path: &str) -> Result<Option<u16>, SamlError> {
    value
        .map(|value| {
            xs_unsigned_short(value).ok_or_else(|| {
                SamlError::Invalid(format!("{path} must be an unsigned 16-bit integer"))
            })
        })
        .transpose()
}

fn read_policy(policy: &SamlElement) -> Result<Option<NameIdPolicy>, SamlError> {
    let format = policy
        .attr("Format")
        .map(|format| NameIdFormat::from_uri(&collapse_whitespace(format)));
    let qualifier = policy.attr("SPNameQualifier").map(str::to_owned);
    let allow_create = policy
        .attr("AllowCreate")
        .map(|value| {
            xs_boolean(Some(value)).ok_or_else(|| {
                SamlError::Invalid("NameIDPolicy AllowCreate must be a boolean".into())
            })
        })
        .transpose()?;
    Ok(NameIdPolicy::from_parsed(format, qualifier, allow_create))
}

fn optional_flag(root: &SamlElement, label: &str) -> Result<Option<bool>, SamlError> {
    root.attr(label)
        .map(|value| {
            xs_boolean(Some(value)).ok_or_else(|| {
                SamlError::Invalid(format!(
                    "AuthnRequest {label} must be an XML Schema boolean (true, false, 1, or 0)"
                ))
            })
        })
        .transpose()
}

fn single_child<'a>(
    parent: &'a SamlElement,
    name: &'static str,
) -> Result<Option<&'a SamlElement>, SamlError> {
    let mut children = parent.children_named(name);
    let child = children.next();
    if children.next().is_some() {
        return Err(SamlError::Invalid(format!(
            "AuthnRequest {name} must occur once"
        )));
    }
    Ok(child)
}

fn requested_subject(root: &SamlElement, xml: &str) -> Result<Option<RequestedSubject>, SamlError> {
    let Some(subject) = single_child(root, "Subject")? else {
        return Ok(None);
    };
    let identifier = requested_identifier(subject)?;
    let confirmations = subject
        .children_named("SubjectConfirmation")
        .map(|node| SubjectConfirmation::from_raw_xml(&xml[node.start..node.end]))
        .collect();
    Ok(Some(RequestedSubject::new(identifier, confirmations)))
}

fn requested_identifier(subject: &SamlElement) -> Result<RequestedSubjectIdentifier, SamlError> {
    let name_id = single_child(subject, "NameID")?;
    let base_id = single_child(subject, "BaseID")?;
    let encrypted_id = single_child(subject, "EncryptedID")?;
    let identifiers = [name_id, base_id, encrypted_id]
        .into_iter()
        .filter(Option::is_some)
        .count();
    if identifiers > 1 {
        return Err(SamlError::Invalid(
            "AuthnRequest Subject must contain one identifier element".into(),
        ));
    }
    if let Some(value) = name_id {
        return Ok(RequestedSubjectIdentifier::NameId(received_name_id(value)));
    }
    if base_id.is_some() {
        return Ok(RequestedSubjectIdentifier::BaseId);
    }
    if encrypted_id.is_some() {
        return Ok(RequestedSubjectIdentifier::EncryptedId);
    }
    Ok(RequestedSubjectIdentifier::NoIdentifier)
}

fn optional_response_binding(root: &SamlElement) -> Result<Option<SsoResponseBinding>, SamlError> {
    let Some(protocol_binding) = root.attr("ProtocolBinding") else {
        return Ok(None);
    };
    let binding = Binding::from_urn(&collapse_whitespace(protocol_binding)).ok_or_else(|| {
        SamlError::Invalid(format!(
            "unsupported AuthnRequest ProtocolBinding {protocol_binding}"
        ))
    })?;
    SsoResponseBinding::try_from(binding).map(Some)
}
