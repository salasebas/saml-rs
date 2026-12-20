use crate::constants::status_code;
use crate::error::SamlError;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestVersionMismatch {
    SameMajor,
    NewerMajor,
}

impl RequestVersionMismatch {
    pub(crate) fn for_request(version: &str) -> Result<Option<Self>, SamlError> {
        match DeclaredVersion::of(version) {
            DeclaredVersion::Saml20 => Ok(None),
            DeclaredVersion::Newer(mismatch) => Ok(Some(mismatch)),
            DeclaredVersion::Older => Err(older_request_version()),
            DeclaredVersion::Malformed => {
                Err(SamlError::ProtocolProfile("invalid request Version".into()))
            }
        }
    }

    pub(crate) fn status(self) -> Status {
        let status = Status::version_mismatch();
        match self {
            Self::SameMajor => status,
            Self::NewerMajor => {
                status.with_subordinate(SubordinateStatusCode::request_version_too_high())
            }
        }
    }
}

enum DeclaredVersion {
    Saml20,
    Newer(RequestVersionMismatch),
    Older,
    Malformed,
}

impl DeclaredVersion {
    fn of(version: &str) -> Self {
        if version == "2.0" {
            return Self::Saml20;
        }
        let Some((major, minor)) = version.split_once('.') else {
            return Self::Malformed;
        };
        if [major, minor]
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Self::Malformed;
        }
        match major.trim_start_matches('0') {
            "" | "1" => Self::Older,
            "2" => Self::Newer(RequestVersionMismatch::SameMajor),
            _ => Self::Newer(RequestVersionMismatch::NewerMajor),
        }
    }
}

fn older_request_version() -> SamlError {
    SamlError::ProtocolProfile("request Version is too low for a SAML 2.0 response".into())
}

/// The statuses that a SAML 2.0 response may report to a request, by the
/// request's `Version` (Core §4.1.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnswerableStatuses {
    /// Any status: the request declares major version 2, or no `major.minor`
    /// version.
    Any,
    /// Only `VersionMismatch` with `RequestVersionTooHigh`: the request
    /// declares a later major version.
    RequestVersionTooHigh,
}

/// The statuses that a SAML 2.0 response may report to a request whose
/// `Version` is `version`.
///
/// A major version below 2 returns an error, because Core §4.1.3.2 bars a
/// response version above the request version. A missing or malformed
/// `Version` declares no version.
pub(crate) fn answerable_statuses(version: Option<&str>) -> Result<AnswerableStatuses, SamlError> {
    match version.map(DeclaredVersion::of) {
        Some(DeclaredVersion::Older) => Err(older_request_version()),
        Some(DeclaredVersion::Newer(RequestVersionMismatch::NewerMajor)) => {
            Ok(AnswerableStatuses::RequestVersionTooHigh)
        }
        Some(
            DeclaredVersion::Saml20
            | DeclaredVersion::Newer(RequestVersionMismatch::SameMajor)
            | DeclaredVersion::Malformed,
        )
        | None => Ok(AnswerableStatuses::Any),
    }
}

/// Top-level `StatusCode` value.
///
/// Core §3.2.2.2 allows only these four URIs. For logout, Core §3.7.3.2 says
/// it reports only the session authority's own session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "SAML Core permits only these four top-level status codes"
)]
pub enum TopLevelStatusCode {
    /// `urn:oasis:names:tc:SAML:2.0:status:Success`.
    Success,
    /// `urn:oasis:names:tc:SAML:2.0:status:Requester`.
    Requester,
    /// `urn:oasis:names:tc:SAML:2.0:status:Responder`.
    Responder,
    /// `urn:oasis:names:tc:SAML:2.0:status:VersionMismatch`.
    VersionMismatch,
}

impl TopLevelStatusCode {
    /// Absolute URI carried in `StatusCode/@Value`.
    pub fn as_uri(self) -> &'static str {
        match self {
            Self::Success => status_code::SUCCESS,
            Self::Requester => status_code::REQUESTER,
            Self::Responder => status_code::RESPONDER,
            Self::VersionMismatch => status_code::VERSION_MISMATCH,
        }
    }

    pub(crate) fn from_uri(uri: &str) -> Option<Self> {
        [
            Self::Success,
            Self::Requester,
            Self::Responder,
            Self::VersionMismatch,
        ]
        .into_iter()
        .find(|code| code.as_uri() == uri)
    }
}

/// Optional second-level `StatusCode`.
///
/// Each second-level code that SAML Core §3.2.2.2 defines has a constructor,
/// such as [`Self::no_passive`]. Any other absolute URI goes through
/// [`Self::try_new`]. A code read from a received response holds the peer's
/// `Value` with XML Schema `anyURI` whitespace collapsed, so it equals the
/// constructor's value when the peer sent that code.
///
/// # Examples
///
/// ```
/// use saml_rs::{Status, SubordinateStatusCode};
///
/// let status = Status::responder().with_subordinate(SubordinateStatusCode::no_passive());
/// assert_eq!(status.subordinate(), Some(&SubordinateStatusCode::no_passive()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubordinateStatusCode {
    uri: String,
}

impl SubordinateStatusCode {
    /// `urn:oasis:names:tc:SAML:2.0:status:AuthnFailed`.
    ///
    /// An identity provider may answer with it when it could not authenticate
    /// the principal.
    pub fn authn_failed() -> Self {
        Self {
            uri: status_code::AUTHN_FAILED.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:InvalidAttrNameOrValue`.
    ///
    /// A responder reports with it unexpected or invalid content in an
    /// `Attribute` or `AttributeValue`.
    pub fn invalid_attr_name_or_value() -> Self {
        Self {
            uri: status_code::INVALID_ATTR_NAME_OR_VALUE.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy`.
    ///
    /// An identity provider may answer with it when it cannot or will not meet
    /// the request's [`crate::NameIdPolicy`].
    pub fn invalid_name_id_policy() -> Self {
        Self {
            uri: status_code::INVALID_NAME_ID_POLICY.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext`.
    ///
    /// An identity provider may answer with it under top-level `Responder`
    /// when it cannot meet a [`crate::RequestedAuthnContext`].
    pub fn no_authn_context() -> Self {
        Self {
            uri: status_code::NO_AUTHN_CONTEXT.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:NoAvailableIDP`.
    ///
    /// An intermediary reports with it that none of the identity providers it
    /// supports in an `IDPList` is available.
    pub fn no_available_idp() -> Self {
        Self {
            uri: status_code::NO_AVAILABLE_IDP.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:NoPassive`.
    ///
    /// An identity provider may answer with it when it cannot authenticate the
    /// principal passively, as [`crate::IsPassive::Required`] asks.
    pub fn no_passive() -> Self {
        Self {
            uri: status_code::NO_PASSIVE.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:NoSupportedIDP`.
    ///
    /// An intermediary reports with it that it supports none of the identity
    /// providers in an `IDPList`.
    pub fn no_supported_idp() -> Self {
        Self {
            uri: status_code::NO_SUPPORTED_IDP.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:PartialLogout`.
    ///
    /// A session authority reports with it that it could not propagate logout
    /// to every other session participant.
    pub fn partial_logout() -> Self {
        Self {
            uri: status_code::PARTIAL_LOGOUT.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:ProxyCountExceeded`.
    ///
    /// A responder reports with it that it cannot authenticate the principal
    /// itself and may not proxy the request further.
    pub fn proxy_count_exceeded() -> Self {
        Self {
            uri: status_code::PROXY_COUNT_EXCEEDED.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:RequestDenied`.
    ///
    /// A responder may answer with it when it can process the request and
    /// chooses not to.
    pub fn request_denied() -> Self {
        Self {
            uri: status_code::REQUEST_DENIED.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported`.
    ///
    /// A responder reports with it that it does not support the request.
    pub fn request_unsupported() -> Self {
        Self {
            uri: status_code::REQUEST_UNSUPPORTED.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:RequestVersionDeprecated`.
    ///
    /// A responder reports with it that it processes no request with the
    /// request's protocol version.
    pub fn request_version_deprecated() -> Self {
        Self {
            uri: status_code::REQUEST_VERSION_DEPRECATED.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:RequestVersionTooHigh`.
    ///
    /// A responder reports with it that the request's protocol version is a
    /// major upgrade from the highest version it supports.
    pub fn request_version_too_high() -> Self {
        Self {
            uri: status_code::REQUEST_VERSION_TOO_HIGH.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:RequestVersionTooLow`.
    ///
    /// A responder reports with it that the request's protocol version is too
    /// low.
    pub fn request_version_too_low() -> Self {
        Self {
            uri: status_code::REQUEST_VERSION_TOO_LOW.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:ResourceNotRecognized`.
    ///
    /// A responder reports with it that the request's resource value is invalid
    /// or unrecognized.
    pub fn resource_not_recognized() -> Self {
        Self {
            uri: status_code::RESOURCE_NOT_RECOGNIZED.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:TooManyResponses`.
    ///
    /// A responder reports with it that the response would contain more
    /// elements than it can return.
    pub fn too_many_responses() -> Self {
        Self {
            uri: status_code::TOO_MANY_RESPONSES.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:UnknownAttrProfile`.
    ///
    /// An entity reports with it an attribute drawn from an attribute profile it
    /// does not know.
    pub fn unknown_attr_profile() -> Self {
        Self {
            uri: status_code::UNKNOWN_ATTR_PROFILE.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal`.
    ///
    /// A responder may answer with it when it does not recognize the principal
    /// that the request names or implies.
    pub fn unknown_principal() -> Self {
        Self {
            uri: status_code::UNKNOWN_PRINCIPAL.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:UnsupportedBinding`.
    ///
    /// An identity provider may answer with it under top-level `Requester`
    /// when it cannot send the `Response` with the `ProtocolBinding` the
    /// request names.
    pub fn unsupported_binding() -> Self {
        Self {
            uri: status_code::UNSUPPORTED_BINDING.to_string(),
        }
    }

    /// Wrap an absolute status-code URI read as an `xs:anyURI`.
    ///
    /// Pass the URI as written, including any literal `&`, `'`, `"`, `<`, or
    /// `>`. The XML writer escapes the attribute value when it generates the
    /// response. XML whitespace is collapsed: surrounding whitespace is
    /// removed, and each inner run becomes one space, which
    /// [`Self::as_uri`] returns.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when `uri` is not an absolute URI
    /// reference.
    pub fn try_new(uri: impl Into<String>) -> Result<Self, SamlError> {
        let uri = uri.into();
        if !is_absolute_uri_reference(&uri) {
            return Err(SamlError::Invalid(
                "subordinate status code must be an absolute URI reference".into(),
            ));
        }
        Ok(Self {
            uri: collapse_whitespace(&uri),
        })
    }

    /// URI carried in the nested `StatusCode/@Value`.
    pub fn as_uri(&self) -> &str {
        &self.uri
    }
}

/// Top-level `StatusCode` and an optional subordinate code.
///
/// When reading a response, the crate collapses XML whitespace in both code
/// values. An empty top-level value returns [`SamlError::StatusMissing`].
/// An empty subordinate value is treated as absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    top_level: TopLevelStatusCode,
    subordinate: Option<SubordinateStatusCode>,
}

impl Status {
    /// Top-level `Success` and no subordinate code.
    pub fn success() -> Self {
        Self::from_top_level(TopLevelStatusCode::Success)
    }

    /// Top-level `Requester` and no subordinate code.
    pub fn requester() -> Self {
        Self::from_top_level(TopLevelStatusCode::Requester)
    }

    /// Top-level `Responder` and no subordinate code.
    pub fn responder() -> Self {
        Self::from_top_level(TopLevelStatusCode::Responder)
    }

    /// Top-level `VersionMismatch` and no subordinate code.
    pub fn version_mismatch() -> Self {
        Self::from_top_level(TopLevelStatusCode::VersionMismatch)
    }

    pub(crate) fn from_top_level(top_level: TopLevelStatusCode) -> Self {
        Self {
            top_level,
            subordinate: None,
        }
    }

    pub(crate) fn received(top_level: &str, subordinate: Option<&str>) -> Result<Self, SamlError> {
        let uri = collapse_whitespace(top_level);
        if uri.is_empty() {
            return Err(SamlError::StatusMissing);
        }
        let top_level = TopLevelStatusCode::from_uri(&uri).ok_or_else(|| {
            SamlError::ProtocolProfile(format!(
                "top-level StatusCode {top_level} is not a SAML top-level status code"
            ))
        })?;
        Ok(Self {
            top_level,
            subordinate: subordinate
                .map(collapse_whitespace)
                .filter(|uri| !uri.is_empty())
                .map(|uri| SubordinateStatusCode { uri }),
        })
    }

    pub(crate) fn require_success(self) -> Result<(), SamlError> {
        match self.top_level {
            TopLevelStatusCode::Success => Ok(()),
            TopLevelStatusCode::Requester
            | TopLevelStatusCode::Responder
            | TopLevelStatusCode::VersionMismatch => Err(SamlError::StatusNotSuccess {
                status: self,
                status_message: None,
            }),
        }
    }

    /// Nest a subordinate `StatusCode` under the top-level code.
    ///
    /// A later call replaces the previous subordinate code.
    #[must_use]
    pub fn with_subordinate(mut self, subordinate: SubordinateStatusCode) -> Self {
        self.subordinate = Some(subordinate);
        self
    }

    /// Set the subordinate code to `RequestDenied`, keeping the top-level code.
    ///
    /// Compare a login response with `Status::responder().with_request_denied()`
    /// to recognize the decision from [`crate::SsoOutcome::request_denied`].
    /// A `Requester` denial has a different status.
    #[must_use]
    pub fn with_request_denied(self) -> Self {
        self.with_subordinate(SubordinateStatusCode::request_denied())
    }

    pub(crate) fn check_writable(&self) -> Result<(), SamlError> {
        if self
            .subordinate
            .as_ref()
            .is_some_and(|code| !is_absolute_uri_reference(code.as_uri()))
        {
            return Err(SamlError::Invalid(
                "a subordinate status code must be an absolute URI reference".into(),
            ));
        }
        Ok(())
    }

    /// Top-level status code.
    pub fn top_level(&self) -> TopLevelStatusCode {
        self.top_level
    }

    /// Subordinate status code, when one was supplied.
    pub fn subordinate(&self) -> Option<&SubordinateStatusCode> {
        self.subordinate.as_ref()
    }
}

/// Operator diagnostic from the peer's authenticated SAML response.
///
/// Read the peer's text explicitly with [`Self::as_str`]. Debug output omits it.
#[derive(Clone, PartialEq, Eq)]
pub struct StatusMessage(pub(crate) String);

impl StatusMessage {
    /// Return the peer's diagnostic as XML-decoded text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for StatusMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatusMessage").finish_non_exhaustive()
    }
}
