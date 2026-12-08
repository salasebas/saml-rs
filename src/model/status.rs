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
            Self::NewerMajor => status.with_subordinate(SubordinateStatusCode {
                uri: status_code::REQUEST_VERSION_TOO_HIGH.to_string(),
            }),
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
/// [`Self::partial_logout`] is Core §3.7.3.2 `PartialLogout`. A URI without a
/// constructor here goes through [`Self::try_new`]. A code read from a
/// received response holds the peer's `Value` with XML Schema `anyURI`
/// whitespace collapsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubordinateStatusCode {
    uri: String,
}

impl SubordinateStatusCode {
    /// `urn:oasis:names:tc:SAML:2.0:status:PartialLogout`.
    pub fn partial_logout() -> Self {
        Self {
            uri: status_code::PARTIAL_LOGOUT.to_string(),
        }
    }

    /// `urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal`.
    ///
    /// A name identifier management responder may answer with it when it does
    /// not recognize the identifier.
    pub fn unknown_principal() -> Self {
        Self {
            uri: status_code::UNKNOWN_PRINCIPAL.to_string(),
        }
    }

    pub(crate) fn request_denied() -> Self {
        Self {
            uri: status_code::REQUEST_DENIED.to_string(),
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
