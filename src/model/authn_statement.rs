use super::authn_context::AuthnContextReference;
use super::authn_details::{AuthnContext, StatementChildren, SubjectLocality};
use super::identifiers::{SamlInstant, SessionIndex};
use crate::error::{SamlError, TimeWindowField};
use crate::xml::parse_saml_utc_instant;
use time::OffsetDateTime;

/// One `<AuthnStatement>` of an accepted assertion.
///
/// Each value keeps that statement's `SessionIndex`, `AuthnInstant`,
/// `SessionNotOnOrAfter`, `AuthnContext`, and `SubjectLocality` together.
/// [`crate::SsoSession::authn_statements`] lists one value for each statement,
/// in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthnStatement {
    session_index: Option<SessionIndex>,
    authn_instant: SamlInstant,
    session_not_on_or_after: Option<SamlInstant>,
    authn_context: AuthnContext,
    subject_locality: Option<SubjectLocality>,
}

pub(crate) fn earliest_authn_session_expiration<'a>(
    values: impl IntoIterator<Item = &'a str>,
    error_field: TimeWindowField,
) -> Result<Option<OffsetDateTime>, SamlError> {
    let mut earliest = None;
    for value in values {
        let candidate = parse_saml_utc_instant(value)
            .ok_or(SamlError::TimeWindowInvalid { field: error_field })?;
        if earliest.is_none_or(|current| candidate < current) {
            earliest = Some(candidate);
        }
    }
    Ok(earliest)
}

impl AuthnStatement {
    pub(super) fn new(
        session_index: Option<SessionIndex>,
        authn_instant: SamlInstant,
        session_not_on_or_after: Option<SamlInstant>,
        children: StatementChildren,
    ) -> Self {
        Self {
            session_index,
            authn_instant,
            session_not_on_or_after,
            authn_context: children.authn_context,
            subject_locality: children.subject_locality,
        }
    }

    /// The reported authentication context. An accepted statement has
    /// exactly one.
    pub fn authn_context(&self) -> &AuthnContext {
        &self.authn_context
    }

    /// The `AuthnContextClassRef` URI reported by this statement, if present.
    ///
    /// A declaration alone gives `None`. A reported URI can be relative or
    /// empty. Use [`Self::authn_context`] for declarations and authorities.
    pub fn authn_context_class_uri(&self) -> Option<&str> {
        self.authn_context
            .class_reference()
            .map(AuthnContextReference::uri)
    }

    /// The reported network location, when present.
    pub fn subject_locality(&self) -> Option<&SubjectLocality> {
        self.subject_locality.as_ref()
    }

    /// SessionIndex, when present.
    pub fn session_index(&self) -> Option<&SessionIndex> {
        self.session_index.as_ref()
    }

    /// `AuthnInstant`: the time at which the identity provider authenticated
    /// the subject. An accepted statement always has one.
    ///
    /// An accepted value is a UTC `xs:dateTime` ending in `Z`, normalized
    /// according to XML Schema whitespace rules. The service provider does
    /// not compare it with other instants.
    pub fn authn_instant(&self) -> &SamlInstant {
        &self.authn_instant
    }

    /// `SessionNotOnOrAfter`, when present: the instant after which the
    /// identity provider asks the service provider to end this session.
    ///
    /// An accepted value is a UTC `xs:dateTime` ending in `Z`, normalized
    /// according to XML Schema whitespace rules.
    ///
    /// The assertion's `Conditions@NotOnOrAfter` is
    /// [`crate::SsoSession::not_on_or_after`].
    pub fn session_not_on_or_after(&self) -> Option<&SamlInstant> {
        self.session_not_on_or_after.as_ref()
    }
}
