use super::attributes::Attributes;
use super::audience_restriction::AudienceRestriction;
use super::authn_statement::AuthnStatement;
use super::extract::{
    assertion_subject_name_id, audience_restrictions_from_extract, authn_statements_from_extract,
    conditions_instants, extracted_assertion, optional_request_id, required_saml_utc_instant,
    required_str, subject_confirmations_from_extract,
};
use super::identifiers::{AssertionId, MessageId, SamlInstant, SessionIndex};
use super::subject::{NameId, SubjectConfirmation};
use super::subject_identifier::{PairwiseId, SubjectId};
use super::validation::system_time_from_offset_datetime;
use super::{
    earliest_authn_session_expiration, LogoutSubject, RelayState, ReplayKey, ReplayPolicy,
    SamlValidationContext,
};
use crate::assertion_acceptance::{
    assertion_replays, latest_bearer_not_on_or_after, AssertionReplayId,
};
use crate::config::EntityId;
use crate::constants::namespace;
use crate::error::{SamlError, TimeWindowField};
use crate::flow::FlowResult;
use crate::util::Value;
use crate::validator::{honoured_deadline, is_too_far_ahead};
use crate::xml::fields::{login_response, response};
#[cfg(test)]
use crate::xml::protocol_element::parse_saml_with_limits;
use crate::xml::{dom, parse_saml_utc_instant, XmlLimits};
use std::time::SystemTime;
use time::{Duration, OffsetDateTime};

const REPLAY_EXPIRATION_FIELD: TimeWindowField = TimeWindowField::ReplayExpiration;

/// The SAML `<Response>` of a Web Browser SSO login, as a message type.
///
/// It names the message in [`crate::Inbound`] and [`crate::Outbound`]. It has
/// no values: a service provider receives
/// the accepted response as an [`SsoSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an uninhabited marker that names the login Response message type"
)]
pub enum SsoResponse {}

/// Authenticated SAML objects covered by one verified embedded XML signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the non-empty combinations of the two objects the evidence reports: the Response root and the consumed assertion"
)]
pub enum VerifiedXmlSignatureCoverage {
    /// The signature covers the top-level SAML `Response` element.
    ResponseRoot,
    /// The signature directly covers the Assertion consumed for this session.
    ConsumedAssertion,
    /// The signature covers both the Response root and the consumed Assertion.
    ResponseRootAndConsumedAssertion,
}

/// Evidence from one successfully verified embedded XML signature.
///
/// The algorithm URI comes from the exact `SignatureMethod` belonging to the
/// signature node that the XML verifier reported as valid. This evidence does
/// not contain raw XML, signature bytes, or certificate material, and exposing
/// it does not apply an application algorithm allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedXmlSignature {
    algorithm_uri: String,
    coverage: VerifiedXmlSignatureCoverage,
}

impl VerifiedXmlSignature {
    pub(crate) fn from_verified_coverage(
        algorithm_uri: String,
        response_covered: bool,
        assertion_directly_covered: bool,
    ) -> Option<Self> {
        let coverage = match (response_covered, assertion_directly_covered) {
            (true, true) => VerifiedXmlSignatureCoverage::ResponseRootAndConsumedAssertion,
            (true, false) => VerifiedXmlSignatureCoverage::ResponseRoot,
            (false, true) => VerifiedXmlSignatureCoverage::ConsumedAssertion,
            (false, false) => return None,
        };
        Some(Self {
            algorithm_uri,
            coverage,
        })
    }

    /// Exact XML-DSig `SignatureMethod@Algorithm` URI for this verified signature.
    pub fn algorithm_uri(&self) -> &str {
        &self.algorithm_uri
    }

    /// Authenticated SAML object coverage established by this signature's
    /// verified references.
    pub fn coverage(&self) -> VerifiedXmlSignatureCoverage {
        self.coverage
    }
}

/// Parsed SSO login session.
///
/// The assertion fields come from the first bearer assertion with an
/// `AuthnStatement`, in document order. A decrypted assertion stands in the
/// place of its `EncryptedAssertion` in that order. A response in which no
/// bearer assertion has one is rejected.
///
/// Cloning a session copies its typed values. The session does not retain
/// the full response XML. Its `Debug` output can still include personal data.
#[derive(Debug, Clone)]
pub struct SsoSession {
    pub(crate) assertion_digest: Option<Vec<u8>>,
    response_id: MessageId,
    response_issue_instant: SamlInstant,
    assertion_id: AssertionId,
    assertion_issue_instant: SamlInstant,
    issuer: EntityId,
    response_issuer: Option<String>,
    response_issuer_format: Option<String>,
    assertion_issuer_format: Option<String>,
    incomplete_attribute_statement: bool,
    in_response_to: Option<MessageId>,
    relay_state: Option<RelayState>,
    name_id: Option<NameId>,
    subject_confirmations: Vec<SubjectConfirmation>,
    attributes: Attributes,
    authn_statements: Vec<AuthnStatement>,
    audience_restrictions: Vec<AudienceRestriction>,
    not_before: Option<SamlInstant>,
    not_on_or_after: Option<SamlInstant>,
    session_not_on_or_after: Option<SystemTime>,
    one_time_use: bool,
    binding_signature_algorithm_uri: Option<String>,
    verified_xml_signatures: Vec<VerifiedXmlSignature>,
}

#[derive(Debug)]
pub(crate) struct ParsedSsoSession {
    pub(crate) session: SsoSession,
    other_assertions: Vec<AssertionReplayId>,
}

impl SsoSession {
    /// Response ID.
    pub fn response_id(&self) -> &MessageId {
        &self.response_id
    }

    /// Response `IssueInstant`, normalized according to XML Schema whitespace rules.
    pub fn response_issue_instant(&self) -> &SamlInstant {
        &self.response_issue_instant
    }

    /// Assertion ID.
    pub fn assertion_id(&self) -> &AssertionId {
        &self.assertion_id
    }

    /// Selected assertion `IssueInstant`, normalized according to XML Schema whitespace rules.
    pub fn assertion_issue_instant(&self) -> &SamlInstant {
        &self.assertion_issue_instant
    }

    /// The direct Response issuer, if present. Require a signed Response
    /// before relying on this value or its format for authentication.
    pub fn response_issuer(&self) -> Option<&str> {
        self.response_issuer.as_deref()
    }

    /// Explicit Format of the [Response issuer](Self::response_issuer).
    pub fn response_issuer_format(&self) -> Option<&str> {
        self.response_issuer_format.as_deref()
    }

    /// Explicit Format of the consumed assertion's [issuer](Self::issuer).
    pub fn assertion_issuer_format(&self) -> Option<&str> {
        self.assertion_issuer_format.as_deref()
    }

    /// Whether a statement lacks an Attribute or an Attribute lacks an AttributeValue.
    /// Checks the consumed assertion before merging attributes with the same name and format.
    /// An omitted statement does not count as an empty one.
    pub fn has_incomplete_attribute_statement(&self) -> bool {
        self.incomplete_attribute_statement
    }

    /// Assertion issuer.
    pub fn issuer(&self) -> &EntityId {
        &self.issuer
    }

    /// InResponseTo, when present.
    pub fn in_response_to(&self) -> Option<&MessageId> {
        self.in_response_to.as_ref()
    }

    /// RelayState received with the response.
    ///
    /// When the request carried RelayState, this is the same value, or `None`
    /// when that value was empty and the identity provider returned none. When
    /// it carried none, this is whatever the identity provider supplied, which
    /// the caller interprets by prior agreement. A caller that redirects to a
    /// URL taken from this value sanitizes the URL first.
    pub fn relay_state(&self) -> Option<&RelayState> {
        self.relay_state.as_ref()
    }

    /// The `NameID` of the assertion `Subject`, or `None` when the `Subject`
    /// has only `SubjectConfirmation` elements.
    ///
    /// Without a `NameID`, the application identifies the principal from
    /// [`Self::attributes`], and the session has no [`Self::logout_subject`].
    pub fn name_id(&self) -> Option<&NameId> {
        self.name_id.as_ref()
    }

    /// The subject's `NameID` text for display, or `None` if the identifier is absent.
    ///
    /// The text omits the format and qualifiers. To match a stable identifier
    /// to an account, compare [the issuer](Self::issuer) and use
    /// [`NameId::strongly_matches`] on the full [`Self::name_id`].
    pub fn name_id_value(&self) -> Option<&str> {
        self.name_id().map(NameId::value)
    }

    /// The `SubjectConfirmation` elements of the assertion `Subject`, in
    /// document order.
    pub fn subject_confirmations(&self) -> &[SubjectConfirmation] {
        &self.subject_confirmations
    }

    /// Attributes, one for each `Name` and `NameFormat` pair in document
    /// order, with the values of every `<Attribute>` that has that pair.
    ///
    /// Each received `AttributeValue` is one [`crate::AttributeValue`]
    /// variant: text, a null value, a `NameID`, or other structured content.
    /// Match the variant before reading a value as text.
    ///
    /// The `Name` is compared exactly. The `NameFormat` is compared and
    /// reported after XML whitespace collapse. An `<Attribute>` without
    /// `NameFormat` has the same identity as one with the `unspecified`
    /// format. The attribute reports the `NameFormat` of its first element.
    pub fn attributes(&self) -> &Attributes {
        &self.attributes
    }

    /// The `subject-id` attribute of the assertion, when it has one.
    ///
    /// This is the attribute named
    /// [`crate::constants::attribute_name::SUBJECT_ID`] with the `uri`
    /// `NameFormat`, the unspecified one, or none. An attribute with that name
    /// and another `NameFormat` is a different attribute. Leading and trailing
    /// XML whitespace of the value is removed.
    ///
    /// The scope is not checked against the issuer. Before you trust the
    /// value, use [`Self::check_attribute_scopes`] or another policy to
    /// confirm that [`Self::issuer`] may assert identifiers in [`SubjectId::scope`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::ProtocolProfile`] when those attributes together
    /// do not have exactly one value, or the value is not text of the form
    /// `uniqueID@scope`.
    pub fn subject_id(&self) -> Result<Option<SubjectId>, SamlError> {
        SubjectId::received(&self.attributes)
    }

    /// The `pairwise-id` attribute of the assertion, when it has one.
    ///
    /// This is the attribute named
    /// [`crate::constants::attribute_name::PAIRWISE_ID`] with the `uri`
    /// `NameFormat`, the unspecified one, or none. An attribute with that name
    /// and another `NameFormat` is a different attribute. Leading and trailing
    /// XML whitespace of the value is removed.
    ///
    /// The scope is not checked against the issuer. Before you trust the
    /// value, use [`Self::check_attribute_scopes`] or another policy to
    /// confirm that [`Self::issuer`] may assert identifiers in [`PairwiseId::scope`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::ProtocolProfile`] when those attributes together
    /// do not have exactly one value, or the value is not text of the form
    /// `uniqueID@scope`.
    pub fn pairwise_id(&self) -> Result<Option<PairwiseId>, SamlError> {
        PairwiseId::received(&self.attributes)
    }

    /// The `<AuthnStatement>` elements of the assertion, in document order.
    ///
    /// An accepted session has at least one.
    pub fn authn_statements(&self) -> &[AuthnStatement] {
        &self.authn_statements
    }

    /// The `SessionIndex` values of the selected assertion in document order.
    ///
    /// Skips statements without an index and keeps repeated values. Use
    /// [`Self::authn_statements`] to associate each index with its context.
    pub fn session_indexes(&self) -> impl Iterator<Item = &SessionIndex> {
        self.authn_statements
            .iter()
            .filter_map(AuthnStatement::session_index)
    }

    /// The `<AudienceRestriction>` elements of the assertion `Conditions`, in
    /// document order.
    ///
    /// Each value keeps the audiences of one restriction. The assertion is
    /// addressed to a relying party that is in every restriction. The slice
    /// is empty when the assertion has no `AudienceRestriction`.
    pub fn audience_restrictions(&self) -> &[AudienceRestriction] {
        &self.audience_restrictions
    }

    /// The `NotBefore` of the assertion `Conditions`, when present.
    ///
    /// An accepted value is a UTC `xs:dateTime` ending in `Z`, normalized
    /// according to XML Schema whitespace rules.
    pub fn not_before(&self) -> Option<&SamlInstant> {
        self.not_before.as_ref()
    }

    /// The `NotOnOrAfter` of the assertion `Conditions`, when present.
    ///
    /// An accepted value is a UTC `xs:dateTime` ending in `Z`, normalized
    /// according to XML Schema whitespace rules. Use
    /// [`Self::session_not_on_or_after`] for the application session deadline.
    pub fn not_on_or_after(&self) -> Option<&SamlInstant> {
        self.not_on_or_after.as_ref()
    }

    /// Whether the `Conditions` of the consumed assertion carry `OneTimeUse`.
    ///
    /// Other assertions in the response are not consulted.
    ///
    /// When it returns `true`, use the assertion for this login and do not
    /// keep it, or the information it carries in another form, for later
    /// reuse. The identity provider expects that information to change soon,
    /// so obtain a fresh assertion when you need it again.
    pub fn is_one_time_use(&self) -> bool {
        self.one_time_use
    }

    /// The earliest `SessionNotOnOrAfter` in the consumed assertion, before
    /// clock skew.
    ///
    /// Returns `None` when its authentication statements specify no deadline.
    /// End the application session at this instant unless the principal signs
    /// in again. A fraction of a second finer than the platform's
    /// [`SystemTime`] resolution is dropped, which moves the deadline earlier.
    /// [`AuthnStatement::session_not_on_or_after`] keeps the text of each
    /// value.
    pub fn session_not_on_or_after(&self) -> Option<SystemTime> {
        self.session_not_on_or_after
    }

    /// The `SigAlg` URI of the verified binding signature, when the response
    /// carried one.
    ///
    /// A binding signature travels as a parameter next to the message: the
    /// HTTP-POST-SimpleSign `Signature` parameter. Every other response
    /// returns `None`, including one signed only inside the XML. Those
    /// signatures are in [`Self::verified_xml_signatures`].
    pub fn binding_signature_algorithm_uri(&self) -> Option<&str> {
        self.binding_signature_algorithm_uri.as_deref()
    }

    /// Successfully verified embedded XML signatures that authenticate this
    /// session's Response root or consumed Assertion.
    ///
    /// Each item is bound to one exact verifier-approved signature node and
    /// its verified references. Invalid, untrusted, malformed, or unrelated
    /// signatures are not included. The view preserves distinct signatures;
    /// it does not select a signature by XML order. Applications may inspect
    /// the reported algorithm URIs to enforce their own allowlist.
    pub fn verified_xml_signatures(&self) -> &[VerifiedXmlSignature] {
        &self.verified_xml_signatures
    }

    /// Subject data suitable for issuing Single Logout.
    ///
    /// Every present `SessionIndex` is included in `AuthnStatement` document
    /// order. Returns `None` when the assertion has no `NameID` or its value
    /// is empty or only XML whitespace (space, tab, carriage return, line
    /// feed).
    ///
    /// The subject keeps every qualifier as received, so that
    /// [`Received::matches_sp_session`](crate::Received::matches_sp_session)
    /// matches the identity provider's request for the session.
    /// [`ServiceProvider::start_slo`](crate::ServiceProvider::start_slo)
    /// refuses an invalid `entity` identifier or a qualifier made only of
    /// XML whitespace. End such a session locally.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{IdpDescriptor, SamlError, ServiceProvider, SsoSession, StartSlo};
    ///
    /// # fn logout(
    /// #     sp: &ServiceProvider,
    /// #     idp: &IdpDescriptor,
    /// #     session: &SsoSession,
    /// # ) -> Result<(), SamlError> {
    /// let subject = session
    ///     .logout_subject()
    ///     .ok_or_else(|| SamlError::Invalid("missing logout subject".into()))?;
    /// let started = sp.start_slo(idp, &subject, StartSlo::redirect())?;
    ///
    /// let redirect_url = started.outbound.redirect_url()?;
    /// # let _ = redirect_url;
    /// # Ok(()) }
    /// ```
    pub fn logout_subject(&self) -> Option<LogoutSubject> {
        let name_id = self
            .name_id()
            .filter(|name_id| !name_id.value().chars().all(dom::is_xml_whitespace_char))?;
        Some(
            LogoutSubject::new(name_id.clone())
                .with_session_indexes(self.session_indexes().cloned()),
        )
    }
}

impl ParsedSsoSession {
    pub(crate) fn check_and_store_replay(
        &self,
        validation: &mut SamlValidationContext<'_>,
        limits: XmlLimits,
    ) -> Result<(), SamlError> {
        let validation_now = validation.now_offset()?;
        let not_on_or_after_skew_ms = validation.clock_skew().not_on_or_after_millis();
        match validation.replay_policy() {
            ReplayPolicy::NoCache => Ok(()),
            ReplayPolicy::RequireCache(cache) => {
                let session = &self.session;
                let bearer_expires = session.bearer_subject_confirmation_expires_at(limits)?;
                let earliest = session.earliest_replay_instant(bearer_expires)?;
                let response_expires = system_time_from_offset_datetime(replay_deadline(
                    earliest,
                    validation_now,
                    not_on_or_after_skew_ms,
                )?)?;
                let assertion_expires = system_time_from_offset_datetime(replay_deadline(
                    bearer_expires.unwrap_or(earliest),
                    validation_now,
                    not_on_or_after_skew_ms,
                )?)?;
                let response = (
                    ReplayKey::SsoResponse(session.response_id.clone()),
                    response_expires,
                );
                let mut assertions = Vec::with_capacity(self.other_assertions.len() + 1);
                assertions.push((
                    ReplayKey::Assertion(session.assertion_id.clone()),
                    assertion_expires,
                ));
                for replay in &self.other_assertions {
                    let bearer_expires = replay
                        .bearer_deadline
                        .map(|deadline| {
                            shifted_replay_expiration(
                                deadline,
                                validation_now,
                                not_on_or_after_skew_ms,
                            )
                        })
                        .transpose()?
                        .filter(|deadline| validation_now < *deadline);
                    let expires_at = match bearer_expires {
                        Some(deadline) => system_time_from_offset_datetime(deadline)?,
                        None => assertion_expires,
                    };
                    assertions.push((
                        ReplayKey::Assertion(AssertionId::try_new(replay.id.as_str())?),
                        expires_at,
                    ));
                }
                cache.check_and_store_sso(response, assertions)
            }
        }
    }
}

impl SsoSession {
    fn earliest_replay_instant(
        &self,
        bearer_expires: Option<OffsetDateTime>,
    ) -> Result<OffsetDateTime, SamlError> {
        let mut candidates = Vec::with_capacity(3);
        if let Some(instant) = self.not_on_or_after() {
            candidates.push(parse_replay_expiration(instant.as_str())?);
        }
        if let Some(instant) = earliest_authn_session_expiration(
            self.authn_statements
                .iter()
                .filter_map(AuthnStatement::session_not_on_or_after)
                .map(SamlInstant::as_str),
            REPLAY_EXPIRATION_FIELD,
        )? {
            candidates.push(instant);
        }
        if let Some(instant) = bearer_expires {
            candidates.push(instant);
        }
        candidates
            .into_iter()
            .min()
            .ok_or(SamlError::TimeWindowInvalid {
                field: REPLAY_EXPIRATION_FIELD,
            })
    }

    fn bearer_subject_confirmation_expires_at(
        &self,
        limits: XmlLimits,
    ) -> Result<Option<OffsetDateTime>, SamlError> {
        let confirmations = self
            .subject_confirmations
            .iter()
            .map(|confirmation| dom::parse_fragment_with_limits(confirmation.raw_xml(), limits))
            .collect::<Result<Vec<_>, _>>()?;
        let not_on_or_after =
            latest_bearer_not_on_or_after(confirmations.iter().map(|document| &document.root))
                .as_deref()
                .map(parse_replay_expiration)
                .transpose()?;
        Ok(not_on_or_after.map(|deadline| {
            honoured_deadline(deadline, Some(self.assertion_issue_instant.as_str()))
        }))
    }
}

fn replay_deadline(
    raw_expires_at: OffsetDateTime,
    validation_now: OffsetDateTime,
    not_on_or_after_skew_ms: i64,
) -> Result<OffsetDateTime, SamlError> {
    let expires_at =
        shifted_replay_expiration(raw_expires_at, validation_now, not_on_or_after_skew_ms)?;
    if validation_now >= expires_at {
        return Err(SamlError::TimeWindowInvalid {
            field: REPLAY_EXPIRATION_FIELD,
        });
    }
    Ok(expires_at)
}

fn shifted_replay_expiration(
    raw_expires_at: OffsetDateTime,
    validation_now: OffsetDateTime,
    not_on_or_after_skew_ms: i64,
) -> Result<OffsetDateTime, SamlError> {
    Some(raw_expires_at)
        .filter(|deadline| !is_too_far_ahead(*deadline, validation_now))
        .and_then(|deadline| deadline.checked_add(Duration::milliseconds(not_on_or_after_skew_ms)))
        .ok_or(SamlError::TimeWindowInvalid {
            field: REPLAY_EXPIRATION_FIELD,
        })
}

fn parse_replay_expiration(value: &str) -> Result<OffsetDateTime, SamlError> {
    parse_saml_utc_instant(value).ok_or(SamlError::TimeWindowInvalid {
        field: REPLAY_EXPIRATION_FIELD,
    })
}

impl ParsedSsoSession {
    #[cfg(test)]
    pub(crate) fn from_flow(
        raw_flow: FlowResult,
        verified_xml_signatures: Vec<VerifiedXmlSignature>,
        relay_state: Option<RelayState>,
    ) -> Result<Self, SamlError> {
        let root = parse_saml_with_limits(&raw_flow.saml_content, XmlLimits::unbounded());
        Self::from_response(root, raw_flow, verified_xml_signatures, relay_state)
    }

    pub(crate) fn from_response(
        root: Result<dom::QualifiedElement, SamlError>,
        raw_flow: FlowResult,
        verified_xml_signatures: Vec<VerifiedXmlSignature>,
        relay_state: Option<RelayState>,
    ) -> Result<Self, SamlError> {
        let response_id = MessageId::try_new(required_str(&raw_flow.extract, response::ID)?)?;
        let response_issue_instant = required_saml_utc_instant(
            raw_flow.extract.get_str(response::ISSUE_INSTANT),
            "Response",
            "IssueInstant",
        )?;
        let assertion_id = AssertionId::try_new(required_str(
            &raw_flow.extract,
            login_response::ASSERTION_ID,
        )?)?;
        let assertion_issue_instant = required_saml_utc_instant(
            raw_flow
                .extract
                .get_str(login_response::ASSERTION_ISSUE_INSTANT),
            "Assertion",
            "IssueInstant",
        )?;
        let issuer = EntityId::try_new(required_str(
            &raw_flow.extract,
            login_response::ASSERTION_ISSUER,
        )?)?;
        let in_response_to = optional_request_id(&raw_flow.extract, response::IN_RESPONSE_TO)?;
        let name_id = assertion_subject_name_id(&raw_flow.extract)?;
        let subject_confirmations = subject_confirmations_from_extract(&raw_flow.extract);
        let audience_restrictions = audience_restrictions_from_extract(&raw_flow.extract)?;
        let (not_before, not_on_or_after) = conditions_instants(&raw_flow.extract)?;
        let root = root?;
        let assertion = extracted_assertion(&root, &raw_flow.extract)?;
        let response_issuer = direct_issuer(&root);
        let assertion_issuer = direct_issuer(assertion);
        let incomplete_attribute_statement = assertion
            .children
            .iter()
            .filter(|child| child.is(namespace::ASSERTION, "AttributeStatement"))
            .any(|statement| {
                let mut attributes = statement
                    .children
                    .iter()
                    .filter(|child| child.is(namespace::ASSERTION, "Attribute"))
                    .peekable();
                attributes.peek().is_none()
                    || attributes.any(|attribute| {
                        super::attribute_value::attribute_values(attribute)
                            .next()
                            .is_none()
                    })
            });
        let attributes = Attributes::received(assertion, &raw_flow.saml_content)?;
        let authn_statements = authn_statements_from_extract(&raw_flow.extract, assertion)?;
        let session_not_on_or_after = earliest_session_not_on_or_after(&authn_statements)?;
        let one_time_use = !matches!(
            raw_flow.extract.get(login_response::ONE_TIME_USE),
            None | Some(Value::Null)
        );
        let binding_signature_algorithm_uri = raw_flow.sig_alg;
        let session = SsoSession {
            assertion_digest: None,
            response_id,
            response_issue_instant,
            assertion_id,
            assertion_issue_instant,
            issuer,
            response_issuer: response_issuer.map(|element| element.text.to_string()),
            response_issuer_format: response_issuer.and_then(issuer_format),
            assertion_issuer_format: assertion_issuer.and_then(issuer_format),
            incomplete_attribute_statement,
            in_response_to,
            relay_state,
            name_id,
            subject_confirmations,
            attributes,
            authn_statements,
            audience_restrictions,
            not_before,
            not_on_or_after,
            session_not_on_or_after,
            one_time_use,
            binding_signature_algorithm_uri,
            verified_xml_signatures,
        };
        Ok(Self {
            other_assertions: assertion_replays(&root, session.assertion_id.as_str()),
            session,
        })
    }
}

fn direct_issuer(element: &dom::QualifiedElement) -> Option<&dom::QualifiedElement> {
    element
        .children
        .iter()
        .find(|child| child.is(namespace::ASSERTION, "Issuer"))
}

fn issuer_format(issuer: &dom::QualifiedElement) -> Option<String> {
    issuer
        .attr("Format")
        .map(crate::xml::any_uri::collapse_whitespace)
}

fn earliest_session_not_on_or_after(
    statements: &[AuthnStatement],
) -> Result<Option<SystemTime>, SamlError> {
    const FIELD: TimeWindowField = TimeWindowField::SessionNotOnOrAfter;
    earliest_authn_session_expiration(
        statements
            .iter()
            .filter_map(AuthnStatement::session_not_on_or_after)
            .map(SamlInstant::as_str),
        FIELD,
    )?
    .map(|deadline| {
        let seconds = deadline.unix_timestamp();
        let whole_seconds = std::time::Duration::from_secs(seconds.unsigned_abs());
        let second_start = if seconds < 0 {
            SystemTime::UNIX_EPOCH.checked_sub(whole_seconds)
        } else {
            SystemTime::UNIX_EPOCH.checked_add(whole_seconds)
        };
        second_start
            .and_then(|start| {
                start.checked_add(std::time::Duration::from_nanos(u64::from(
                    deadline.nanosecond(),
                )))
            })
            .ok_or(SamlError::TimeWindowInvalid { field: FIELD })
    })
    .transpose()
}
