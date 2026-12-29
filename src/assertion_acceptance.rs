use crate::constants::namespace;
use crate::error::{xml_err, ResourceLimit, SamlError, SubjectConfirmationReason, TimeWindowField};
use crate::flow::{ExpectedAudience, FlowOptions};
use crate::model::{authn_statement_not_on_or_after_values, earliest_authn_session_expiration};
use crate::util::Value;
use crate::validator::{
    conditions_time_window, honoured_deadline, is_too_far_ahead, not_on_or_after_is_open,
    TimeWindow,
};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::dom::{is_xml_whitespace_char, Attribute, Element, QualifiedElement as Node};
use crate::xml::{extract::extract_from_root, fields, parse_saml_utc_instant};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashSet;
use time::{Duration, OffsetDateTime};

const BEARER_SUBJECT_CONFIRMATION_METHOD: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const MAX_RESPONSE_ASSERTIONS: usize = 16;
const XML_SCHEMA_INSTANCE_NAMESPACE: &str = "http://www.w3.org/2001/XMLSchema-instance";

#[cfg(test)]
mod tests;

pub(crate) fn accept_response_assertions(
    response_xml: &str,
    root: &Node,
    assertion_fields: Option<(&std::ops::Range<usize>, &Value)>,
    opts: &FlowOptions<'_>,
    audience: ExpectedAudience<'_>,
    expected_recipient: Option<&str>,
) -> Result<(), SamlError> {
    if opts.message.request_id().is_none()
        && let Some(actual) = root.attr("InResponseTo")
    {
        return Err(SamlError::in_response_to_mismatch(None, Some(actual)));
    }
    if root
        .children_named("Assertion")
        .nth(MAX_RESPONSE_ASSERTIONS)
        .is_some()
    {
        return Err(SamlError::LimitExceeded {
            limit: ResourceLimit::ResponseAssertions,
            maximum: MAX_RESPONSE_ASSERTIONS,
        });
    }
    let Some(selected) = consumed_assertion(root) else {
        return Err(SamlError::AssertionMissing);
    };
    require_understood_conditions(response_xml, selected)?;
    require_text_only_values(selected)?;
    if root.children_named("Assertion").nth(1).is_some() {
        let mut ids = HashSet::new();
        if root
            .children_named("Assertion")
            .filter_map(|assertion| assertion.attr("ID"))
            .any(|id| !ids.insert(collapse_whitespace(id)))
        {
            return Err(SamlError::PotentialWrappingAttack);
        }
        let expected = opts.from_issuer.as_str();
        for assertion in root.children_named("Assertion") {
            let actual = issuer_text(assertion);
            if actual != Some(expected) {
                return Err(SamlError::issuer_mismatch(expected, actual));
            }
        }
    }
    if !node_has_bearer(selected) {
        return Err(missing_bearer_error(root, opts, expected_recipient));
    }
    if selected.child_named("AuthnStatement").is_none() {
        return Err(SamlError::ProtocolProfile(
            "no bearer assertion has an AuthnStatement".into(),
        ));
    }
    let extracted;
    let time_fields = match assertion_fields {
        Some((span, fields)) if *span == (selected.start..selected.end) => fields,
        _ => {
            let assertion_xml = &response_xml[selected.start..selected.end];
            extracted = extract_from_root(
                response_xml,
                selected,
                Some(selected),
                &fields::login_response_fields(assertion_xml),
                opts.xml_limits,
            )?;
            &extracted
        }
    };
    validate_subject_confirmation(selected, opts, expected_recipient)?;
    validate_audience(selected, audience)?;
    validate_assertion_time(time_fields, opts)
}

fn missing_bearer_error(
    root: &Node,
    opts: &FlowOptions<'_>,
    expected_recipient: Option<&str>,
) -> SamlError {
    root.children_named("Assertion")
        .filter(|assertion| subject_confirmations(assertion).next().is_some())
        .find_map(|assertion| {
            validate_subject_confirmation(assertion, opts, expected_recipient).err()
        })
        .unwrap_or(SamlError::SubjectConfirmationInvalid {
            reason: SubjectConfirmationReason::MissingBearerConfirmation,
        })
}

pub(crate) fn selected_assertion_range(root: &Node) -> Option<std::ops::Range<usize>> {
    consumed_assertion(root).map(|chosen| chosen.start..chosen.end)
}

#[cfg(crypto)]
pub(crate) fn retrieval_digest(response: &Node, xml: &str) -> Result<Option<Vec<u8>>, SamlError> {
    let mut assertions = response.children_named("Assertion");
    let Some(assertion) = assertions.next() else {
        return Ok(None);
    };
    if assertions.next().is_some() || assertion.child_named("Signature").is_none() {
        return Ok(None);
    }
    let mut digest = bergshamra::crypto::digest::DigestContext::from_uri(
        crate::constants::digest_algorithm::SHA256,
    )
    .map_err(crate::error::crypto_err)?;
    crate::xml::fragment::write_standalone_element(xml, assertion.start..assertion.end, |part| {
        digest.update(part.as_bytes());
    })?;
    digest
        .finalize()
        .map(Some)
        .map_err(crate::error::crypto_err)
}

#[cfg(crypto)]
pub(crate) fn assertion_digest(body: &str) -> Result<Vec<u8>, SamlError> {
    bergshamra::crypto::digest::digest(crate::constants::digest_algorithm::SHA256, body.as_bytes())
        .map_err(crate::error::crypto_err)
}

pub(crate) fn consumed_assertion<N, A: Attribute>(
    response: &Element<N, A>,
) -> Option<&Element<N, A>> {
    let mut assertions = response.children_named("Assertion").peekable();
    let first = assertions.peek().copied()?;
    let mut first_bearer = None;
    for assertion in assertions.filter(|assertion| node_has_bearer(assertion)) {
        if assertion.child_named("AuthnStatement").is_some() {
            return Some(assertion);
        }
        first_bearer.get_or_insert(assertion);
    }
    first_bearer.or(Some(first))
}

#[derive(Debug)]
pub(crate) struct AssertionReplayId {
    pub id: String,
    pub bearer_deadline: Option<OffsetDateTime>,
}

pub(crate) fn assertion_replays(root: &Node, selected_id: &str) -> Vec<AssertionReplayId> {
    root.children_named("Assertion")
        .filter_map(|assertion| {
            let id = assertion.attr("ID")?;
            if id == selected_id {
                return None;
            }
            Some(AssertionReplayId {
                id: id.to_owned(),
                bearer_deadline: latest_bearer_not_on_or_after(subject_confirmations(assertion))
                    .as_deref()
                    .and_then(parse_saml_utc_instant)
                    .map(|deadline| honoured_deadline(deadline, assertion.attr("IssueInstant"))),
            })
        })
        .collect()
}

fn subject_confirmations<N, A>(assertion: &Element<N, A>) -> impl Iterator<Item = &Element<N, A>> {
    assertion
        .children
        .iter()
        .filter(|child| child.local_name == "Subject")
        .flat_map(|subject| subject.children.iter())
        .filter(|child| child.local_name == "SubjectConfirmation")
}

fn node_has_bearer<N, A: Attribute>(assertion: &Element<N, A>) -> bool {
    subject_confirmations(assertion).any(is_bearer_confirmation)
}

pub(crate) fn is_bearer_confirmation<N, A: Attribute>(confirmation: &Element<N, A>) -> bool {
    confirmation.attr("Method").is_some_and(|method| {
        method.trim_matches(is_xml_whitespace_char) == BEARER_SUBJECT_CONFIRMATION_METHOD
    })
}

pub(crate) fn latest_bearer_not_on_or_after<'a, N: 'a, A: Attribute + 'a>(
    confirmations: impl IntoIterator<Item = &'a Element<N, A>>,
) -> Option<String> {
    let mut latest: Option<(OffsetDateTime, String)> = None;
    let mut unparsed = None;
    for confirmation in confirmations {
        if !is_bearer_confirmation(confirmation) {
            continue;
        }
        let Some(value) = confirmation
            .children
            .iter()
            .find(|child| child.local_name == "SubjectConfirmationData")
            .and_then(|data| data.attr("NotOnOrAfter"))
        else {
            continue;
        };
        match parse_saml_utc_instant(value) {
            Some(instant) => {
                let replace = latest
                    .as_ref()
                    .is_none_or(|(current, _)| *current < instant);
                if replace {
                    latest = Some((instant, value.to_string()));
                }
            }
            None => unparsed = Some(value.to_string()),
        }
    }
    latest.map(|(_, value)| value).or(unparsed)
}

fn issuer_text(assertion: &Node) -> Option<&str> {
    assertion
        .children
        .iter()
        .find(|child| child.local_name == "Issuer")
        .map(|issuer| issuer.text.as_str())
}

fn require_understood_conditions(xml: &str, assertion: &Node) -> Result<(), SamlError> {
    for conditions in assertion
        .children
        .iter()
        .filter(|node| node.is(namespace::ASSERTION, "Conditions"))
    {
        check_condition_attributes(xml, conditions, &["NotBefore", "NotOnOrAfter"])?;
        for condition in &conditions.children {
            let declared: &[&str] = match (&*condition.namespace, condition.local_name.as_str()) {
                (namespace::ASSERTION, "AudienceRestriction" | "OneTimeUse") => &[],
                (namespace::ASSERTION, "ProxyRestriction") => &["Count"],
                _ => {
                    return Err(SamlError::UnrecognizedCondition {
                        element: condition.local_name.to_string(),
                        attribute: None,
                    })
                }
            };
            check_condition_attributes(xml, condition, declared)?;
        }
    }
    Ok(())
}

fn check_condition_attributes(
    xml: &str,
    element: &Node,
    declared: &[&str],
) -> Result<(), SamlError> {
    for (index, (namespace, local, _)) in element.attrs.iter().enumerate() {
        match namespace.as_deref() {
            None if declared.contains(&local.as_str()) => continue,
            Some(XML_SCHEMA_INSTANCE_NAMESPACE) => continue,
            _ => {
                return Err(SamlError::UnrecognizedCondition {
                    element: element.local_name.to_string(),
                    attribute: Some(attribute_qname(&xml[element.start..element.end], index)?),
                })
            }
        }
    }
    Ok(())
}

fn attribute_qname(xml: &str, index: usize) -> Result<String, SamlError> {
    let mut reader = Reader::from_str(xml);
    if let Event::Start(tag) | Event::Empty(tag) = reader.read_event().map_err(xml_err)? {
        let mut names = tag.attributes().filter_map(|attribute| match attribute {
            Ok(attribute) if attribute.key.as_namespace_binding().is_some() => None,
            other => Some(other),
        });
        if let Some(attribute) = names.nth(index) {
            return Ok(attribute.map_err(xml_err)?.key.into_inner().to_owned());
        }
    }
    Err(SamlError::xml("missing condition attribute"))
}

fn require_text_only_values(assertion: &Node) -> Result<(), SamlError> {
    let issuers = assertion.children_named("Issuer");
    let name_ids = assertion
        .children_named("Subject")
        .flat_map(|subject| subject.children_named("NameID"));
    let audiences = assertion
        .children_named("Conditions")
        .flat_map(|conditions| conditions.children_named("AudienceRestriction"))
        .flat_map(|restriction| restriction.children_named("Audience"));
    match issuers
        .chain(name_ids)
        .chain(audiences)
        .find(|value| !value.children.is_empty())
    {
        Some(value) => Err(SamlError::ProtocolProfile(format!(
            "{} must hold text without child elements",
            value.local_name
        ))),
        None => Ok(()),
    }
}

enum AudienceCheck {
    Satisfied,
    Absent,
    Rejected,
}

fn audience_restrictions_contain(assertion: &Node, expected: &str) -> AudienceCheck {
    let restrictions: Vec<&Node> = assertion
        .children_named("Conditions")
        .flat_map(|conditions| conditions.children_named("AudienceRestriction"))
        .collect();
    let names_expected = |restriction: &Node| {
        restriction
            .children_named("Audience")
            .any(|audience| collapse_whitespace(&audience.text) == expected)
    };
    if restrictions.is_empty() {
        AudienceCheck::Absent
    } else if restrictions.into_iter().all(names_expected) {
        AudienceCheck::Satisfied
    } else {
        AudienceCheck::Rejected
    }
}

fn validate_audience(assertion: &Node, audience: ExpectedAudience<'_>) -> Result<(), SamlError> {
    match audience_restrictions_contain(assertion, audience.entity_id) {
        AudienceCheck::Satisfied => Ok(()),
        AudienceCheck::Absent if !audience.require_restriction => Ok(()),
        AudienceCheck::Absent | AudienceCheck::Rejected => Err(SamlError::AudienceMismatch {
            expected: audience.entity_id.to_string(),
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubjectConfirmationCheck {
    Valid,
    Invalid(SubjectConfirmationReason),
}

fn check_bearer_subject_confirmation(
    confirmation: &Node,
    issue_instant: Option<&str>,
    opts: &FlowOptions<'_>,
    expected_recipient: Option<&str>,
) -> Result<SubjectConfirmationCheck, SamlError> {
    if !is_bearer_confirmation(confirmation) {
        return Ok(SubjectConfirmationCheck::Invalid(
            SubjectConfirmationReason::InvalidMethod,
        ));
    }

    let mut data = confirmation.children_named("SubjectConfirmationData");
    let (Some(data), None) = (data.next(), data.next()) else {
        return Ok(SubjectConfirmationCheck::Invalid(
            SubjectConfirmationReason::MissingNotOnOrAfter,
        ));
    };
    let Some(not_on_or_after) = data.attr("NotOnOrAfter") else {
        return Ok(SubjectConfirmationCheck::Invalid(
            SubjectConfirmationReason::MissingNotOnOrAfter,
        ));
    };
    let window = TimeWindow {
        not_before: data.attr("NotBefore"),
        not_on_or_after: Some(not_on_or_after),
    };
    let now = opts.validation_now()?;
    let is_honoured = parse_saml_utc_instant(not_on_or_after).is_some_and(|not_on_or_after| {
        let deadline = honoured_deadline(not_on_or_after, issue_instant);
        not_on_or_after_is_open(deadline, opts.clock_skew.not_on_or_after_millis(), now)
            && !is_too_far_ahead(deadline, now)
    });
    if !is_honoured || !window.contains(now, opts.clock_skew) {
        return Ok(SubjectConfirmationCheck::Invalid(
            SubjectConfirmationReason::TimeWindowInvalid,
        ));
    }

    if let Some(expected) = expected_recipient
        && data.attr("Recipient").map(collapse_whitespace).as_deref() != Some(expected)
    {
        return Ok(SubjectConfirmationCheck::Invalid(
            SubjectConfirmationReason::RecipientMismatch,
        ));
    }

    if data
        .attr("InResponseTo")
        .map(collapse_whitespace)
        .as_deref()
        != opts.message.request_id()
    {
        return Ok(SubjectConfirmationCheck::Invalid(
            SubjectConfirmationReason::InResponseToMismatch,
        ));
    }

    Ok(SubjectConfirmationCheck::Valid)
}

fn validate_subject_confirmation(
    assertion: &Node,
    opts: &FlowOptions<'_>,
    expected_recipient: Option<&str>,
) -> Result<(), SamlError> {
    let issue_instant = assertion.attr("IssueInstant");
    let mut reason = None;
    for confirmation in subject_confirmations(assertion) {
        match check_bearer_subject_confirmation(
            confirmation,
            issue_instant,
            opts,
            expected_recipient,
        )? {
            SubjectConfirmationCheck::Valid => return Ok(()),
            SubjectConfirmationCheck::Invalid(current) => reason = Some(current),
        }
    }
    Err(SamlError::SubjectConfirmationInvalid {
        reason: reason.unwrap_or(SubjectConfirmationReason::MissingBearerConfirmation),
    })
}

fn validate_assertion_time(extracted: &Value, opts: &FlowOptions<'_>) -> Result<(), SamlError> {
    let now = opts.validation_now()?;
    let session_bounds = authn_statement_not_on_or_after_values(extracted)?;
    if let Some(raw_expiration) =
        earliest_authn_session_expiration(session_bounds, TimeWindowField::SessionNotOnOrAfter)?
    {
        let expiration = raw_expiration
            .checked_add(Duration::milliseconds(
                opts.clock_skew.not_on_or_after_millis(),
            ))
            .ok_or(SamlError::TimeWindowInvalid {
                field: TimeWindowField::SessionNotOnOrAfter,
            })?;
        if now >= expiration {
            return Err(SamlError::TimeWindowInvalid {
                field: TimeWindowField::SessionNotOnOrAfter,
            });
        }
    }
    if !conditions_time_window(extracted)?.contains(now, opts.clock_skew) {
        return Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::Conditions,
        });
    }
    Ok(())
}
