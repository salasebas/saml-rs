use super::{
    attribute_value, element_label, profile_error, require_version_2,
    validate_closed_unqualified_attributes, validate_outbound_entity_issuer,
    validate_outbound_stream, NamespaceKind,
};
use crate::config::validate_entity_id_syntax;
use crate::constants::{namespace, status_code};
use crate::error::SamlError;
use crate::xml::any_uri::is_absolute_uri_reference;
use crate::xml::dom::{parse_document, Document, XmlLimits};
use crate::xml::name::{check_in_response_to, is_ncname};
use crate::xml::parse_generated_saml_utc_date_time;
use quick_xml::events::BytesStart;
use quick_xml::name::NamespaceResolver;
use url::Url;

#[derive(Debug)]
enum OutboundLogoutElement {
    Root,
    Issuer,
    Signature,
    Extensions { child_seen: bool },
    Status,
    StatusCode { child_seen: bool },
    StatusMessage,
    StatusDetail,
    ExtensionContent,
}

#[derive(Debug, Default)]
enum RootStage {
    #[default]
    ExpectIssuer,
    AfterIssuer,
    AfterSignature,
    AfterExtensions,
    AfterStatus,
}

#[derive(Debug, Default)]
enum StatusStage {
    #[default]
    ExpectStatusCode,
    AfterStatusCode,
    AfterStatusMessage,
    AfterStatusDetail,
}

#[derive(Debug, Default)]
struct OutboundLogoutState {
    root_stage: RootStage,
    status_stage: StatusStage,
    saw_signature: bool,
    destination: Option<String>,
}

struct OutboundLogoutExpectation<'a> {
    id: &'a str,
    destination: Option<&'a str>,
    issuer: &'a str,
    in_response_to: Option<&'a str>,
    top_level_status: &'a str,
    validation: OutboundLogoutValidation,
}

#[derive(Debug, Clone, Copy)]
enum StatusCodeLevel<'a> {
    TopLevel { expected: &'a str },
    Subordinate,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum OutboundLogoutValidation {
    BeforeSigning,
    AfterEmbeddedSigning,
}

impl OutboundLogoutValidation {
    fn root_signature_required(self) -> bool {
        matches!(self, Self::AfterEmbeddedSigning)
    }

    fn root_signature_allowed(self) -> bool {
        matches!(self, Self::AfterEmbeddedSigning)
    }
}

fn require_generated_issue_instant(
    values: &[(Vec<u8>, String)],
    element: &BytesStart<'_>,
) -> Result<(), SamlError> {
    let issue_instant = attribute_value(values, b"IssueInstant").ok_or_else(|| {
        profile_error(format!(
            "{} is missing required unqualified attribute IssueInstant",
            element_label(element),
        ))
    })?;
    if parse_generated_saml_utc_date_time(issue_instant).is_none() {
        return Err(profile_error(format!(
            "{} IssueInstant must use the SAML-conformant UTC xs:dateTime form ending in Z",
            element_label(element),
        )));
    }
    Ok(())
}

fn validate_outbound_logout_root(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    expectation: &OutboundLogoutExpectation<'_>,
    state: &mut OutboundLogoutState,
) -> Result<(), SamlError> {
    if element.local_name().into_inner().as_bytes() != b"LogoutResponse"
        || element_namespace != NamespaceKind::Protocol
    {
        return Err(profile_error(format!(
            "expected root {{{}}}LogoutResponse, got {}",
            namespace::PROTOCOL,
            element_label(element),
        )));
    }
    let attributes = validate_closed_unqualified_attributes(
        resolver,
        element,
        &[
            b"ID",
            b"InResponseTo",
            b"Version",
            b"IssueInstant",
            b"Destination",
            b"Consent",
        ],
        &[b"ID", b"Version", b"IssueInstant"],
    )?;
    require_version_2(
        attribute_value(&attributes, b"Version"),
        element.local_name().into_inner(),
    )?;
    require_generated_issue_instant(&attributes, element)?;

    let id = attribute_value(&attributes, b"ID").ok_or_else(|| {
        profile_error("LogoutResponse is missing required unqualified attribute ID")
    })?;
    if !is_ncname(id) {
        return Err(profile_error(
            "LogoutResponse ID must use the XML Schema xs:ID lexical form",
        ));
    }
    if id != expectation.id {
        return Err(SamlError::Invalid(format!(
            "outbound LogoutResponse ID mismatch: expected {}, got {id}",
            expectation.id
        )));
    }

    state.destination = attribute_value(&attributes, b"Destination").map(str::to_string);
    if let Some(actual) = state.destination.as_deref() {
        if !is_absolute_url(actual) {
            return Err(profile_error(
                "LogoutResponse Destination must be a non-empty absolute URI without whitespace",
            ));
        }
        match expectation.destination {
            Some(expected) if expected == actual => {}
            Some(expected) => {
                return Err(SamlError::destination_mismatch(expected, Some(actual)));
            }
            None => {
                return Err(SamlError::Invalid(
                    "a LogoutResponse returned over SOAP carries no Destination".into(),
                ));
            }
        }
    }

    if let Some(consent) = attribute_value(&attributes, b"Consent") {
        if !is_absolute_saml_uri(consent) {
            return Err(profile_error(
                "LogoutResponse Consent must be a non-empty absolute URI without whitespace",
            ));
        }
    }

    let actual_in_response_to = attribute_value(&attributes, b"InResponseTo");
    if actual_in_response_to.is_some_and(|value| check_in_response_to(value).is_err()) {
        return Err(profile_error(
            "LogoutResponse InResponseTo must use the XML Schema NCName lexical form",
        ));
    }
    // SAML Core 2.0 §3.2.2 requires correlation when the request is known and
    // requires omission when there is no known request to reference.
    if actual_in_response_to != expectation.in_response_to {
        return Err(SamlError::in_response_to_mismatch(
            expectation.in_response_to,
            actual_in_response_to,
        ));
    }
    Ok(())
}

fn is_absolute_url(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_whitespace) && Url::parse(value).is_ok()
}

fn is_absolute_saml_uri(value: &str) -> bool {
    !value.chars().any(char::is_whitespace) && is_absolute_uri_reference(value)
}

fn validate_outbound_status_code(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    level: StatusCodeLevel<'_>,
) -> Result<(), SamlError> {
    if element_namespace != NamespaceKind::Protocol {
        return Err(profile_error("StatusCode has an invalid namespace"));
    }
    let attributes =
        validate_closed_unqualified_attributes(resolver, element, &[b"Value"], &[b"Value"])?;
    let value = attribute_value(&attributes, b"Value").ok_or_else(|| {
        profile_error("StatusCode is missing required unqualified attribute Value")
    })?;
    if !is_absolute_uri_reference(value) {
        return Err(profile_error(
            "StatusCode Value must be an absolute URI reference",
        ));
    }
    match level {
        StatusCodeLevel::TopLevel { .. }
            if !matches!(
                value,
                status_code::SUCCESS
                    | status_code::REQUESTER
                    | status_code::RESPONDER
                    | status_code::VERSION_MISMATCH
            ) =>
        {
            Err(profile_error(
                "top-level StatusCode Value must be Success, Requester, Responder, or VersionMismatch",
            ))
        }
        StatusCodeLevel::TopLevel { expected } if value != expected => {
            Err(SamlError::Invalid(format!(
                "outbound LogoutResponse did not carry the supplied top-level status code: expected {expected}, got {value}"
            )))
        }
        StatusCodeLevel::TopLevel { .. } | StatusCodeLevel::Subordinate => Ok(()),
    }
}

fn validate_outbound_root_child(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    expectation: &OutboundLogoutExpectation<'_>,
    state: &mut OutboundLogoutState,
) -> Result<OutboundLogoutElement, SamlError> {
    let local = element.local_name();
    match (local.into_inner().as_bytes(), element_namespace, &state.root_stage) {
        (b"Issuer", NamespaceKind::Assertion, RootStage::ExpectIssuer) => {
            validate_outbound_entity_issuer(resolver, element, "LogoutResponse")?;
            state.root_stage = RootStage::AfterIssuer;
            Ok(OutboundLogoutElement::Issuer)
        }
        (b"Signature", NamespaceKind::Dsig, RootStage::AfterIssuer) => {
            if !expectation.validation.root_signature_allowed() {
                // HTTP-Redirect removes a protocol signature before DEFLATE.
                return Err(profile_error(
                    "outbound LogoutResponse must not contain a root ds:Signature before library signing",
                ));
            }
            state.root_stage = RootStage::AfterSignature;
            state.saw_signature = true;
            Ok(OutboundLogoutElement::Signature)
        }
        (
            b"Extensions",
            NamespaceKind::Protocol,
            RootStage::AfterIssuer | RootStage::AfterSignature,
        ) => {
            validate_closed_unqualified_attributes(resolver, element, &[], &[])?;
            state.root_stage = RootStage::AfterExtensions;
            Ok(OutboundLogoutElement::Extensions { child_seen: false })
        }
        (
            b"Status",
            NamespaceKind::Protocol,
            RootStage::AfterIssuer | RootStage::AfterSignature | RootStage::AfterExtensions,
        ) => {
            validate_closed_unqualified_attributes(resolver, element, &[], &[])?;
            state.root_stage = RootStage::AfterStatus;
            Ok(OutboundLogoutElement::Status)
        }
        _ => Err(profile_error(
            "LogoutResponse children must be Issuer, optional Signature, optional Extensions, and exactly one final Status",
        )),
    }
}

fn validate_outbound_status_child(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    expectation: &OutboundLogoutExpectation<'_>,
    state: &mut OutboundLogoutState,
) -> Result<OutboundLogoutElement, SamlError> {
    let local = element.local_name();
    match (
        local.into_inner().as_bytes(),
        element_namespace,
        &state.status_stage,
    ) {
        (
            b"StatusCode",
            NamespaceKind::Protocol,
            StatusStage::ExpectStatusCode,
        ) => {
            validate_outbound_status_code(
                resolver,
                element,
                element_namespace,
                StatusCodeLevel::TopLevel {
                    expected: expectation.top_level_status,
                },
            )?;
            state.status_stage = StatusStage::AfterStatusCode;
            Ok(OutboundLogoutElement::StatusCode { child_seen: false })
        }
        (
            b"StatusMessage",
            NamespaceKind::Protocol,
            StatusStage::AfterStatusCode,
        ) => {
            validate_closed_unqualified_attributes(resolver, element, &[], &[])?;
            state.status_stage = StatusStage::AfterStatusMessage;
            Ok(OutboundLogoutElement::StatusMessage)
        }
        (
            b"StatusDetail",
            NamespaceKind::Protocol,
            StatusStage::AfterStatusCode | StatusStage::AfterStatusMessage,
        ) => {
            validate_closed_unqualified_attributes(resolver, element, &[], &[])?;
            state.status_stage = StatusStage::AfterStatusDetail;
            Ok(OutboundLogoutElement::StatusDetail)
        }
        _ => Err(profile_error(
            "Status children must be exactly one StatusCode, optional StatusMessage, and optional StatusDetail in that order",
        )),
    }
}

fn validate_outbound_logout_start(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    stack: &mut [OutboundLogoutElement],
    expectation: &OutboundLogoutExpectation<'_>,
    state: &mut OutboundLogoutState,
) -> Result<OutboundLogoutElement, SamlError> {
    let Some(parent) = stack.last_mut() else {
        validate_outbound_logout_root(resolver, element, element_namespace, expectation, state)?;
        return Ok(OutboundLogoutElement::Root);
    };

    match parent {
        OutboundLogoutElement::Root => {
            validate_outbound_root_child(resolver, element, element_namespace, expectation, state)
        }
        OutboundLogoutElement::Issuer => Err(profile_error(
            "LogoutResponse Issuer must not contain child elements",
        )),
        OutboundLogoutElement::Status => {
            validate_outbound_status_child(resolver, element, element_namespace, expectation, state)
        }
        OutboundLogoutElement::StatusCode { child_seen } => {
            if *child_seen
                || element.local_name().into_inner().as_bytes() != b"StatusCode"
                || element_namespace != NamespaceKind::Protocol
            {
                return Err(profile_error(
                    "StatusCode may contain at most one subordinate StatusCode",
                ));
            }
            validate_outbound_status_code(
                resolver,
                element,
                element_namespace,
                StatusCodeLevel::Subordinate,
            )?;
            *child_seen = true;
            Ok(OutboundLogoutElement::StatusCode { child_seen: false })
        }
        OutboundLogoutElement::StatusMessage => Err(profile_error(
            "StatusMessage must not contain child elements",
        )),
        OutboundLogoutElement::Extensions { child_seen } => {
            // Core 2.0 §3.2.2 narrows the protocol schema's ##other wildcard:
            // direct extension elements must use a namespace not defined by SAML.
            if !matches!(
                element_namespace,
                NamespaceKind::Dsig | NamespaceKind::XmlEncryption | NamespaceKind::Other
            ) {
                return Err(profile_error(
                    "Extensions direct children must use a namespace not defined by SAML",
                ));
            }
            *child_seen = true;
            Ok(OutboundLogoutElement::ExtensionContent)
        }
        OutboundLogoutElement::StatusDetail
        | OutboundLogoutElement::Signature
        | OutboundLogoutElement::ExtensionContent => Ok(OutboundLogoutElement::ExtensionContent),
    }
}

fn finish_outbound_logout_element(
    element: &OutboundLogoutElement,
    state: &OutboundLogoutState,
) -> Result<(), SamlError> {
    match element {
        OutboundLogoutElement::Root if !matches!(state.root_stage, RootStage::AfterStatus) => Err(
            profile_error("LogoutResponse must contain Issuer and exactly one final Status"),
        ),
        OutboundLogoutElement::Status
            if matches!(state.status_stage, StatusStage::ExpectStatusCode) =>
        {
            Err(profile_error(
                "Status must contain exactly one StatusCode as its first child",
            ))
        }
        OutboundLogoutElement::Extensions { child_seen: false } => Err(profile_error(
            "Extensions must contain at least one extension element",
        )),
        OutboundLogoutElement::Root
        | OutboundLogoutElement::Issuer
        | OutboundLogoutElement::Signature
        | OutboundLogoutElement::Extensions { child_seen: true }
        | OutboundLogoutElement::Status
        | OutboundLogoutElement::StatusCode { .. }
        | OutboundLogoutElement::StatusMessage
        | OutboundLogoutElement::StatusDetail
        | OutboundLogoutElement::ExtensionContent => Ok(()),
    }
}

fn is_structural_element(element: &OutboundLogoutElement) -> bool {
    matches!(
        element,
        OutboundLogoutElement::Root
            | OutboundLogoutElement::Status
            | OutboundLogoutElement::StatusCode { .. }
            | OutboundLogoutElement::Extensions { .. }
            | OutboundLogoutElement::StatusDetail
    )
}

pub(crate) fn validate_logout_response_outbound(
    xml: &str,
    expected_id: &str,
    expected_destination: Option<&str>,
    expected_issuer: &str,
    expected_in_response_to: Option<&str>,
    expected_top_level_status: &str,
    validation: OutboundLogoutValidation,
) -> Result<Document, SamlError> {
    let document = parse_document(xml, XmlLimits::unbounded())?;
    let expectation = OutboundLogoutExpectation {
        id: expected_id,
        destination: expected_destination,
        issuer: expected_issuer,
        in_response_to: expected_in_response_to,
        top_level_status: expected_top_level_status,
        validation,
    };
    let state = validate_outbound_stream(
        xml,
        "LogoutResponse",
        |resolver, element, element_namespace, stack, state| {
            validate_outbound_logout_start(
                resolver,
                element,
                element_namespace,
                stack,
                &expectation,
                state,
            )
        },
        finish_outbound_logout_element,
        is_structural_element,
    )?;

    let issuer = document.root.children.first().ok_or_else(|| {
        profile_error("LogoutResponse must contain an Issuer before all other children")
    })?;
    if issuer.text.is_empty() {
        return Err(profile_error(
            "LogoutResponse Issuer must identify the responding entity",
        ));
    }
    if validate_entity_id_syntax(&issuer.text).is_err() {
        return Err(profile_error(
            "entity-format LogoutResponse Issuer must be an absolute URI no longer than 1024 characters with collapsed whitespace",
        ));
    }
    if issuer.text != expectation.issuer {
        return Err(SamlError::issuer_mismatch(
            expectation.issuer,
            Some(&issuer.text),
        ));
    }
    if let Some(expected) = expectation.destination {
        if state.destination.is_none() {
            return Err(SamlError::destination_mismatch(expected, None));
        }
    }
    if expectation.validation.root_signature_required() && !state.saw_signature {
        return Err(profile_error(
            "signed POST or SOAP LogoutResponse must contain a root ds:Signature in schema order",
        ));
    }
    Ok(document)
}

#[cfg(test)]
#[path = "outbound_logout/tests.rs"]
mod tests;
