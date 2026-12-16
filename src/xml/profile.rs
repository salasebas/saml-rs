use crate::constants::{name_id_format, namespace, ParserType};
use crate::error::{xml_err, SamlError};
use crate::xml::dom::{push_normalized_namespaces, reader_err, XmlLimits};
use crate::xml::parse_saml_utc_date_time;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{NamespaceResolver, ResolveResult};
use quick_xml::{Reader, XmlVersion};

mod outbound_logout;
mod outbound_logout_request;

pub(crate) use outbound_logout::{validate_logout_response_outbound, OutboundLogoutValidation};
pub(crate) use outbound_logout_request::{
    validate_logout_request_outbound, OutboundLogoutExpiration, OutboundLogoutRequestExpectation,
    OutboundLogoutRequestValidation, OutboundNameIdQualifiers,
};

const XML_ENCRYPTION_NS: &str = "http://www.w3.org/2001/04/xmlenc#";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamespaceKind {
    Protocol,
    Assertion,
    Dsig,
    XmlEncryption,
    Unbound,
    Other,
    Unknown,
}

#[derive(Debug)]
struct ExpandedName {
    local: Vec<u8>,
    namespace: NamespaceKind,
}

impl ExpandedName {
    fn is(&self, local: &[u8], namespace: NamespaceKind) -> bool {
        self.local == local && self.namespace == namespace
    }
}

fn classify_namespace(resolved: &ResolveResult<'_>) -> NamespaceKind {
    match resolved {
        ResolveResult::Bound(value) if value.into_inner() == namespace::PROTOCOL => {
            NamespaceKind::Protocol
        }
        ResolveResult::Bound(value) if value.into_inner() == namespace::ASSERTION => {
            NamespaceKind::Assertion
        }
        ResolveResult::Bound(value) if value.into_inner() == namespace::DSIG => NamespaceKind::Dsig,
        ResolveResult::Bound(value) if value.into_inner() == XML_ENCRYPTION_NS => {
            NamespaceKind::XmlEncryption
        }
        ResolveResult::Bound(_) => NamespaceKind::Other,
        ResolveResult::Unbound => NamespaceKind::Unbound,
        ResolveResult::Unknown(_) => NamespaceKind::Unknown,
    }
}

fn profile_error(message: impl Into<String>) -> SamlError {
    SamlError::ProtocolProfile(message.into())
}

fn parser_root(parser_type: ParserType) -> &'static [u8] {
    match parser_type {
        ParserType::SamlRequest => b"AuthnRequest",
        ParserType::SamlResponse => b"Response",
        ParserType::LogoutRequest => b"LogoutRequest",
        ParserType::LogoutResponse => b"LogoutResponse",
        ParserType::ManageNameIdRequest => b"ManageNameIDRequest",
        ParserType::ManageNameIdResponse => b"ManageNameIDResponse",
    }
}

fn element_label(element: &BytesStart<'_>) -> String {
    element.local_name().into_inner().to_owned()
}

#[derive(Debug, Clone, Copy)]
enum UnexpectedAttributePolicy {
    Ignore,
    Reject,
    AllowForeignAssertionAttributes,
}

fn validate_attributes(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    consumed: &[&[u8]],
    required: &[&[u8]],
    unexpected: UnexpectedAttributePolicy,
) -> Result<Vec<(Vec<u8>, String)>, SamlError> {
    let mut values = Vec::new();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(xml_err)?;
        if attribute.key.as_namespace_binding().is_some() {
            continue;
        }
        let (resolved, local) = resolver.resolve_attribute(attribute.key);
        if !consumed.contains(&local.into_inner().as_bytes()) {
            if matches!(unexpected, UnexpectedAttributePolicy::Reject) {
                return Err(profile_error(format!(
                    "unexpected attribute {} on {}",
                    attribute.key.into_inner(),
                    element_label(element),
                )));
            }
            continue;
        }
        match (resolved, unexpected) {
            (ResolveResult::Unbound, _) => {}
            (
                ResolveResult::Bound(namespace),
                UnexpectedAttributePolicy::AllowForeignAssertionAttributes,
            ) if namespace.into_inner() != namespace::ASSERTION => continue,
            _ => {
                return Err(profile_error(format!(
                    "attribute {} on {} must be unqualified",
                    local.into_inner(),
                    element_label(element),
                )));
            }
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(xml_err)?
            .into_owned();
        values.push((local.into_inner().as_bytes().to_vec(), value));
    }

    for required_name in required {
        if !values.iter().any(|(name, _)| name == required_name) {
            return Err(profile_error(format!(
                "{} is missing required unqualified attribute {}",
                element_label(element),
                String::from_utf8_lossy(required_name),
            )));
        }
    }
    Ok(values)
}

fn validate_unqualified_attributes(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    consumed: &[&[u8]],
    required: &[&[u8]],
) -> Result<Vec<(Vec<u8>, String)>, SamlError> {
    validate_attributes(
        resolver,
        element,
        consumed,
        required,
        UnexpectedAttributePolicy::Ignore,
    )
}

fn validate_closed_unqualified_attributes(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    consumed: &[&[u8]],
    required: &[&[u8]],
) -> Result<Vec<(Vec<u8>, String)>, SamlError> {
    validate_attributes(
        resolver,
        element,
        consumed,
        required,
        UnexpectedAttributePolicy::Reject,
    )
}

fn attribute_value<'a>(values: &'a [(Vec<u8>, String)], name: &[u8]) -> Option<&'a str> {
    values
        .iter()
        .find_map(|(candidate, value)| (candidate == name).then_some(value.as_str()))
}

fn require_version_2(
    values: &[(Vec<u8>, String)],
    element: &BytesStart<'_>,
) -> Result<(), SamlError> {
    if attribute_value(values, b"Version") != Some("2.0") {
        return Err(profile_error(format!(
            "{} Version must be 2.0",
            element_label(element),
        )));
    }
    Ok(())
}

fn require_issue_instant(
    values: &[(Vec<u8>, String)],
    element: &BytesStart<'_>,
) -> Result<(), SamlError> {
    let issue_instant = attribute_value(values, b"IssueInstant").ok_or_else(|| {
        profile_error(format!(
            "{} is missing required unqualified attribute IssueInstant",
            element_label(element),
        ))
    })?;
    if parse_saml_utc_date_time(issue_instant).is_none() {
        return Err(profile_error(format!(
            "{} IssueInstant must use the SAML-conformant UTC xs:dateTime form ending in Z",
            element_label(element),
        )));
    }
    Ok(())
}

fn validate_outbound_entity_issuer(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    message: &str,
) -> Result<(), SamlError> {
    let attributes = validate_closed_unqualified_attributes(
        resolver,
        element,
        &[
            b"Format",
            b"NameQualifier",
            b"SPNameQualifier",
            b"SPProvidedID",
        ],
        &[],
    )?;
    if let Some(format) = attribute_value(&attributes, b"Format") {
        if format != name_id_format::ENTITY {
            return Err(profile_error(format!(
                "{message} Issuer Format must be omitted or use the entity identifier format",
            )));
        }
    }
    if [
        b"NameQualifier".as_slice(),
        b"SPNameQualifier",
        b"SPProvidedID",
    ]
    .iter()
    .any(|name| attribute_value(&attributes, name).is_some())
    {
        return Err(profile_error(format!(
            "entity-format {message} Issuer must omit NameQualifier, SPNameQualifier, and SPProvidedID",
        )));
    }
    Ok(())
}

fn validate_outbound_stream<E, S: Default>(
    xml: &str,
    message: &str,
    mut start: impl FnMut(
        &NamespaceResolver,
        &BytesStart<'_>,
        NamespaceKind,
        &mut [E],
        &mut S,
    ) -> Result<E, SamlError>,
    finish: impl Fn(&E, &S) -> Result<(), SamlError>,
    is_structural: impl Fn(&E) -> bool,
) -> Result<S, SamlError> {
    let text_error = || {
        profile_error(format!(
            "structural {message} elements may contain only whitespace text"
        ))
    };
    let is_whitespace = |text: &[u8]| {
        text.iter()
            .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    };
    let mut reader = Reader::from_str(xml);
    let mut resolver = NamespaceResolver::default();
    let mut stack = Vec::new();
    let mut state = S::default();
    loop {
        let event = reader.read_event().map_err(reader_err)?;
        let in_structural = stack.last().is_some_and(&is_structural);
        match event {
            Event::Start(element) => {
                let element_namespace = enter_element(&mut resolver, &element)?;
                let current = start(
                    &resolver,
                    &element,
                    element_namespace,
                    &mut stack,
                    &mut state,
                )?;
                stack.push(current);
            }
            Event::Empty(element) => {
                let element_namespace = enter_element(&mut resolver, &element)?;
                let current = start(
                    &resolver,
                    &element,
                    element_namespace,
                    &mut stack,
                    &mut state,
                )?;
                resolver.pop();
                finish(&current, &state)?;
            }
            Event::End(_) => {
                resolver.pop();
                let current = stack
                    .pop()
                    .ok_or_else(|| SamlError::xml("unexpected closing element"))?;
                finish(&current, &state)?;
            }
            Event::Text(text) => {
                if in_structural && !is_whitespace(text.as_bytes()) {
                    return Err(text_error());
                }
            }
            Event::CData(text) => {
                if in_structural && !is_whitespace(text.as_bytes()) {
                    return Err(text_error());
                }
            }
            Event::GeneralRef(reference) => {
                if in_structural
                    && !matches!(
                        reference.resolve_char_ref().map_err(xml_err)?,
                        Some(' ' | '\t' | '\r' | '\n')
                    )
                {
                    return Err(text_error());
                }
            }
            Event::DocType(_) => return Err(SamlError::xml("DOCTYPE is not allowed")),
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
    Ok(state)
}

fn enter_element(
    resolver: &mut NamespaceResolver,
    element: &BytesStart<'_>,
) -> Result<NamespaceKind, SamlError> {
    push_normalized_namespaces(resolver, element)?;
    let (resolved, _) = resolver.resolve_element(element.name());
    Ok(classify_namespace(&resolved))
}

fn root_consumed_attributes(parser_type: ParserType) -> &'static [&'static [u8]] {
    match parser_type {
        ParserType::SamlRequest => &[
            b"ID",
            b"Version",
            b"IssueInstant",
            b"Destination",
            b"AssertionConsumerServiceURL",
            b"ProtocolBinding",
            b"AssertionConsumerServiceIndex",
            b"AttributeConsumingServiceIndex",
            b"ForceAuthn",
            b"IsPassive",
        ],
        ParserType::SamlResponse => &[
            b"ID",
            b"Version",
            b"IssueInstant",
            b"Destination",
            b"InResponseTo",
        ],
        ParserType::LogoutRequest => &[
            b"ID",
            b"Version",
            b"IssueInstant",
            b"Destination",
            b"NotOnOrAfter",
        ],
        ParserType::LogoutResponse | ParserType::ManageNameIdResponse => &[
            b"ID",
            b"Version",
            b"IssueInstant",
            b"Destination",
            b"InResponseTo",
        ],
        ParserType::ManageNameIdRequest => &[b"ID", b"Version", b"IssueInstant", b"Destination"],
    }
}

fn validate_root(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    parser_type: ParserType,
) -> Result<(), SamlError> {
    let expected = parser_root(parser_type);
    if element.local_name().into_inner().as_bytes() != expected
        || element_namespace != NamespaceKind::Protocol
    {
        return Err(profile_error(format!(
            "expected root {{{}}}{}, got {}",
            namespace::PROTOCOL,
            String::from_utf8_lossy(expected),
            element_label(element),
        )));
    }
    let required: &[&[u8]] = match parser_type {
        ParserType::LogoutRequest | ParserType::ManageNameIdRequest => &[],
        ParserType::SamlRequest
        | ParserType::SamlResponse
        | ParserType::LogoutResponse
        | ParserType::ManageNameIdResponse => &[b"ID", b"Version", b"IssueInstant"],
    };
    let attributes = validate_unqualified_attributes(
        resolver,
        element,
        root_consumed_attributes(parser_type),
        required,
    )?;
    match parser_type {
        ParserType::LogoutRequest | ParserType::ManageNameIdRequest => Ok(()),
        ParserType::SamlRequest => require_issue_instant(&attributes, element),
        ParserType::SamlResponse
        | ParserType::LogoutResponse
        | ParserType::ManageNameIdResponse => {
            require_version_2(&attributes, element)?;
            require_issue_instant(&attributes, element)
        }
    }
}

fn expected_child_namespace(stack: &[ExpandedName], child: &[u8]) -> Option<NamespaceKind> {
    let parent = stack.last()?;
    let root = stack.first()?;

    if stack.len() == 1 && parent.namespace == NamespaceKind::Protocol {
        if matches!(child, b"Issuer") {
            return Some(NamespaceKind::Assertion);
        }
        if matches!(child, b"Signature") {
            return Some(NamespaceKind::Dsig);
        }
        if root.is(b"AuthnRequest", NamespaceKind::Protocol) {
            return match child {
                b"NameIDPolicy" | b"RequestedAuthnContext" => Some(NamespaceKind::Protocol),
                b"Subject" => Some(NamespaceKind::Assertion),
                _ => None,
            };
        }
        if root.is(b"Response", NamespaceKind::Protocol) {
            return match child {
                b"Status" => Some(NamespaceKind::Protocol),
                b"Assertion" | b"EncryptedAssertion" => Some(NamespaceKind::Assertion),
                _ => None,
            };
        }
        if root.is(b"LogoutRequest", NamespaceKind::Protocol) {
            return match child {
                b"NameID" => Some(NamespaceKind::Assertion),
                b"SessionIndex" => Some(NamespaceKind::Protocol),
                _ => None,
            };
        }
        if root.is(b"ManageNameIDRequest", NamespaceKind::Protocol) {
            return match child {
                b"NameID" | b"EncryptedID" => Some(NamespaceKind::Assertion),
                b"NewID" | b"NewEncryptedID" | b"Terminate" => Some(NamespaceKind::Protocol),
                _ => None,
            };
        }
        if (root.is(b"LogoutResponse", NamespaceKind::Protocol)
            || root.is(b"ManageNameIDResponse", NamespaceKind::Protocol))
            && child == b"Status"
        {
            return Some(NamespaceKind::Protocol);
        }
    }

    if parent.is(b"Status", NamespaceKind::Protocol)
        || parent.is(b"StatusCode", NamespaceKind::Protocol)
    {
        return (child == b"StatusCode").then_some(NamespaceKind::Protocol);
    }
    if parent.is(b"RequestedAuthnContext", NamespaceKind::Protocol) {
        return matches!(child, b"AuthnContextClassRef" | b"AuthnContextDeclRef")
            .then_some(NamespaceKind::Assertion);
    }
    if parent.is(b"Assertion", NamespaceKind::Assertion) {
        return match child {
            b"Signature" => Some(NamespaceKind::Dsig),
            b"Issuer" | b"Subject" | b"Conditions" | b"AuthnStatement" | b"AttributeStatement" => {
                Some(NamespaceKind::Assertion)
            }
            _ => None,
        };
    }
    if root.is(b"AuthnRequest", NamespaceKind::Protocol)
        && parent.is(b"Subject", NamespaceKind::Assertion)
        && matches!(child, b"BaseID" | b"EncryptedID")
    {
        return Some(NamespaceKind::Assertion);
    }
    if parent.is(b"Subject", NamespaceKind::Assertion) {
        return match child {
            b"NameID" | b"SubjectConfirmation" => Some(NamespaceKind::Assertion),
            _ => None,
        };
    }
    if parent.is(b"SubjectConfirmation", NamespaceKind::Assertion) {
        return (child == b"SubjectConfirmationData").then_some(NamespaceKind::Assertion);
    }
    if parent.is(b"Conditions", NamespaceKind::Assertion) {
        return (child == b"AudienceRestriction").then_some(NamespaceKind::Assertion);
    }
    if parent.is(b"AudienceRestriction", NamespaceKind::Assertion) {
        return (child == b"Audience").then_some(NamespaceKind::Assertion);
    }
    if parent.is(b"AttributeStatement", NamespaceKind::Assertion) {
        return (child == b"Attribute").then_some(NamespaceKind::Assertion);
    }
    if parent.is(b"Attribute", NamespaceKind::Assertion) {
        return (child == b"AttributeValue").then_some(NamespaceKind::Assertion);
    }
    if parent.is(b"EncryptedAssertion", NamespaceKind::Assertion) {
        return (child == b"EncryptedData").then_some(NamespaceKind::XmlEncryption);
    }
    None
}

fn consumed_attributes_for(
    element: &ExpandedName,
    stack: &[ExpandedName],
) -> &'static [&'static [u8]] {
    if element.is(b"NameID", NamespaceKind::Assertion)
        && (authn_request_subject(stack) || manage_name_id_request_child(stack))
    {
        return &[
            b"Format",
            b"NameQualifier",
            b"SPNameQualifier",
            b"SPProvidedID",
        ];
    }
    consumed_attributes(element)
}

fn manage_name_id_request_child(stack: &[ExpandedName]) -> bool {
    matches!(stack, [root] if root.is(b"ManageNameIDRequest", NamespaceKind::Protocol))
}

fn authn_request_subject(stack: &[ExpandedName]) -> bool {
    stack
        .first()
        .is_some_and(|root| root.is(b"AuthnRequest", NamespaceKind::Protocol))
        && stack
            .iter()
            .any(|parent| parent.is(b"Subject", NamespaceKind::Assertion))
}

fn consumed_attributes(element: &ExpandedName) -> &'static [&'static [u8]] {
    match (element.namespace, element.local.as_slice()) {
        (NamespaceKind::Assertion, b"Assertion") => &[b"ID", b"Version", b"IssueInstant"],
        (NamespaceKind::Protocol, b"StatusCode") => &[b"Value"],
        (NamespaceKind::Protocol, b"NameIDPolicy") => {
            &[b"Format", b"SPNameQualifier", b"AllowCreate"]
        }
        (NamespaceKind::Protocol, b"RequestedAuthnContext") => &[b"Comparison"],
        (NamespaceKind::Assertion, b"Conditions") => &[b"NotBefore", b"NotOnOrAfter"],
        (NamespaceKind::Assertion, b"NameID") => &[b"Format"],
        (NamespaceKind::Assertion, b"SubjectConfirmation") => &[b"Method"],
        (NamespaceKind::Assertion, b"SubjectConfirmationData") => {
            &[b"NotBefore", b"NotOnOrAfter", b"Recipient", b"InResponseTo"]
        }
        (NamespaceKind::Assertion, b"AuthnStatement") => {
            &[b"AuthnInstant", b"SessionNotOnOrAfter", b"SessionIndex"]
        }
        (NamespaceKind::Assertion, b"Attribute") => &[b"Name"],
        _ => &[],
    }
}

fn validate_element(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    element_namespace: NamespaceKind,
    stack: &[ExpandedName],
    parser_type: ParserType,
) -> Result<(), SamlError> {
    if stack.is_empty() {
        return validate_root(resolver, element, element_namespace, parser_type);
    }

    let local = element.local_name();
    let expected_namespace = expected_child_namespace(stack, local.into_inner().as_bytes());
    if let Some(expected) = expected_namespace {
        if element_namespace != expected {
            return Err(profile_error(format!(
                "{} has an invalid namespace",
                element_label(element),
            )));
        }
    }
    if expected_namespace.is_none() {
        return Ok(());
    }

    let expanded = ExpandedName {
        local: local.into_inner().as_bytes().to_vec(),
        namespace: element_namespace,
    };
    let consumed = consumed_attributes_for(&expanded, stack);
    if expanded.is(b"Assertion", NamespaceKind::Assertion) {
        let attributes = validate_unqualified_attributes(
            resolver,
            element,
            consumed,
            &[b"ID", b"Version", b"IssueInstant"],
        )?;
        require_version_2(&attributes, element)?;
        require_issue_instant(&attributes, element)?;
    } else if !consumed.is_empty() {
        let unexpected = if matches!(
            parser_type,
            ParserType::SamlRequest | ParserType::SamlResponse
        ) && expanded.namespace == NamespaceKind::Assertion
            && matches!(
                expanded.local.as_slice(),
                b"SubjectConfirmationData" | b"Attribute"
            ) {
            UnexpectedAttributePolicy::AllowForeignAssertionAttributes
        } else {
            UnexpectedAttributePolicy::Ignore
        };
        validate_attributes(resolver, element, consumed, &[], unexpected)?;
    }
    Ok(())
}

pub(crate) fn validate_protocol_profile(
    xml: &str,
    parser_type: ParserType,
    limits: XmlLimits,
) -> Result<(), SamlError> {
    limits.check_input_bytes(xml.len())?;
    let mut reader = Reader::from_str(xml);
    let mut resolver = NamespaceResolver::default();
    resolver.set_max_namespace_bindings(limits.max_attributes_per_element);
    let mut stack = Vec::new();
    let mut saw_root = false;

    loop {
        let event = reader.read_event().map_err(reader_err)?;
        match event {
            Event::Start(ref element) | Event::Empty(ref element) => {
                let element_namespace = enter_element(&mut resolver, element)?;
                validate_element(&resolver, element, element_namespace, &stack, parser_type)?;
                let local = element.local_name().into_inner().as_bytes();
                if matches!(event, Event::Empty(_)) {
                    resolver.pop();
                } else {
                    stack.push(ExpandedName {
                        local: local.to_vec(),
                        namespace: element_namespace,
                    });
                }
                saw_root = true;
            }
            Event::End(_) => {
                stack.pop();
                resolver.pop();
            }
            Event::Eof => break,
            Event::Decl(_)
            | Event::Text(_)
            | Event::CData(_)
            | Event::Comment(_)
            | Event::PI(_)
            | Event::DocType(_)
            | Event::GeneralRef(_) => {}
        }
    }

    if !saw_root {
        return Err(profile_error("missing SAML protocol root"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_namespace_names_after_normalizing_the_declaration(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let message = |name: &str, content: &str| {
            format!(
                r#"<p:{name} xmlns:p="urn:oasis:names:tc:SAML:2.0:&#x70;rotocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:asserti&#111;n" ID="_message" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><a:Issuer>https://peer.example.com</a:Issuer>{content}</p:{name}>"#
            )
        };
        let status = r#"<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>"#;
        let assertion = |confirmation_data: &str| {
            format!(
                r#"{status}<a:Assertion ID="_assertion" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><a:Issuer>https://peer.example.com</a:Issuer><a:Subject><a:NameID>alice</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">{confirmation_data}</a:SubjectConfirmation></a:Subject></a:Assertion>"#
            )
        };
        let cases = [
            (ParserType::SamlRequest, message("AuthnRequest", "")),
            (
                ParserType::SamlResponse,
                message("Response", &assertion("<a:SubjectConfirmationData/>")),
            ),
            (
                ParserType::LogoutRequest,
                message("LogoutRequest", "<a:NameID>alice</a:NameID>"),
            ),
            (
                ParserType::LogoutResponse,
                message("LogoutResponse", status),
            ),
            (
                ParserType::ManageNameIdRequest,
                message(
                    "ManageNameIDRequest",
                    "<a:NameID>alice</a:NameID><p:Terminate/>",
                ),
            ),
            (
                ParserType::ManageNameIdResponse,
                message("ManageNameIDResponse", status),
            ),
        ];
        for (parser_type, xml) in cases {
            validate_protocol_profile(&xml, parser_type, XmlLimits::default())
                .map_err(|error| format!("{parser_type:?}: {error}"))?;
        }

        let assertion_namespace_attribute = message(
            "Response",
            &assertion(r#"<a:SubjectConfirmationData a:Recipient="https://sp.example.com/acs"/>"#),
        );
        assert!(matches!(
            validate_protocol_profile(
                &assertion_namespace_attribute,
                ParserType::SamlResponse,
                XmlLimits::default(),
            ),
            Err(SamlError::ProtocolProfile(message))
                if message == "attribute Recipient on SubjectConfirmationData must be unqualified"
        ));
        Ok(())
    }

    const AUTHN_REQUEST_START: &str = concat!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
        r#"ID="a" Version="2.0" IssueInstant="2020-01-01T00:00:00Z">"#,
    );

    fn limits_with_attribute_budget(max_attributes_per_element: usize) -> XmlLimits {
        XmlLimits {
            max_attributes_per_element,
            ..XmlLimits::default()
        }
    }

    fn namespace_binding_limit(result: &Result<(), SamlError>) -> bool {
        matches!(
            result,
            Err(SamlError::LimitExceeded {
                limit: crate::ResourceLimit::XmlNamespaceBindings,
                ..
            })
        )
    }

    #[test]
    fn in_scope_namespace_budget_counts_nested_bindings_not_siblings() {
        let limits = limits_with_attribute_budget(2);
        let siblings = format!(
            "{AUTHN_REQUEST_START}\
             <p0 xmlns:p0=\"urn:test:0\"/>\
             <p1 xmlns:p1=\"urn:test:1\"/>\
             </samlp:AuthnRequest>"
        );
        let nested = format!(
            "{AUTHN_REQUEST_START}\
             <p0 xmlns:p0=\"urn:test:0\">\
             <p1 xmlns:p1=\"urn:test:1\"/>\
             </p0>\
             </samlp:AuthnRequest>"
        );

        assert!(validate_protocol_profile(&siblings, ParserType::SamlRequest, limits).is_ok());
        assert!(namespace_binding_limit(&validate_protocol_profile(
            &nested,
            ParserType::SamlRequest,
            limits,
        )));
    }

    fn logout_request_xml(issuer_attributes: &str, root_text: &str) -> String {
        format!(
            "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
             xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_request\" \
             Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\" \
             Destination=\"https://idp.example.com/slo\">\
             <saml:Issuer{issuer_attributes}>https://sp.example.com/metadata</saml:Issuer>\
             {root_text}<saml:NameID>user</saml:NameID></samlp:LogoutRequest>"
        )
    }

    fn logout_response_xml(issuer_attributes: &str, root_text: &str) -> String {
        format!(
            "<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
             xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_response\" \
             Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">\
             <saml:Issuer{issuer_attributes}>https://idp.example.com/metadata</saml:Issuer>\
             {root_text}<samlp:Status><samlp:StatusCode \
             Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
             </samlp:LogoutResponse>"
        )
    }

    fn validate_request(xml: &str) -> Result<(), SamlError> {
        validate_logout_request_outbound(
            xml,
            &OutboundLogoutRequestExpectation {
                id: "_request",
                issue_instant: "2026-01-01T00:00:00Z",
                destination: "https://idp.example.com/slo",
                issuer: "https://sp.example.com/metadata",
                expiration: OutboundLogoutExpiration::Optional,
                reason: None,
                name_id: "user",
                name_id_format: None,
                name_id_qualifiers: OutboundNameIdQualifiers::default(),
                session_indexes: &[],
            },
            OutboundLogoutRequestValidation::BeforeSigning,
        )
        .map(drop)
    }

    fn validate_response(xml: &str) -> Result<(), SamlError> {
        validate_logout_response_outbound(
            xml,
            "_response",
            None,
            "https://idp.example.com/metadata",
            None,
            crate::constants::status_code::SUCCESS,
            OutboundLogoutValidation::BeforeSigning,
        )
        .map(drop)
    }

    #[test]
    fn outbound_logout_profile_errors_name_their_message() -> Result<(), Box<dyn std::error::Error>>
    {
        let other_format = r#" Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent""#;
        let qualified = r#" NameQualifier="https://example.com""#;
        let cases = [
            (
                validate_request(&logout_request_xml(other_format, "")),
                "LogoutRequest Issuer Format must be omitted or use the entity identifier format",
            ),
            (
                validate_request(&logout_request_xml(qualified, "")),
                "entity-format LogoutRequest Issuer must omit NameQualifier, SPNameQualifier, and SPProvidedID",
            ),
            (
                validate_request(&logout_request_xml("", "text")),
                "structural LogoutRequest elements may contain only whitespace text",
            ),
            (
                validate_request(&logout_request_xml("", "&#120;")),
                "structural LogoutRequest elements may contain only whitespace text",
            ),
            (
                validate_response(&logout_response_xml(other_format, "")),
                "LogoutResponse Issuer Format must be omitted or use the entity identifier format",
            ),
            (
                validate_response(&logout_response_xml(qualified, "")),
                "entity-format LogoutResponse Issuer must omit NameQualifier, SPNameQualifier, and SPProvidedID",
            ),
            (
                validate_response(&logout_response_xml("", "<![CDATA[text]]>")),
                "structural LogoutResponse elements may contain only whitespace text",
            ),
            (
                validate_response(&logout_response_xml("", "&#120;")),
                "structural LogoutResponse elements may contain only whitespace text",
            ),
        ];
        for (result, expected) in cases {
            match result {
                Err(SamlError::ProtocolProfile(message)) if message == expected => {}
                other => return Err(format!("expected {expected:?}, got {other:?}").into()),
            }
        }
        Ok(())
    }
}
