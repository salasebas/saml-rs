use crate::constants::{name_id_format, namespace, ParserType};
use crate::error::{xml_err, SamlError};
use crate::xml::dom::{push_normalized_namespaces, reader_err, QualifiedElement};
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

fn parser_root(parser_type: ParserType) -> &'static str {
    match parser_type {
        ParserType::SamlRequest => "AuthnRequest",
        ParserType::SamlResponse => "Response",
        ParserType::LogoutRequest => "LogoutRequest",
        ParserType::LogoutResponse => "LogoutResponse",
        ParserType::ManageNameIdRequest => "ManageNameIDRequest",
        ParserType::ManageNameIdResponse => "ManageNameIDResponse",
    }
}

fn element_label(element: &BytesStart<'_>) -> String {
    element.local_name().into_inner().to_owned()
}

fn validate_closed_unqualified_attributes(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    consumed: &[&[u8]],
    required: &[&[u8]],
) -> Result<Vec<(Vec<u8>, String)>, SamlError> {
    let mut values = Vec::new();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(xml_err)?;
        if attribute.key.as_namespace_binding().is_some() {
            continue;
        }
        let (resolved, local) = resolver.resolve_attribute(attribute.key);
        if !consumed.contains(&local.into_inner().as_bytes()) {
            return Err(profile_error(format!(
                "unexpected attribute {} on {}",
                attribute.key.into_inner(),
                element_label(element),
            )));
        }
        if !matches!(resolved, ResolveResult::Unbound) {
            return Err(profile_error(format!(
                "attribute {} on {} must be unqualified",
                local.into_inner(),
                element_label(element),
            )));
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

fn attribute_value<'a>(values: &'a [(Vec<u8>, String)], name: &[u8]) -> Option<&'a str> {
    values
        .iter()
        .find_map(|(candidate, value)| (candidate == name).then_some(value.as_str()))
}

fn require_version_2(version: Option<&str>, element: &str) -> Result<(), SamlError> {
    if version != Some("2.0") {
        return Err(profile_error(format!("{element} Version must be 2.0")));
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

fn root_consumed_attributes(parser_type: ParserType) -> &'static [&'static str] {
    match parser_type {
        ParserType::SamlRequest => &[
            "ID",
            "Version",
            "IssueInstant",
            "Destination",
            "AssertionConsumerServiceURL",
            "ProtocolBinding",
            "AssertionConsumerServiceIndex",
            "AttributeConsumingServiceIndex",
            "ForceAuthn",
            "IsPassive",
        ],
        ParserType::SamlResponse => &[
            "ID",
            "Version",
            "IssueInstant",
            "Destination",
            "InResponseTo",
        ],
        ParserType::LogoutRequest => &[
            "ID",
            "Version",
            "IssueInstant",
            "Destination",
            "NotOnOrAfter",
        ],
        ParserType::LogoutResponse | ParserType::ManageNameIdResponse => &[
            "ID",
            "Version",
            "IssueInstant",
            "Destination",
            "InResponseTo",
        ],
        ParserType::ManageNameIdRequest => &["ID", "Version", "IssueInstant", "Destination"],
    }
}

fn check_attributes(
    element: &QualifiedElement,
    consumed: &[&str],
    allow_foreign: bool,
) -> Result<(), SamlError> {
    for (ns, name, _) in element.attrs.iter() {
        if let Some(uri) = ns {
            if (!allow_foreign || &**uri == namespace::ASSERTION)
                && consumed.contains(&name.as_str())
            {
                return Err(profile_error(format!(
                    "attribute {name} on {} must be unqualified",
                    element.local_name,
                )));
            }
        }
    }
    Ok(())
}

fn require_message_attributes(
    element: &QualifiedElement,
    require_version: bool,
) -> Result<(), SamlError> {
    for name in ["ID", "Version", "IssueInstant"] {
        if element.attr(name).is_none() {
            return Err(profile_error(format!(
                "{} is missing required unqualified attribute {name}",
                element.local_name,
            )));
        }
    }
    if require_version {
        require_version_2(element.attr("Version"), &element.local_name)?;
    }
    if element
        .attr("IssueInstant")
        .and_then(parse_saml_utc_date_time)
        .is_none()
    {
        return Err(profile_error(format!(
            "{} IssueInstant must use the SAML-conformant UTC xs:dateTime form ending in Z",
            element.local_name,
        )));
    }
    Ok(())
}

fn validate_root(element: &QualifiedElement, parser_type: ParserType) -> Result<(), SamlError> {
    let expected = parser_root(parser_type);
    if !element.is(namespace::PROTOCOL, expected) {
        return Err(profile_error(format!(
            "expected root {{{}}}{expected}, got {}",
            namespace::PROTOCOL,
            element.local_name,
        )));
    }
    check_attributes(element, root_consumed_attributes(parser_type), false)?;
    match parser_type {
        ParserType::LogoutRequest | ParserType::ManageNameIdRequest => Ok(()),
        ParserType::SamlRequest => require_message_attributes(element, false),
        ParserType::SamlResponse
        | ParserType::LogoutResponse
        | ParserType::ManageNameIdResponse => require_message_attributes(element, true),
    }
}

fn expected_child_namespace(stack: &[&QualifiedElement], child: &str) -> Option<&'static str> {
    let parent = stack.last()?;
    let root = stack.first()?;

    if stack.len() == 1 && &*parent.namespace == namespace::PROTOCOL {
        if matches!(child, "Issuer") {
            return Some(namespace::ASSERTION);
        }
        if matches!(child, "Signature") {
            return Some(namespace::DSIG);
        }
        if root.is(namespace::PROTOCOL, "AuthnRequest") {
            return match child {
                "NameIDPolicy" | "RequestedAuthnContext" => Some(namespace::PROTOCOL),
                "Subject" => Some(namespace::ASSERTION),
                _ => None,
            };
        }
        if root.is(namespace::PROTOCOL, "Response") {
            return match child {
                "Status" => Some(namespace::PROTOCOL),
                "Assertion" | "EncryptedAssertion" => Some(namespace::ASSERTION),
                _ => None,
            };
        }
        if root.is(namespace::PROTOCOL, "LogoutRequest") {
            return match child {
                "NameID" => Some(namespace::ASSERTION),
                "SessionIndex" => Some(namespace::PROTOCOL),
                _ => None,
            };
        }
        if root.is(namespace::PROTOCOL, "ManageNameIDRequest") {
            return match child {
                "NameID" | "EncryptedID" => Some(namespace::ASSERTION),
                "NewID" | "NewEncryptedID" | "Terminate" => Some(namespace::PROTOCOL),
                _ => None,
            };
        }
        if (root.is(namespace::PROTOCOL, "LogoutResponse")
            || root.is(namespace::PROTOCOL, "ManageNameIDResponse"))
            && child == "Status"
        {
            return Some(namespace::PROTOCOL);
        }
    }

    if parent.is(namespace::PROTOCOL, "Status") || parent.is(namespace::PROTOCOL, "StatusCode") {
        return (child == "StatusCode").then_some(namespace::PROTOCOL);
    }
    if parent.is(namespace::PROTOCOL, "RequestedAuthnContext") {
        return matches!(child, "AuthnContextClassRef" | "AuthnContextDeclRef")
            .then_some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "Assertion") {
        return match child {
            "Signature" => Some(namespace::DSIG),
            "Issuer" | "Subject" | "Conditions" | "AuthnStatement" | "AttributeStatement" => {
                Some(namespace::ASSERTION)
            }
            _ => None,
        };
    }
    if root.is(namespace::PROTOCOL, "AuthnRequest")
        && parent.is(namespace::ASSERTION, "Subject")
        && matches!(child, "BaseID" | "EncryptedID")
    {
        return Some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "Subject") {
        return match child {
            "NameID" | "SubjectConfirmation" => Some(namespace::ASSERTION),
            _ => None,
        };
    }
    if parent.is(namespace::ASSERTION, "SubjectConfirmation") {
        return (child == "SubjectConfirmationData").then_some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "Conditions") {
        return (child == "AudienceRestriction").then_some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "AudienceRestriction") {
        return (child == "Audience").then_some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "AttributeStatement") {
        return (child == "Attribute").then_some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "Attribute") {
        return (child == "AttributeValue").then_some(namespace::ASSERTION);
    }
    if parent.is(namespace::ASSERTION, "EncryptedAssertion") {
        return (child == "EncryptedData").then_some(XML_ENCRYPTION_NS);
    }
    None
}

fn consumed_attributes_for(
    element: &QualifiedElement,
    stack: &[&QualifiedElement],
) -> &'static [&'static str] {
    if element.is(namespace::ASSERTION, "NameID")
        && (authn_request_subject(stack) || manage_name_id_request_child(stack))
    {
        return &["Format", "NameQualifier", "SPNameQualifier", "SPProvidedID"];
    }
    consumed_attributes(element)
}

fn manage_name_id_request_child(stack: &[&QualifiedElement]) -> bool {
    matches!(stack, [root] if root.is(namespace::PROTOCOL, "ManageNameIDRequest"))
}

fn authn_request_subject(stack: &[&QualifiedElement]) -> bool {
    stack
        .first()
        .is_some_and(|root| root.is(namespace::PROTOCOL, "AuthnRequest"))
        && stack
            .iter()
            .any(|parent| parent.is(namespace::ASSERTION, "Subject"))
}

fn consumed_attributes(element: &QualifiedElement) -> &'static [&'static str] {
    match (&*element.namespace, element.local_name.as_str()) {
        (namespace::ASSERTION, "Assertion") => &["ID", "Version", "IssueInstant"],
        (namespace::PROTOCOL, "StatusCode") => &["Value"],
        (namespace::PROTOCOL, "NameIDPolicy") => &["Format", "SPNameQualifier", "AllowCreate"],
        (namespace::PROTOCOL, "RequestedAuthnContext") => &["Comparison"],
        (namespace::ASSERTION, "Conditions") => &["NotBefore", "NotOnOrAfter"],
        (namespace::ASSERTION, "NameID") => &["Format"],
        (namespace::ASSERTION, "SubjectConfirmation") => &["Method"],
        (namespace::ASSERTION, "SubjectConfirmationData") => {
            &["NotBefore", "NotOnOrAfter", "Recipient", "InResponseTo"]
        }
        (namespace::ASSERTION, "AuthnStatement") => {
            &["AuthnInstant", "SessionNotOnOrAfter", "SessionIndex"]
        }
        (namespace::ASSERTION, "Attribute") => &["Name"],
        _ => &[],
    }
}

fn validate_element(
    element: &QualifiedElement,
    stack: &[&QualifiedElement],
    parser_type: ParserType,
) -> Result<(), SamlError> {
    let Some(expected) = expected_child_namespace(stack, &element.local_name) else {
        return Ok(());
    };
    if &*element.namespace != expected {
        return Err(profile_error(format!(
            "{} has an invalid namespace",
            element.local_name
        )));
    }
    let consumed = consumed_attributes_for(element, stack);
    if !consumed.is_empty() {
        let allow_foreign = matches!(
            parser_type,
            ParserType::SamlRequest | ParserType::SamlResponse
        ) && expected == namespace::ASSERTION
            && matches!(
                element.local_name.as_str(),
                "SubjectConfirmationData" | "Attribute"
            );
        check_attributes(element, consumed, allow_foreign)?;
    }
    if element.is(namespace::ASSERTION, "Assertion") {
        require_message_attributes(element, true)?;
    }
    Ok(())
}

pub(crate) fn validate_protocol_profile(
    root: &QualifiedElement,
    parser_type: ParserType,
) -> Result<(), SamlError> {
    validate_root(root, parser_type)?;
    let mut parents = vec![root];
    let mut children = vec![root.children.iter()];
    while let Some(siblings) = children.last_mut() {
        let Some(element) = siblings.next() else {
            children.pop();
            parents.pop();
            continue;
        };
        validate_element(element, &parents, parser_type)?;
        if !element.children.is_empty() {
            children.push(element.children.iter());
            parents.push(element);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::dom::{parse_qualified_document, XmlLimits};

    fn validate_xml(
        xml: &str,
        parser_type: ParserType,
        limits: XmlLimits,
    ) -> Result<(), SamlError> {
        validate_protocol_profile(&parse_qualified_document(xml, limits)?, parser_type)
    }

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
            validate_xml(&xml, parser_type, XmlLimits::default())
                .map_err(|error| format!("{parser_type:?}: {error}"))?;
        }

        let assertion_namespace_attribute = message(
            "Response",
            &assertion(r#"<a:SubjectConfirmationData a:Recipient="https://sp.example.com/acs"/>"#),
        );
        assert!(matches!(
            validate_xml(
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
        let limits = limits_with_attribute_budget(4);
        let siblings = format!(
            "{AUTHN_REQUEST_START}\
             <p0 xmlns:p0=\"urn:test:0\" xmlns:p2=\"urn:test:2\" xmlns:p3=\"urn:test:3\"/>\
             <p1 xmlns:p1=\"urn:test:1\"/>\
             </samlp:AuthnRequest>"
        );
        let nested = format!(
            "{AUTHN_REQUEST_START}\
             <p0 xmlns:p0=\"urn:test:0\" xmlns:p2=\"urn:test:2\" xmlns:p3=\"urn:test:3\">\
             <p1 xmlns:p1=\"urn:test:1\"/>\
             </p0>\
             </samlp:AuthnRequest>"
        );

        assert!(validate_xml(&siblings, ParserType::SamlRequest, limits).is_ok());
        assert!(namespace_binding_limit(&validate_xml(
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
