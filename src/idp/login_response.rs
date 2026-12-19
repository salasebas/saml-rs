use crate::config::NameIdFormat;
use crate::constants::namespace;
use crate::error::SamlError;
use crate::model::{
    check_issued_subject_identifiers, is_subject_identifier, Attribute, AttributeNameFormat,
    AttributeValue, AuthnContextReferenceKind, IssuedAuthnContext, Status,
};
use crate::xml::name::check_in_response_to;
use crate::xml::write::{element, write_name_id, Prefixes, XmlWriter};
use crate::xml::{is_xml_char, OutboundNameIdQualifiers};

const VERSION: &str = "2.0";
const XMLNS_XS: &str = "http://www.w3.org/2001/XMLSchema";
const XMLNS_XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const BEARER_CONFIRMATION: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

pub(super) struct AuthnStatementXml<'a> {
    pub(super) authn_instant: &'a str,
    pub(super) session_not_on_or_after: Option<&'a str>,
    pub(super) session_index: Option<&'a str>,
    pub(super) authn_context: &'a IssuedAuthnContext,
}

pub(super) struct LoginResponseXml<'a> {
    pub(super) prefixes: Prefixes<'a>,
    pub(super) response_id: &'a str,
    pub(super) assertion_id: &'a str,
    pub(super) issue_instant: &'a str,
    pub(super) destination: &'a str,
    pub(super) subject_recipient: &'a str,
    pub(super) issuer: &'a str,
    pub(super) status: &'a Status,
    pub(super) subject_confirmation_not_on_or_after: &'a str,
    pub(super) conditions_not_before: &'a str,
    pub(super) conditions_not_on_or_after: &'a str,
    pub(super) audience: &'a str,
    pub(super) name_id_format: Option<&'a str>,
    pub(super) name_id: &'a str,
    pub(super) name_id_qualifiers: OutboundNameIdQualifiers<'a>,
    pub(super) in_response_to: Option<&'a str>,
    pub(super) bearer_address: Option<&'a str>,
    pub(super) authn_statement: AuthnStatementXml<'a>,
    pub(super) typed_attributes: &'a [Attribute],
    pub(super) allow_null_attribute_values: bool,
    pub(super) allow_uppercase_scopes: bool,
}

pub(super) fn render_default_login_response(
    input: &LoginResponseXml<'_>,
) -> Result<String, SamlError> {
    input.in_response_to.map(check_in_response_to).transpose()?;
    let context = input.authn_statement.authn_context;
    context.reference.ensure_absolute_uri()?;
    if context.authorities.iter().any(|uri| uri == input.issuer) {
        return Err(SamlError::Invalid(
            "an authenticating authority cannot be the assertion issuer".into(),
        ));
    }
    let prefixes = &input.prefixes;
    let assertion_prefix = prefixes.assertion_prefix();
    let response_name = prefixes.protocol("Response");
    let protocol_xmlns = prefixes.xmlns_protocol();
    let assertion_xmlns = prefixes.xmlns_assertion();
    let assertion_name = prefixes.assertion("Assertion");

    let mut response_attrs = vec![
        (protocol_xmlns.as_str(), namespace::PROTOCOL),
        (assertion_xmlns.as_str(), namespace::ASSERTION),
        ("ID", input.response_id),
        ("Version", VERSION),
        ("IssueInstant", input.issue_instant),
        ("Destination", input.destination),
    ];
    if let Some(in_response_to) = input.in_response_to {
        response_attrs.push(("InResponseTo", in_response_to));
    }

    let mut writer = XmlWriter::new();
    writer.start(&response_name, &response_attrs);
    writer.text_element(&prefixes.assertion("Issuer"), &[], input.issuer);
    writer.status(prefixes, input.status, None);

    writer.start(
        &assertion_name,
        &[
            (assertion_xmlns.as_str(), namespace::ASSERTION),
            ("ID", input.assertion_id),
            ("Version", VERSION),
            ("IssueInstant", input.issue_instant),
        ],
    );
    writer.text_element(&prefixes.assertion("Issuer"), &[], input.issuer);
    writer.start(&prefixes.assertion("Subject"), &[]);
    write_name_id(
        &mut writer,
        &prefixes.assertion("NameID"),
        input.name_id_format,
        input.name_id,
        input.name_id_qualifiers,
    );
    writer.start(
        &prefixes.assertion("SubjectConfirmation"),
        &[("Method", BEARER_CONFIRMATION)],
    );
    let mut confirmation_attrs = vec![
        ("NotOnOrAfter", input.subject_confirmation_not_on_or_after),
        ("Recipient", input.subject_recipient),
    ];
    if let Some(in_response_to) = input.in_response_to {
        confirmation_attrs.push(("InResponseTo", in_response_to));
    }
    if let Some(address) = input.bearer_address {
        confirmation_attrs.push(("Address", address));
    }
    writer.empty(
        &prefixes.assertion("SubjectConfirmationData"),
        &confirmation_attrs,
    );
    writer.end(&prefixes.assertion("SubjectConfirmation"));
    writer.end(&prefixes.assertion("Subject"));
    writer.start(
        &prefixes.assertion("Conditions"),
        &[
            ("NotBefore", input.conditions_not_before),
            ("NotOnOrAfter", input.conditions_not_on_or_after),
        ],
    );
    writer.start(&prefixes.assertion("AudienceRestriction"), &[]);
    writer.text_element(&prefixes.assertion("Audience"), &[], input.audience);
    writer.end(&prefixes.assertion("AudienceRestriction"));
    writer.end(&prefixes.assertion("Conditions"));
    write_authn_statement(&mut writer, assertion_prefix, &input.authn_statement);
    write_attribute_statement(
        &mut writer,
        assertion_prefix,
        input.typed_attributes,
        input.allow_null_attribute_values,
        input.allow_uppercase_scopes,
    )?;
    writer.end(&assertion_name);
    writer.end(&response_name);
    Ok(writer.finish())
}

pub(super) struct ErrorLoginResponseXml<'a> {
    pub(super) prefixes: Prefixes<'a>,
    pub(super) response_id: &'a str,
    pub(super) issue_instant: &'a str,
    pub(super) destination: &'a str,
    pub(super) issuer: &'a str,
    pub(super) status: &'a Status,
    pub(super) status_message: Option<&'a str>,
    pub(super) in_response_to: Option<&'a str>,
}

pub(super) fn render_error_login_response(
    input: &ErrorLoginResponseXml<'_>,
) -> Result<String, SamlError> {
    input.in_response_to.map(check_in_response_to).transpose()?;
    input.status.check_writable()?;
    if let Some(message) = input.status_message {
        check_status_message(message)?;
    }
    let prefixes = &input.prefixes;
    let response_name = prefixes.protocol("Response");
    let protocol_xmlns = prefixes.xmlns_protocol();
    let assertion_xmlns = prefixes.xmlns_assertion();
    let mut response_attrs = vec![
        (protocol_xmlns.as_str(), namespace::PROTOCOL),
        (assertion_xmlns.as_str(), namespace::ASSERTION),
        ("ID", input.response_id),
        ("Version", VERSION),
        ("IssueInstant", input.issue_instant),
        ("Destination", input.destination),
    ];
    if let Some(in_response_to) = input.in_response_to {
        response_attrs.push(("InResponseTo", in_response_to));
    }

    let mut writer = XmlWriter::new();
    writer.start(&response_name, &response_attrs);
    writer.text_element(&prefixes.assertion("Issuer"), &[], input.issuer);
    writer.status(prefixes, input.status, input.status_message);
    writer.end(&response_name);
    Ok(writer.finish())
}

fn check_status_message(message: &str) -> Result<(), SamlError> {
    if !message.chars().all(is_xml_char) {
        return Err(SamlError::Invalid(
            "login status message contains characters forbidden in XML 1.0".into(),
        ));
    }
    if message
        .chars()
        .all(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
    {
        return Err(SamlError::Invalid(
            "login status message must contain a non-whitespace character".into(),
        ));
    }
    Ok(())
}

fn write_authn_statement(writer: &mut XmlWriter, prefix: &str, statement: &AuthnStatementXml<'_>) {
    let name = qname(prefix, "AuthnStatement");
    let mut attrs = vec![("AuthnInstant", statement.authn_instant)];
    if let Some(session_index) = statement.session_index {
        attrs.push(("SessionIndex", session_index));
    }
    if let Some(deadline) = statement.session_not_on_or_after {
        attrs.push(("SessionNotOnOrAfter", deadline));
    }
    writer.start(&name, &attrs);
    writer.start(&qname(prefix, "AuthnContext"), &[]);
    let reference_name = match statement.authn_context.reference.kind() {
        AuthnContextReferenceKind::Class => "AuthnContextClassRef",
        AuthnContextReferenceKind::Declaration => "AuthnContextDeclRef",
    };
    writer.text_element(
        &qname(prefix, reference_name),
        &[],
        statement.authn_context.reference.uri(),
    );
    if let Some(declaration) = &statement.authn_context.declaration {
        writer.text_element(
            &qname(prefix, "AuthnContextDeclRef"),
            &[],
            declaration.uri(),
        );
    }
    for authority in &statement.authn_context.authorities {
        writer.text_element(&qname(prefix, "AuthenticatingAuthority"), &[], authority);
    }
    writer.end(&qname(prefix, "AuthnContext"));
    writer.end(&name);
}

fn write_attribute_statement(
    writer: &mut XmlWriter,
    prefix: &str,
    attributes: &[Attribute],
    allow_null_attribute_values: bool,
    allow_uppercase_scopes: bool,
) -> Result<(), SamlError> {
    if attributes.is_empty() {
        return Ok(());
    }
    check_issued_subject_identifiers(attributes, allow_uppercase_scopes)?;
    let statement_name = qname(prefix, "AttributeStatement");
    let attribute_name = qname(prefix, "Attribute");
    let value_name = qname(prefix, "AttributeValue");
    let (schema_declaration, string_type) = if prefix == "xs" {
        ("xmlns:xsd", "xsd:string")
    } else {
        ("xmlns:xs", "xs:string")
    };
    let (instance_declaration, type_attribute, nil_attribute) = if prefix == "xsi" {
        ("xmlns:xsi1", "xsi1:type", "xsi1:nil")
    } else {
        ("xmlns:xsi", "xsi:type", "xsi:nil")
    };
    let schema = (schema_declaration, XMLNS_XS);
    let instance = (instance_declaration, XMLNS_XSI);
    let datatype = (type_attribute, string_type);
    let string_tag = element(&value_name, &[schema, instance, datatype]);
    let untyped_tag = element(&value_name, &[]);
    let nil = (nil_attribute, "true");
    writer.start(&statement_name, &[]);
    for attribute in attributes {
        attribute.check_writable(allow_null_attribute_values)?;
        let name_format = attribute.name_format().map(AttributeNameFormat::as_uri);
        let mut attrs = vec![("Name", attribute.name())];
        if let Some(name_format) = name_format {
            attrs.push(("NameFormat", name_format));
        }
        if let Some(friendly_name) = attribute.friendly_name() {
            attrs.push(("FriendlyName", friendly_name));
        }
        attribute.write_ldap_encoding(prefix, &mut attrs);
        if attribute.values().is_empty() {
            writer.empty(&attribute_name, &attrs);
            continue;
        }
        let untyped = is_subject_identifier(attribute)
            || attribute
                .values()
                .iter()
                .any(|value| value.name_id().is_some());
        let binary_tag;
        let text_tag = if attribute.ldap_type() == Some("xs:base64Binary") {
            let binary = if prefix == "xs" {
                "xsd:base64Binary"
            } else {
                "xs:base64Binary"
            };
            binary_tag = element(&value_name, &[schema, instance, (type_attribute, binary)]);
            &binary_tag
        } else if untyped {
            &untyped_tag
        } else {
            &string_tag
        };
        writer.start(&attribute_name, &attrs);
        for value in attribute.values() {
            match value {
                AttributeValue::Text(text) => writer.text_in_element(text_tag, text),
                AttributeValue::NameId(name_id) => {
                    writer.start(&value_name, &[]);
                    write_name_id(
                        writer,
                        &qname(prefix, "NameID"),
                        name_id.format().map(NameIdFormat::as_uri),
                        name_id.value(),
                        name_id.into(),
                    );
                    writer.end(&value_name);
                }
                AttributeValue::Null => {
                    if untyped {
                        writer.empty(&value_name, &[instance, nil]);
                    } else {
                        writer.empty(&value_name, &[schema, instance, datatype, nil]);
                    }
                }
                AttributeValue::Structured(_) => {
                    return Err(SamlError::Invalid(format!(
                        "attribute `{}` has a value that is not text or a NameID and cannot be written",
                        attribute.name()
                    )));
                }
            }
        }
        writer.end(&attribute_name);
    }
    writer.end(&statement_name);
    Ok(())
}

fn qname(prefix: &str, local_name: &str) -> String {
    format!("{prefix}:{local_name}")
}
