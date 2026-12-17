use crate::config::NameIdFormat;
use crate::constants::{name_id_format, namespace};
use crate::entity::issue_instant_at;
use crate::error::SamlError;
use crate::model::{
    is_name_id_format, validate_established_name_id, validate_issued_name_id,
    validate_name_id_format, NameId, Status,
};
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::name::check_in_response_to;
use crate::xml::write::{Prefixes, XmlWriter};
use crate::xml::OutboundNameIdQualifiers;
use std::time::SystemTime;

use super::NameIdChange;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Requester {
    IdentityProvider,
    ServiceProvider,
}

pub(crate) struct RequestXml<'a> {
    pub(crate) id: &'a str,
    pub(crate) issued_at: SystemTime,
    pub(crate) issuer: &'a str,
    pub(crate) destination: &'a str,
    pub(crate) name_id: &'a NameId,
    pub(crate) change: &'a NameIdChange,
    pub(crate) requester: Requester,
    pub(crate) default_format: Option<&'a str>,
    pub(crate) idp_entity_id: &'a str,
    pub(crate) sp_entity_id: &'a str,
}

pub(crate) struct ResponseXml<'a> {
    pub(crate) id: &'a str,
    pub(crate) issued_at: SystemTime,
    pub(crate) issuer: &'a str,
    pub(crate) destination: Option<&'a str>,
    pub(crate) in_response_to: Option<&'a str>,
    pub(crate) status: &'a Status,
}

pub(crate) fn render_request(
    prefixes: &Prefixes<'_>,
    request: &RequestXml<'_>,
) -> Result<String, SamlError> {
    let name_id = request.name_id;
    let format = name_id
        .format()
        .map(NameIdFormat::as_uri)
        .or(match request.requester {
            Requester::IdentityProvider => request.default_format,
            Requester::ServiceProvider => None,
        });
    if is_name_id_format(format, name_id_format::TRANSIENT) {
        return Err(SamlError::ProtocolProfile(
            "name identifier management is not used with a transient NameID".into(),
        ));
    }
    validate_name_id_format(format)?;
    let qualifiers = OutboundNameIdQualifiers::from(name_id);
    match request.requester {
        Requester::IdentityProvider => {
            validate_issued_name_id(format, name_id.value(), qualifiers)?;
            match request.change {
                NameIdChange::NewId(value) => validate_issued_name_id(format, value, qualifiers)?,
                NameIdChange::Terminate => {}
            }
        }
        Requester::ServiceProvider => {
            validate_established_name_id(format, name_id.value(), qualifiers)?;
            match request.change {
                NameIdChange::NewId(value) if value.chars().all(is_xml_whitespace_char) => {
                    return Err(SamlError::Invalid(
                        "a NewID must contain a character other than XML whitespace".into(),
                    ));
                }
                NameIdChange::NewId(_) if is_name_id_format(format, name_id_format::ENTITY) => {
                    return Err(SamlError::ProtocolProfile(
                        "an entity NameID cannot carry the SPProvidedID a NewID would set".into(),
                    ));
                }
                NameIdChange::NewId(_) | NameIdChange::Terminate => {}
            }
        }
    }
    let persistent = is_name_id_format(format, name_id_format::PERSISTENT);
    let name_qualifier = name_id
        .name_qualifier()
        .or(persistent.then_some(request.idp_entity_id));
    let sp_name_qualifier = name_id
        .sp_name_qualifier()
        .or(persistent.then_some(request.sp_entity_id));

    let root = prefixes.protocol("ManageNameIDRequest");
    let xmlns_protocol = prefixes.xmlns_protocol();
    let xmlns_assertion = prefixes.xmlns_assertion();
    let issue_instant = issue_instant_at(request.issued_at)?;
    let mut writer = XmlWriter::new();
    writer.start(
        &root,
        &[
            (xmlns_protocol.as_str(), namespace::PROTOCOL),
            (xmlns_assertion.as_str(), namespace::ASSERTION),
            ("ID", request.id),
            ("Version", "2.0"),
            ("IssueInstant", issue_instant.as_str()),
            ("Destination", request.destination),
        ],
    );
    writer.text_element(&prefixes.assertion("Issuer"), &[], request.issuer);
    let name_id_attrs: Vec<(&str, &str)> = [
        ("Format", format),
        ("NameQualifier", name_qualifier),
        ("SPNameQualifier", sp_name_qualifier),
        ("SPProvidedID", name_id.sp_provided_id()),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| (name, value)))
    .collect();
    writer.text_element(
        &prefixes.assertion("NameID"),
        &name_id_attrs,
        name_id.value(),
    );
    match request.change {
        NameIdChange::NewId(value) => {
            writer.text_element(&prefixes.protocol("NewID"), &[], value);
        }
        NameIdChange::Terminate => writer.empty(&prefixes.protocol("Terminate"), &[]),
    }
    writer.end(&root);
    Ok(writer.finish())
}

pub(crate) fn render_response(
    prefixes: &Prefixes<'_>,
    response: &ResponseXml<'_>,
) -> Result<String, SamlError> {
    if let Some(in_response_to) = response.in_response_to {
        check_in_response_to(in_response_to)?;
    }
    response.status.check_writable()?;
    let root = prefixes.protocol("ManageNameIDResponse");
    let xmlns_protocol = prefixes.xmlns_protocol();
    let xmlns_assertion = prefixes.xmlns_assertion();
    let issue_instant = issue_instant_at(response.issued_at)?;
    let mut attributes = vec![
        (xmlns_protocol.as_str(), namespace::PROTOCOL),
        (xmlns_assertion.as_str(), namespace::ASSERTION),
        ("ID", response.id),
        ("Version", "2.0"),
        ("IssueInstant", issue_instant.as_str()),
    ];
    if let Some(destination) = response.destination {
        attributes.push(("Destination", destination));
    }
    if let Some(in_response_to) = response.in_response_to {
        attributes.push(("InResponseTo", in_response_to));
    }
    let mut writer = XmlWriter::new();
    writer.start(&root, &attributes);
    writer.text_element(&prefixes.assertion("Issuer"), &[], response.issuer);
    writer.status(prefixes, response.status, None);
    writer.end(&root);
    Ok(writer.finish())
}
