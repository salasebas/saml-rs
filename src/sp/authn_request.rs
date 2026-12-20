use quick_xml::events::{BytesStart, Event};

use crate::config::validate_entity_id_syntax;
use crate::constants::{name_id_format, namespace};
use crate::error::SamlError;
use crate::model::{
    is_name_id_format, AuthnContextReferenceKind, ExtensionElement, NameId, RequestedAuthnContext,
};
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::write::{write_name_id, Prefixes, XmlWriter};

#[derive(Default)]
pub(crate) struct AuthnRequestPreferences<'a> {
    pub(crate) spid_issuer: bool,
    pub(crate) is_passive: Option<bool>,
    pub(crate) provider_name: Option<&'a str>,
    pub(crate) required_subject: Option<&'a NameId>,
    pub(crate) omit_name_id_policy: bool,
    pub(crate) sp_name_qualifier: Option<&'a str>,
    pub(crate) attribute_consuming_service_index: Option<u16>,
    pub(crate) requested_authn_context: Option<&'a RequestedAuthnContext>,
    pub(crate) scoping: Option<&'a crate::Scoping>,
    pub(crate) extensions: &'a [ExtensionElement],
}

impl AuthnRequestPreferences<'_> {
    pub(crate) fn validate(&self, name_id_format: Option<&str>) -> Result<(), SamlError> {
        if let Some(scope) = self.scoping {
            scope.validate()?;
        }
        if let Some(subject) = self.required_subject {
            subject.validate_requested_subject()?;
        }
        if let Some(provider_name) = self.provider_name {
            validate_provider_name(provider_name)?;
        }
        if let Some(context) = self.requested_authn_context {
            for reference in context.references() {
                reference.ensure_absolute_uri()?;
            }
        }
        if let Some(qualifier) = self.sp_name_qualifier {
            if self.omit_name_id_policy {
                return Err(SamlError::Invalid(
                    "SPNameQualifier requires NameIDPolicy".into(),
                ));
            }
            validate_entity_id_syntax(qualifier)?;
            if is_name_id_format(name_id_format, name_id_format::ENTITY) {
                return Err(SamlError::Invalid(
                    "NameIDPolicy cannot request SPNameQualifier with the entity format".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_provider_name(provider_name: &str) -> Result<(), SamlError> {
    if !provider_name.chars().all(crate::xml::is_xml_char) {
        return Err(SamlError::Invalid(
            "ProviderName must contain only XML characters".into(),
        ));
    }
    if provider_name.chars().all(is_xml_whitespace_char) {
        return Err(SamlError::Invalid(
            "ProviderName must contain a non-whitespace character".into(),
        ));
    }
    Ok(())
}

pub(super) struct AuthnRequestXml<'a> {
    pub(super) id: &'a str,
    pub(super) issue_instant: &'a str,
    pub(super) destination: &'a str,
    pub(super) force_authn: Option<bool>,
    pub(super) protocol_binding: Option<&'a str>,
    pub(super) assertion_consumer_service_url: Option<&'a str>,
    pub(super) assertion_consumer_service_index: Option<u16>,
    pub(super) attribute_consuming_service_index: Option<u16>,
    pub(super) is_passive: Option<bool>,
    pub(super) provider_name: Option<&'a str>,
    pub(super) requested_authn_context: Option<&'a RequestedAuthnContext>,
    pub(super) scoping: Option<&'a crate::Scoping>,
    pub(super) extensions: &'a [ExtensionElement],
    pub(super) issuer: &'a str,
    pub(super) spid_issuer: bool,
    pub(super) name_id_format: Option<&'a str>,
    pub(super) required_subject: Option<&'a NameId>,
    pub(super) omit_name_id_policy: bool,
    pub(super) sp_name_qualifier: Option<&'a str>,
    pub(super) allow_create: bool,
}

pub(super) fn render_default_authn_request_xml(
    prefixes: Prefixes<'_>,
    input: &AuthnRequestXml<'_>,
) -> String {
    let mut root = BytesStart::new(prefixes.protocol("AuthnRequest"));
    root.push_attribute((prefixes.xmlns_protocol().as_str(), namespace::PROTOCOL));
    root.push_attribute((prefixes.xmlns_assertion().as_str(), namespace::ASSERTION));
    root.push_attribute(("ID", input.id));
    root.push_attribute(("Version", "2.0"));
    root.push_attribute(("IssueInstant", input.issue_instant));
    root.push_attribute(("Destination", input.destination));
    if let Some(force) = input.force_authn {
        root.push_attribute(("ForceAuthn", if force { "true" } else { "false" }));
    }
    if let Some(passive) = input.is_passive {
        root.push_attribute(("IsPassive", if passive { "true" } else { "false" }));
    }
    if let Some(name) = input.provider_name {
        root.push_attribute(("ProviderName", name));
    }
    if let Some(binding) = input.protocol_binding {
        root.push_attribute(("ProtocolBinding", binding));
    }
    if let Some(url) = input.assertion_consumer_service_url {
        root.push_attribute(("AssertionConsumerServiceURL", url));
    }
    if let Some(index) = input.assertion_consumer_service_index {
        root.push_attribute(("AssertionConsumerServiceIndex", index.to_string().as_str()));
    }
    if let Some(index) = input.attribute_consuming_service_index {
        root.push_attribute(("AttributeConsumingServiceIndex", index.to_string().as_str()));
    }

    let mut writer = XmlWriter::new();
    writer.write(Event::Start(root));
    let issuer_attrs: &[(&str, &str)] = if input.spid_issuer {
        &[
            ("Format", name_id_format::ENTITY),
            ("NameQualifier", input.issuer),
        ]
    } else {
        &[]
    };
    writer.text_element(&prefixes.assertion("Issuer"), issuer_attrs, input.issuer);
    if !input.extensions.is_empty() {
        let name = prefixes.protocol("Extensions");
        writer.start(&name, &[]);
        for element in input.extensions {
            writer.raw(element.xml());
        }
        writer.end(&name);
    }
    if let Some(subject) = input.required_subject {
        let name = prefixes.assertion("Subject");
        writer.start(&name, &[]);
        write_name_id(
            &mut writer,
            &prefixes.assertion("NameID"),
            subject.format().map(crate::NameIdFormat::as_uri),
            subject.value(),
            subject.into(),
        );
        writer.end(&name);
    }
    if !input.omit_name_id_policy {
        let allow_create = (!is_name_id_format(input.name_id_format, name_id_format::TRANSIENT))
            .then_some(if input.allow_create { "true" } else { "false" });

        let mut policy = BytesStart::new(prefixes.protocol("NameIDPolicy"));
        if let Some(format) = input.name_id_format {
            policy.push_attribute(("Format", format));
        }
        if let Some(qualifier) = input.sp_name_qualifier {
            policy.push_attribute(("SPNameQualifier", qualifier));
        }
        if let Some(allow_create) = allow_create {
            policy.push_attribute(("AllowCreate", allow_create));
        }

        writer.write(Event::Empty(policy));
    }
    if let Some(context) = input.requested_authn_context {
        writer.start(
            &prefixes.protocol("RequestedAuthnContext"),
            &[("Comparison", context.comparison().as_str())],
        );
        for reference in context.references() {
            let name = match reference.kind() {
                AuthnContextReferenceKind::Class => "AuthnContextClassRef",
                AuthnContextReferenceKind::Declaration => "AuthnContextDeclRef",
            };
            writer.text_element(&prefixes.assertion(name), &[], reference.uri());
        }
        writer.end(&prefixes.protocol("RequestedAuthnContext"));
    }
    if let Some(scope) = input.scoping {
        scope.write(&mut writer, prefixes);
    }
    writer.end(&prefixes.protocol("AuthnRequest"));
    writer.finish()
}
