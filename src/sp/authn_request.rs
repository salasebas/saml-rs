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
    pub(super) fn validate(&self, name_id_format: Option<&str>) -> Result<(), SamlError> {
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
    let force_authn = input.force_authn.map(|value| value.to_string());
    let is_passive = input
        .is_passive
        .map(|value| if value { "true" } else { "false" });
    let assertion_consumer_service_index = input
        .assertion_consumer_service_index
        .map(|value| value.to_string());
    let attribute_consuming_service_index = input
        .attribute_consuming_service_index
        .map(|value| value.to_string());
    let xmlns_protocol = prefixes.xmlns_protocol();
    let xmlns_assertion = prefixes.xmlns_assertion();
    let mut attrs = Vec::with_capacity(8);
    attrs.push((xmlns_protocol.as_str(), namespace::PROTOCOL));
    attrs.push((xmlns_assertion.as_str(), namespace::ASSERTION));
    attrs.push(("ID", input.id));
    attrs.push(("Version", "2.0"));
    attrs.push(("IssueInstant", input.issue_instant));
    attrs.push(("Destination", input.destination));
    if let Some(force_authn) = force_authn.as_deref() {
        attrs.push(("ForceAuthn", force_authn));
    }
    if let Some(is_passive) = is_passive {
        attrs.push(("IsPassive", is_passive));
    }
    if let Some(provider_name) = input.provider_name {
        attrs.push(("ProviderName", provider_name));
    }
    if let Some(protocol_binding) = input.protocol_binding {
        attrs.push(("ProtocolBinding", protocol_binding));
    }
    if let Some(assertion_consumer_service_url) = input.assertion_consumer_service_url {
        attrs.push((
            "AssertionConsumerServiceURL",
            assertion_consumer_service_url,
        ));
    }
    if let Some(assertion_consumer_service_index) = assertion_consumer_service_index.as_deref() {
        attrs.push((
            "AssertionConsumerServiceIndex",
            assertion_consumer_service_index,
        ));
    }
    if let Some(attribute_consuming_service_index) = attribute_consuming_service_index.as_deref() {
        attrs.push((
            "AttributeConsumingServiceIndex",
            attribute_consuming_service_index,
        ));
    }

    let mut writer = XmlWriter::new();
    writer.start(&prefixes.protocol("AuthnRequest"), &attrs);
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

        let mut name_id_policy_attrs = Vec::new();
        if let Some(format) = input.name_id_format {
            name_id_policy_attrs.push(("Format", format));
        }
        if let Some(qualifier) = input.sp_name_qualifier {
            name_id_policy_attrs.push(("SPNameQualifier", qualifier));
        }
        if let Some(allow_create) = allow_create {
            name_id_policy_attrs.push(("AllowCreate", allow_create));
        }

        writer.empty(&prefixes.protocol("NameIDPolicy"), &name_id_policy_attrs);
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
