use std::collections::HashSet;

use super::description::{is_language_tag, validate_text};
use super::entity_attributes::{validate_attribute, write_attribute};
use super::generate::bool_str;
use super::write::MetadataWriter;
use super::LocalizedValue;
use crate::constants::namespace;
use crate::{Attribute, Attributes, SamlError};

/// A service and the attributes it requests in SP metadata (Metadata §2.4.4.1).
///
/// Keep at least one human-readable name and one requested attribute.
/// Use the same index in [`crate::StartSso::attribute_consuming_service_index`].
///
/// ```
/// use saml_rs::metadata::{AttributeConsumingService, LocalizedValue, RequestedAttribute};
/// use saml_rs::Attribute;
///
/// let mut service = AttributeConsumingService::new(
///     7,
///     LocalizedValue::new("en", "Library"),
///     RequestedAttribute::new(Attribute::new("mail", [])),
/// );
/// service.is_default = Some(true);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "AttributeConsumingServiceType has a closed sequence and no extension point"
)]
pub struct AttributeConsumingService {
    /// Unique within the SP role, independent of assertion consumer endpoints.
    pub index: u16,
    /// At most one service may set this to `Some(true)`. Omission and explicit
    /// false have different priority when no service sets true (E87).
    pub is_default: Option<bool>,
    /// Language-qualified names.
    pub service_names: Vec<LocalizedValue>,
    /// Language-qualified descriptions.
    pub service_descriptions: Vec<LocalizedValue>,
    /// Attributes requested by this service.
    pub requested_attributes: Vec<RequestedAttribute>,
}

impl AttributeConsumingService {
    /// Iterate over all requests with this exact `Name` in service order.
    ///
    /// Ignore `FriendlyName` and include every format. Each declaration keeps
    /// its own value constraints and `is_required` flag. A name match alone
    /// never authorizes release. Use [`Self::filter_text_attributes`] only
    /// with values you already authorized for the SP.
    ///
    /// # Examples
    ///
    /// Check whether any declaration in the selected service requires `mail`.
    ///
    /// ```
    /// use saml_rs::metadata::AttributeConsumingServiceSelection as Selection;
    ///
    /// fn requires_mail(selection: &Selection) -> Option<bool> {
    ///     match selection {
    ///         Selection::Requested(service) | Selection::Default(service) => {
    ///             Some(service.requested_by_name("mail").any(|r| r.is_required == Some(true)))
    ///         }
    ///         _ => None,
    ///     }
    /// }
    /// ```
    pub fn requested_by_name<'a, 'n>(
        &'a self,
        name: &'n str,
    ) -> impl Iterator<Item = &'a RequestedAttribute> + use<'a, 'n> {
        self.requested_attributes
            .iter()
            .filter(move |request| request.attribute.name() == name)
    }

    /// Keep the text values this service requests from those you already
    /// authorized for the recipient SP. Never pass an unfiltered user record.
    /// Use authenticated metadata and the service selected for the response.
    ///
    /// Match by exact name and effective name format (omission means
    /// unspecified). Ignore friendly names. A request without values accepts
    /// any text. Otherwise compare text exactly, ignoring XML types. Use this
    /// only where text alone identifies a value.
    ///
    /// Return `None` if any required request has no matching text value.
    /// Otherwise preserve the authorized order and labels, dropping non-text
    /// values and attributes with no matches. The result may be empty.
    pub fn filter_text_attributes(
        &self,
        authorized: impl IntoIterator<Item = Attribute>,
    ) -> Option<Attributes> {
        let mut matched = vec![false; self.requested_attributes.len()];
        let mut released = Vec::new();
        for mut attribute in authorized {
            let format = attribute.effective_name_format();
            let requests: Vec<_> = self
                .requested_attributes
                .iter()
                .enumerate()
                .filter(|(_, request)| {
                    request.attribute.name() == attribute.name()
                        && request.attribute.effective_name_format() == format
                })
                .collect();
            attribute.retain_values(|value| {
                if value.as_str().is_none() {
                    return false;
                }
                let mut keep = false;
                for &(index, request) in &requests {
                    let values = request.attribute.values();
                    if values.is_empty() || values.contains(value) {
                        matched[index] = true;
                        keep = true;
                    }
                }
                keep
            });
            if !attribute.values().is_empty() {
                released.push(attribute);
            }
        }
        self.requested_attributes
            .iter()
            .zip(matched)
            .all(|(request, found)| found || request.is_required != Some(true))
            .then(|| Attributes::new(released))
    }

    /// Create a service without an explicit default flag.
    pub fn new(index: u16, name: LocalizedValue, attribute: RequestedAttribute) -> Self {
        Self {
            index,
            is_default: None,
            service_names: vec![name],
            service_descriptions: Vec::new(),
            requested_attributes: vec![attribute],
        }
    }
}

/// An attribute requested in SP metadata (Metadata §2.4.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestedAttribute {
    /// Leave values empty to request any value. Generation supports text values only.
    /// An omitted name format means unspecified (E89).
    pub attribute: Attribute,
    /// Whether the service needs the attribute to function. The IdP decides what to release.
    pub is_required: Option<bool>,
}

impl RequestedAttribute {
    /// Request an attribute without setting `isRequired`.
    pub fn new(attribute: Attribute) -> Self {
        Self {
            attribute,
            is_required: None,
        }
    }
}

pub(super) fn write_services(
    writer: &mut MetadataWriter,
    services: &[AttributeConsumingService],
) -> Result<(), SamlError> {
    let mut indices = HashSet::new();
    let mut has_default = false;
    for service in services {
        if !indices.insert(service.index) {
            return Err(SamlError::Invalid(format!(
                "duplicate AttributeConsumingService index {}",
                service.index
            )));
        }
        if service.service_names.is_empty() || service.requested_attributes.is_empty() {
            return Err(SamlError::Invalid(
                "AttributeConsumingService requires a ServiceName and a RequestedAttribute".into(),
            ));
        }
        let index = service.index.to_string();
        let mut attrs = vec![
            ("index", index.as_str()),
            ("xmlns:saml", namespace::ASSERTION),
        ];
        if let Some(default) = service.is_default {
            if default && has_default {
                return Err(SamlError::Invalid(
                    "multiple default AttributeConsumingService elements".into(),
                ));
            }
            has_default |= default;
            attrs.push(("isDefault", bool_str(default)));
        }
        writer.start("AttributeConsumingService", &attrs);
        for (name, values) in [
            ("ServiceName", &service.service_names),
            ("ServiceDescription", &service.service_descriptions),
        ] {
            for value in values {
                if !is_language_tag(&value.lang) {
                    return Err(SamlError::Invalid(format!("invalid xml:lang on {name}")));
                }
                validate_text(&value.value)?;
                if name == "ServiceName" && value.value.trim().is_empty() {
                    return Err(SamlError::Invalid(
                        "ServiceName must contain a human-readable name".into(),
                    ));
                }
                writer.text_element_with_attrs(name, &[("xml:lang", &value.lang)], &value.value);
            }
        }
        for requested in &service.requested_attributes {
            validate_attribute(&requested.attribute)?;
            write_attribute(
                writer,
                "RequestedAttribute",
                &requested.attribute,
                requested.is_required,
            )?;
        }
        writer.end("AttributeConsumingService");
    }
    Ok(())
}
