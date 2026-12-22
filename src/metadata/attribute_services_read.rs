use std::collections::HashSet;

use super::description_read::{children, localized};
use super::entity_attributes::read_attribute;
use super::{AttributeConsumingService, RequestedAttribute};
use crate::model::{attribute_values, StructuredValues};
use crate::xml::protocol_element::SamlElement;
use crate::xml::{xs_boolean, xs_unsigned_short};
use crate::SamlError;

/// How a received request identifies a service in the response recipient's
/// SP role. See [`crate::IdentityProvider::attribute_consuming_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeConsumingServiceSelection {
    /// The role publishes the requested index, even if it is also the default.
    Requested(AttributeConsumingService),
    /// The request omitted the index. Metadata §2.4.4 (E87) selects this service.
    Default(AttributeConsumingService),
    /// The request omitted the index and the role publishes no services.
    Unspecified,
    /// The role has no matching index. The application may use the fallback
    /// or consult another trusted mapping (Core §3.4.1).
    #[non_exhaustive]
    UnknownIndex {
        /// Index supplied by the requester.
        index: u16,
        /// The role's default, if it publishes any services.
        default: Option<AttributeConsumingService>,
    },
}

pub(super) fn select(
    services: &[SamlElement],
    xml: &super::read::MetadataXml,
    requested: Option<u16>,
) -> Result<AttributeConsumingServiceSelection, SamlError> {
    use AttributeConsumingServiceSelection as Selection;
    let mut indices = HashSet::new();
    let mut exact = None;
    let mut default = None;
    for element in services {
        let index = element
            .attr("index")
            .and_then(xs_unsigned_short)
            .ok_or_else(|| {
                SamlError::Invalid(
                    "AttributeConsumingService requires an unsignedShort index".into(),
                )
            })?;
        if !indices.insert(index) {
            return Err(SamlError::Invalid(format!(
                "duplicate AttributeConsumingService index {index}"
            )));
        }
        let is_default = flag(element, "isDefault")?;
        let candidate = (element, index, is_default);
        if requested == Some(index) {
            exact = Some(candidate);
        }
        if default.is_none_or(|(_, _, previous)| priority(is_default) > priority(previous)) {
            default = Some(candidate);
        }
    }
    let read = |(element, index, is_default)| read_service(element, index, is_default, xml);
    if let Some(service) = exact {
        return read(service).map(Selection::Requested);
    }
    let default = default.map(read).transpose()?;
    Ok(match (requested, default) {
        (Some(index), default) => Selection::UnknownIndex { index, default },
        (None, Some(service)) => Selection::Default(service),
        (None, None) => Selection::Unspecified,
    })
}

fn priority(flag: Option<bool>) -> u8 {
    match flag {
        Some(true) => 2,
        None => 1,
        Some(false) => 0,
    }
}

fn flag(element: &SamlElement, name: &str) -> Result<Option<bool>, SamlError> {
    element
        .attr(name)
        .map(|value| {
            xs_boolean(Some(value)).ok_or_else(|| {
                SamlError::Invalid(format!(
                    "{} {name} must be an xs:boolean",
                    element.local_name
                ))
            })
        })
        .transpose()
}

fn read_service(
    element: &SamlElement,
    index: u16,
    is_default: Option<bool>,
    xml: &super::read::MetadataXml,
) -> Result<AttributeConsumingService, SamlError> {
    let service_names = localized(element, "ServiceName")?;
    let attributes = children(element, "RequestedAttribute");
    let mut structured = StructuredValues::read(
        &xml.document,
        xml.index.as_deref(),
        attributes.clone().flat_map(attribute_values),
    )?;
    let requested_attributes = attributes
        .map(|child| {
            Ok(RequestedAttribute {
                attribute: read_attribute(child, &mut structured)?,
                is_required: flag(child, "isRequired")?,
            })
        })
        .collect::<Result<Vec<_>, SamlError>>()?;
    if service_names.is_empty() || requested_attributes.is_empty() {
        return Err(SamlError::Invalid(
            "AttributeConsumingService requires a ServiceName and a RequestedAttribute".into(),
        ));
    }
    Ok(AttributeConsumingService {
        index,
        is_default,
        service_names,
        service_descriptions: localized(element, "ServiceDescription")?,
        requested_attributes,
    })
}
