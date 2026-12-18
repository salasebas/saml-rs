use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::dom::{Node, XmlLimits};
use crate::xml::protocol_element::{parse_saml_with_limits, SamlElement};

use super::description::{
    AdditionalMetadataLocation, ContactPerson, ContactType, LocalizedValue, Organization,
    REFEDS_NAMESPACE, SECURITY_CONTACT,
};

#[derive(Debug, Clone, Default)]
pub(super) struct DescriptionElements {
    pub(super) ui: Vec<SamlElement>,
    organizations: Vec<SamlElement>,
    contacts: Vec<SamlElement>,
    locations: Vec<SamlElement>,
}

impl DescriptionElements {
    pub(super) fn read(
        xml: &str,
        entity: Option<&Node>,
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        let Some(entity) = entity else {
            return Ok(Self::default());
        };
        if !entity.children.iter().any(|child| {
            matches!(
                child.local_name.as_str(),
                "Organization" | "ContactPerson" | "AdditionalMetadataLocation"
            )
        }) {
            return Ok(Self::default());
        }
        let document = parse_saml_with_limits(xml, limits)?;
        let path = super::role::namespaced_path(&document, entity)?;
        let element = path.last().ok_or_else(super::role::missing_entity)?;
        Ok(Self::from_entity(element))
    }

    pub(super) fn from_entity(element: &SamlElement) -> Self {
        if !element.is(namespace::METADATA, "EntityDescriptor") {
            return Self::default();
        }
        let mut description = Self::from_descriptor(element);
        description.locations = element
            .children
            .iter()
            .filter(|child| child.is(namespace::METADATA, "AdditionalMetadataLocation"))
            .cloned()
            .collect();
        description
    }

    pub(super) fn from_descriptor(element: &SamlElement) -> Self {
        let mut description = Self::default();
        for child in &element.children {
            if child.is(namespace::METADATA, "Extensions")
                && !element.is(namespace::METADATA, "EntityDescriptor")
            {
                description.ui.extend(
                    child
                        .children
                        .iter()
                        .filter(|e| {
                            e.is(super::ui::NS, "UIInfo") || e.is(super::ui::NS, "DiscoHints")
                        })
                        .cloned(),
                );
            } else if child.is(namespace::METADATA, "Organization") {
                description.organizations.push(child.clone());
            } else if child.is(namespace::METADATA, "ContactPerson") {
                description.contacts.push(child.clone());
            }
        }
        description
    }

    pub(super) fn role_description(&self) -> Result<super::RoleDescription, SamlError> {
        Ok(super::RoleDescription {
            organization: self.organization("role")?,
            contacts: self.contacts()?,
        })
    }

    pub(super) fn organization(&self, scope: &str) -> Result<Option<Organization>, SamlError> {
        let element = match self.organizations.as_slice() {
            [] => return Ok(None),
            [element] => element,
            _ => {
                return Err(SamlError::Invalid(format!(
                    "multiple {scope}-level Organizations"
                )))
            }
        };
        Ok(Some(Organization {
            names: localized(element, "OrganizationName")?,
            display_names: localized(element, "OrganizationDisplayName")?,
            urls: localized(element, "OrganizationURL")?,
        }))
    }

    pub(super) fn contacts(&self) -> Result<Vec<ContactPerson>, SamlError> {
        self.contacts
            .iter()
            .map(|element| {
                let contact_type = match element.attr("contactType") {
                    Some("technical") => ContactType::Technical,
                    Some("support") => ContactType::Support,
                    Some("administrative") => ContactType::Administrative,
                    Some("billing") => ContactType::Billing,
                    Some("other")
                        if element.attr_ns(REFEDS_NAMESPACE, "contactType")
                            == Some(SECURITY_CONTACT) =>
                    {
                        ContactType::Security
                    }
                    Some("other") => ContactType::Other,
                    _ => {
                        return Err(SamlError::Invalid(
                            "missing or unknown ContactPerson contactType".into(),
                        ))
                    }
                };
                Ok(ContactPerson {
                    contact_type,
                    company: children(element, "Company")
                        .next()
                        .map(|child| child.text.to_string()),
                    given_name: children(element, "GivenName")
                        .next()
                        .map(|child| child.text.to_string()),
                    surname: children(element, "SurName")
                        .next()
                        .map(|child| child.text.to_string()),
                    email_addresses: children(element, "EmailAddress")
                        .map(|child| child.text.to_string())
                        .collect(),
                    telephone_numbers: children(element, "TelephoneNumber")
                        .map(|child| child.text.to_string())
                        .collect(),
                })
            })
            .collect()
    }
}

impl super::Metadata {
    /// Read the entity-level organization without changing the imported XML.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for multiple organizations or a localized
    /// value without `xml:lang`. Import itself does not reject these descriptions.
    pub fn organization(&self) -> Result<Option<Organization>, SamlError> {
        self.description.organization("entity")
    }

    /// Read entity-level contacts in document order without changing the XML.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing or unknown `contactType`.
    /// Import itself does not reject these descriptions.
    pub fn contacts(&self) -> Result<Vec<ContactPerson>, SamlError> {
        self.description.contacts()
    }

    /// Read additional metadata locations in document order without fetching them.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing namespace, a child element,
    /// or a namespace or location that is not an absolute URI reference.
    pub fn additional_metadata_locations(
        &self,
    ) -> Result<Vec<AdditionalMetadataLocation>, SamlError> {
        self.description
            .locations
            .iter()
            .map(|element| {
                let namespace = element.attr("namespace").ok_or_else(|| {
                    SamlError::Invalid("AdditionalMetadataLocation is missing namespace".into())
                })?;
                if !element.children.is_empty() {
                    return Err(SamlError::Invalid(
                        "AdditionalMetadataLocation must contain only text".into(),
                    ));
                }
                let location = AdditionalMetadataLocation::new(
                    collapse_whitespace(namespace),
                    collapse_whitespace(&element.text),
                );
                location.validate()?;
                Ok(location)
            })
            .collect()
    }
}

pub(super) fn localized(
    element: &SamlElement,
    name: &str,
) -> Result<Vec<LocalizedValue>, SamlError> {
    children(element, name)
        .map(|child| {
            let lang = child
                .attr_ns("http://www.w3.org/XML/1998/namespace", "lang")
                .ok_or_else(|| SamlError::Invalid(format!("{name} is missing xml:lang")))?;
            Ok(LocalizedValue::new(lang, child.text.as_str()))
        })
        .collect::<Result<Vec<_>, SamlError>>()
}

pub(super) fn children<'a>(
    element: &'a SamlElement,
    name: &'a str,
) -> impl Iterator<Item = &'a SamlElement> + Clone {
    element
        .children
        .iter()
        .filter(move |child| child.is(namespace::METADATA, name))
}
