use crate::constants::entity_attribute::{
    ASSURANCE_CERTIFICATION, ENTITY_CATEGORY, ENTITY_CATEGORY_SUPPORT, SUBJECT_ID_REQUIREMENT,
};
use crate::constants::namespace;
use crate::error::SamlError;
use crate::model::{
    attribute_values, Attribute, AttributeNameFormat, AttributeValue, Attributes, StructuredValues,
};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::is_xml_char;
use crate::xml::protocol_element::SamlElement;

use super::write::MetadataWriter;

pub(super) const NAMESPACE: &str = "urn:oasis:names:tc:SAML:metadata:attribute";

/// The `saml:Attribute`s that metadata binds to an entity.
///
/// They come from the `mdattr:EntityAttributes` in the `Extensions` of the
/// entity's `EntityDescriptor` and of every enclosing `EntitiesDescriptor`, in
/// document order: the outermost group first and the entity last. A
/// `saml:Assertion` inside `mdattr:EntityAttributes` is not read.
///
/// Each `saml:AttributeValue` is read as one [`AttributeValue`], as for the
/// attributes of an assertion: text, a null value, a `NameID`, or another
/// structured value.
///
/// # Examples
///
/// ```
/// use saml_rs::constants::entity_attribute::ENTITY_CATEGORY;
/// use saml_rs::metadata::SpMetadata;
/// use saml_rs::SubjectIdRequirement;
///
/// # fn main() -> Result<(), saml_rs::SamlError> {
/// let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
///     xmlns:mdattr="urn:oasis:names:tc:SAML:metadata:attribute"
///     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
///     entityID="https://sp.example.com/metadata">
///   <Extensions>
///     <mdattr:EntityAttributes>
///       <saml:Attribute Name="http://macedir.org/entity-category" FriendlyName="Category"
///           NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
///         <saml:AttributeValue>http://refeds.org/category/research-and-scholarship</saml:AttributeValue>
///       </saml:Attribute>
///       <saml:Attribute Name="urn:oasis:names:tc:SAML:profiles:subject-id:req"
///           NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
///         <saml:AttributeValue>pairwise-id</saml:AttributeValue>
///       </saml:Attribute>
///     </mdattr:EntityAttributes>
///   </Extensions>
///   <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
///     <AssertionConsumerService index="0"
///         Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
///         Location="https://sp.example.com/acs"/>
///   </SPSSODescriptor>
/// </EntityDescriptor>"#;
///
/// let attributes = SpMetadata::from_xml(xml)?.as_metadata().entity_attributes()?;
/// let first = attributes.by_name(ENTITY_CATEGORY).next();
/// assert_eq!(first.and_then(|a| a.friendly_name()), Some("Category"));
/// assert_eq!(attributes.by_friendly_name("Category").next(), first);
///
/// assert!(attributes
///     .entity_categories()
///     .contains(&"http://refeds.org/category/research-and-scholarship"));
/// assert_eq!(
///     attributes.subject_id_requirement()?,
///     Some(SubjectIdRequirement::PairwiseId)
/// );
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityAttributes(Attributes);

impl EntityAttributes {
    /// Borrow the attributes as a slice.
    pub fn as_slice(&self) -> &[Attribute] {
        self.0.as_slice()
    }

    /// Iterate over the attributes in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Attribute> {
        self.0.iter()
    }

    /// Borrow every attribute with this exact `Name` across all formats.
    ///
    /// Matches include duplicates, from the outermost group to the entity.
    /// For policy decisions, check [`Attribute::name_format`] and use metadata
    /// from a source you trust to vouch for the attribute.
    pub fn by_name<'a, 'n>(
        &'a self,
        name: &'n str,
    ) -> impl Iterator<Item = &'a Attribute> + use<'a, 'n> {
        self.0.by_name(name)
    }

    /// Borrow every attribute with this exact `FriendlyName` in document order.
    ///
    /// Attributes without a label never match. Use labels only for display.
    /// Identify an attribute by its [`Name`](Self::by_name) and [`Attribute::name_format`].
    pub fn by_friendly_name<'a, 'n>(
        &'a self,
        friendly_name: &'n str,
    ) -> impl Iterator<Item = &'a Attribute> + use<'a, 'n> {
        self.0.by_friendly_name(friendly_name)
    }

    /// Text values of every `http://macedir.org/entity-category` attribute,
    /// in order: the categories the entity belongs to.
    ///
    /// Like [`Self::subject_id_requirement`], this reads an attribute with the
    /// URI `NameFormat`, the unspecified one, or none. Values compare as exact
    /// strings. A value that is not [`AttributeValue::Text`] names no
    /// category and is left out, here and in the other value lists.
    ///
    /// A category is a claim in the metadata, and the values are returned
    /// under every [`crate::MetadataTrustPolicy`]. Act on a category, for
    /// example to release attributes, only when the metadata comes from a
    /// party you trust to vouch for the category, such as your federation
    /// (RFC 8409 §6). Import it under that party's signature, or authenticate
    /// it through another channel before you import it with
    /// [`crate::MetadataTrustPolicy::Unverified`]. Metadata that the entity
    /// signs or sends itself carries a self-asserted category.
    pub fn entity_categories(&self) -> Vec<&str> {
        self.values(ENTITY_CATEGORY)
    }

    /// Text values of every `http://macedir.org/entity-category-support`
    /// attribute, in order: the categories whose peers the entity supports.
    pub fn entity_category_support(&self) -> Vec<&str> {
        self.values(ENTITY_CATEGORY_SUPPORT)
    }

    /// Text values of every
    /// `urn:oasis:names:tc:SAML:attribute:assurance-certification` attribute,
    /// in order: the assurance frameworks the entity is certified under.
    pub fn assurance_certifications(&self) -> Vec<&str> {
        self.values(ASSURANCE_CERTIFICATION)
    }

    /// The subject identifier the entity requires, read from its
    /// `urn:oasis:names:tc:SAML:profiles:subject-id:req` attributes.
    ///
    /// `None` when the entity publishes none.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when one of those attributes does not
    /// have exactly one value, a value is not the text of one of the four the
    /// profile defines, or two attributes require different identifiers.
    pub fn subject_id_requirement(&self) -> Result<Option<SubjectIdRequirement>, SamlError> {
        subject_id_requirement(self.as_slice())
    }

    fn values(&self, name: &'static str) -> Vec<&str> {
        named(self.as_slice(), name)
            .flat_map(Attribute::values)
            .filter_map(AttributeValue::as_str)
            .collect()
    }
}

fn named<'a>(
    attributes: &'a [Attribute],
    name: &'static str,
) -> impl Iterator<Item = &'a Attribute> {
    attributes
        .iter()
        .filter(move |attribute| attribute.matches_uri_name(name))
}

fn subject_id_requirement(
    attributes: &[Attribute],
) -> Result<Option<SubjectIdRequirement>, SamlError> {
    let mut requirement = None;
    for attribute in named(attributes, SUBJECT_ID_REQUIREMENT) {
        let [value] = attribute.values() else {
            return Err(SamlError::Invalid(format!(
                "{SUBJECT_ID_REQUIREMENT} must have exactly one value"
            )));
        };
        let value = value.as_str().ok_or_else(|| {
            SamlError::Invalid(format!("{SUBJECT_ID_REQUIREMENT} value is not text"))
        })?;
        let value = SubjectIdRequirement::from_value(value)?;
        if requirement.is_some_and(|required| required != value) {
            return Err(SamlError::Invalid(format!(
                "{SUBJECT_ID_REQUIREMENT} requires different subject identifiers"
            )));
        }
        requirement = Some(value);
    }
    Ok(requirement)
}

impl IntoIterator for EntityAttributes {
    type Item = Attribute;
    type IntoIter = std::vec::IntoIter<Attribute>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a EntityAttributes {
    type Item = &'a Attribute;
    type IntoIter = std::slice::Iter<'a, Attribute>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Subject identifier that a relying party requires: the value of its
/// `urn:oasis:names:tc:SAML:profiles:subject-id:req` entity attribute.
///
/// Convert one into the [`Attribute`] that publishes it with [`From`].
///
/// # Examples
///
/// ```
/// use saml_rs::{Attribute, AttributeNameFormat, SubjectIdRequirement};
///
/// let attribute = Attribute::from(SubjectIdRequirement::PairwiseId);
/// assert_eq!(attribute.name(), "urn:oasis:names:tc:SAML:profiles:subject-id:req");
/// assert_eq!(attribute.name_format(), Some(&AttributeNameFormat::Uri));
/// assert_eq!(attribute.values()[0].as_str(), Some("pairwise-id"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the subject identifier profile allows only these four subject-id:req values"
)]
pub enum SubjectIdRequirement {
    /// `subject-id`: the `subject-id` attribute.
    SubjectId,
    /// `pairwise-id`: the `pairwise-id` attribute.
    PairwiseId,
    /// `none`: no subject identifier.
    None,
    /// `any`: at least one of `subject-id` and `pairwise-id`.
    Any,
}

impl SubjectIdRequirement {
    /// The attribute value: `subject-id`, `pairwise-id`, `none`, or `any`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SubjectId => "subject-id",
            Self::PairwiseId => "pairwise-id",
            Self::None => "none",
            Self::Any => "any",
        }
    }

    fn from_value(value: &str) -> Result<Self, SamlError> {
        [Self::SubjectId, Self::PairwiseId, Self::None, Self::Any]
            .into_iter()
            .find(|requirement| requirement.as_str() == value)
            .ok_or_else(|| {
                SamlError::Invalid(format!(
                    "{SUBJECT_ID_REQUIREMENT} has unknown value `{value}`"
                ))
            })
    }
}

impl From<SubjectIdRequirement> for Attribute {
    fn from(requirement: SubjectIdRequirement) -> Self {
        Attribute::new(
            SUBJECT_ID_REQUIREMENT,
            [AttributeValue::new(requirement.as_str())],
        )
        .with_name_format(AttributeNameFormat::Uri)
    }
}

pub(super) fn entity_attributes(
    bound: &[SamlElement],
    xml: &super::read::MetadataXml,
) -> Result<EntityAttributes, SamlError> {
    let elements = bound
        .iter()
        .filter(|extension| extension.is(NAMESPACE, "EntityAttributes"))
        .flat_map(|entity_attributes| &entity_attributes.children)
        .filter(|attribute| attribute.is(namespace::ASSERTION, "Attribute"));
    read_attributes(elements, xml)
        .map(Attributes::new)
        .map(EntityAttributes)
}

pub(super) fn read_attributes<'a>(
    elements: impl Iterator<Item = &'a SamlElement> + Clone,
    xml: &super::read::MetadataXml,
) -> Result<Vec<Attribute>, SamlError> {
    let mut structured = StructuredValues::read(
        &xml.document,
        xml.index.as_deref(),
        elements.clone().flat_map(attribute_values),
    )?;
    elements
        .map(|element| read_attribute(element, &mut structured))
        .collect()
}

pub(super) fn read_attribute(
    element: &SamlElement,
    structured: &mut StructuredValues,
) -> Result<Attribute, SamlError> {
    let name = element
        .attr("Name")
        .ok_or_else(|| SamlError::Invalid(format!("{} is missing Name", element.local_name)))?;
    let name_format = element.attr("NameFormat").map(collapse_whitespace);
    let mut attribute =
        Attribute::received(name, name_format.as_deref(), element.attr("FriendlyName"));
    attribute.read_values(element, structured)?;
    Ok(attribute)
}

pub(super) fn validate_entity_attributes(attributes: &[Attribute]) -> Result<(), SamlError> {
    for attribute in attributes {
        validate_attribute(attribute)?;
    }
    if named(attributes, SUBJECT_ID_REQUIREMENT)
        .any(|attribute| attribute.name_format() != Some(&AttributeNameFormat::Uri))
    {
        return Err(SamlError::Invalid(format!(
            "{SUBJECT_ID_REQUIREMENT} must have the uri NameFormat"
        )));
    }
    subject_id_requirement(attributes)?;
    Ok(())
}

pub(super) fn write_entity_attributes(
    writer: &mut MetadataWriter,
    attributes: &[Attribute],
) -> Result<(), SamlError> {
    if attributes.is_empty() {
        return Ok(());
    }
    writer.start(
        "mdattr:EntityAttributes",
        &[
            ("xmlns:mdattr", NAMESPACE),
            ("xmlns:saml", namespace::ASSERTION),
        ],
    );
    for attribute in attributes {
        write_attribute(writer, "saml:Attribute", attribute, None)?;
    }
    writer.end("mdattr:EntityAttributes");
    Ok(())
}

pub(super) fn validate_attribute(attribute: &Attribute) -> Result<(), SamlError> {
    attribute.check_writable(false)?;
    let text = attribute
        .text_values()?
        .into_iter()
        .chain([attribute.name()])
        .chain(attribute.friendly_name());
    if !text.flat_map(str::chars).all(is_xml_char) {
        return Err(SamlError::Invalid(format!(
            "metadata attribute `{}` contains a character XML cannot represent",
            attribute.name()
        )));
    }
    Ok(())
}

pub(super) fn write_attribute(
    writer: &mut MetadataWriter,
    element: &str,
    attribute: &Attribute,
    required: Option<bool>,
) -> Result<(), SamlError> {
    let mut attrs = vec![("Name", attribute.name())];
    if let Some(name_format) = attribute.name_format() {
        attrs.push(("NameFormat", name_format.as_uri()));
    }
    if let Some(friendly_name) = attribute.friendly_name() {
        attrs.push(("FriendlyName", friendly_name));
    }
    attribute.write_ldap_encoding("saml", &mut attrs);
    if let Some(required) = required {
        attrs.push(("isRequired", super::generate::bool_str(required)));
    }
    if attribute.values().is_empty() {
        writer.empty(element, &attrs);
        return Ok(());
    }
    writer.start(element, &attrs);
    for value in attribute.text_values()? {
        if let Some(datatype) = attribute.ldap_type() {
            writer.text_element_with_attrs(
                "saml:AttributeValue",
                &[
                    ("xmlns:xs", "http://www.w3.org/2001/XMLSchema"),
                    ("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance"),
                    ("xsi:type", datatype),
                ],
                value,
            );
        } else {
            writer.text_element("saml:AttributeValue", value);
        }
    }
    writer.end(element);
    Ok(())
}
