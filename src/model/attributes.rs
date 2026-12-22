mod ldap;

use ldap::Encoding;
use std::collections::HashMap;
use std::sync::Arc;

use super::attribute_value::{attribute_values, AttributeValue, StructuredValues};
use crate::config::NameIdFormat;
use crate::constants::{attribute_name_format, namespace};
use crate::error::SamlError;
use crate::model::{validate_issued_name_id, validate_name_id_format};
use crate::xml::any_uri::{
    collapse_whitespace, is_absolute_uri_reference, is_absolute_uri_reference_ascii,
};
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::name::{is_name, ExpandedName};
use crate::xml::protocol_element::SamlElement;

/// Classification of a SAML attribute name: the `NameFormat` of an
/// `<Attribute>`.
///
/// SAML treats the name of an `<Attribute>` without `NameFormat` as
/// [`Self::Unspecified`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AttributeNameFormat {
    /// Unspecified format. The name's interpretation is left to the deployment.
    Unspecified,
    /// URI reference format. The name is a URI reference.
    Uri,
    /// Basic format. The name is an XML name.
    Basic,
    /// Deployment-specific attribute name format URI.
    Custom(String),
}

impl AttributeNameFormat {
    /// Create a text attribute with this explicit `NameFormat`.
    ///
    /// Reuse the format for several attributes. Use [`Attribute::text`] to omit
    /// `NameFormat`, even when the effective format is [`Self::Unspecified`].
    ///
    /// ```
    /// use saml_rs::{AttributeNameFormat, Attributes};
    ///
    /// let basic = AttributeNameFormat::Basic;
    /// let attributes = Attributes::new([
    ///     basic.text("mail", ["alice@example.com"]),
    ///     basic.text("role", ["reader", "editor"]),
    /// ]);
    /// ```
    pub fn text(
        &self,
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Attribute {
        Attribute::text(name, values).with_name_format(self.clone())
    }

    /// Return the SAML attribute name format URI.
    pub fn as_uri(&self) -> &str {
        match self {
            Self::Unspecified => attribute_name_format::UNSPECIFIED,
            Self::Uri => attribute_name_format::URI,
            Self::Basic => attribute_name_format::BASIC,
            Self::Custom(uri) => uri.as_str(),
        }
    }

    pub(crate) fn from_uri(uri: &str) -> Self {
        match uri {
            attribute_name_format::UNSPECIFIED => Self::Unspecified,
            attribute_name_format::URI => Self::Uri,
            attribute_name_format::BASIC => Self::Basic,
            _ => Self::Custom(uri.to_string()),
        }
    }
}

const INET_ORG_PERSON: &[(&str, &str)] = &[
    ("cn", "urn:oid:2.5.4.3"),
    ("departmentNumber", "urn:oid:2.16.840.1.113730.3.1.2"),
    ("displayName", "urn:oid:2.16.840.1.113730.3.1.241"),
    ("employeeNumber", "urn:oid:2.16.840.1.113730.3.1.3"),
    ("employeeType", "urn:oid:2.16.840.1.113730.3.1.4"),
    ("givenName", "urn:oid:2.5.4.42"),
    ("homePhone", "urn:oid:0.9.2342.19200300.100.1.20"),
    ("homePostalAddress", "urn:oid:0.9.2342.19200300.100.1.39"),
    ("initials", "urn:oid:2.5.4.43"),
    ("l", "urn:oid:2.5.4.7"),
    ("mail", "urn:oid:0.9.2342.19200300.100.1.3"),
    ("mobile", "urn:oid:0.9.2342.19200300.100.1.41"),
    ("o", "urn:oid:2.5.4.10"),
    ("ou", "urn:oid:2.5.4.11"),
    ("pager", "urn:oid:0.9.2342.19200300.100.1.42"),
    ("postalAddress", "urn:oid:2.5.4.16"),
    ("postalCode", "urn:oid:2.5.4.17"),
    ("postOfficeBox", "urn:mace:dir:attribute-def:postOfficeBox"),
    ("preferredLanguage", "urn:oid:2.16.840.1.113730.3.1.39"),
    ("sn", "urn:oid:2.5.4.4"),
    ("st", "urn:oid:2.5.4.8"),
    ("street", "urn:oid:2.5.4.9"),
    ("telephoneNumber", "urn:oid:2.5.4.20"),
    ("title", "urn:oid:2.5.4.12"),
    ("uid", "urn:oid:0.9.2342.19200300.100.1.1"),
];

/// A SAML `<Attribute>`: a name, an optional `NameFormat`, an optional
/// `FriendlyName`, and its values.
///
/// # Examples
///
/// ```
/// use saml_rs::AttributeNameFormat;
///
/// let mail = AttributeNameFormat::Uri
///     .text("urn:oid:0.9.2342.19200300.100.1.3", ["alice@example.com"])
///     .with_friendly_name("mail");
///
/// assert_eq!(mail.name_format(), Some(&AttributeNameFormat::Uri));
/// assert_eq!(mail.friendly_name(), Some("mail"));
/// assert_eq!(mail.values().len(), 1);
/// ```
#[derive(Clone)]
pub struct Attribute {
    name: String,
    name_format: Option<AttributeNameFormat>,
    friendly_name: Option<String>,
    values: Vec<AttributeValue>,
    encoding: Option<Encoding>,
    declared_types: Vec<Option<Arc<ExpandedName>>>,
}

impl std::fmt::Debug for Attribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attribute")
            .field("name", &self.name)
            .field("name_format", &self.name_format)
            .field("friendly_name", &self.friendly_name)
            .field("values", &self.values)
            .finish()
    }
}

impl Eq for Attribute {}

impl PartialEq for Attribute {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.name_format == other.name_format
            && self.friendly_name == other.friendly_name
            && self.values == other.values
    }
}

impl Attribute {
    /// Create an attribute without `NameFormat`, in which case SAML treats
    /// its name as [`AttributeNameFormat::Unspecified`].
    ///
    /// The values are kept in order. An attribute without values writes no
    /// `AttributeValue`. The identity provider writes [`AttributeValue::Text`]
    /// and [`AttributeValue::NameId`] values. To write [`AttributeValue::Null`],
    /// call [`crate::SsoAssertion::allow_null_attribute_values`]. The metadata generators
    /// write only [`AttributeValue::Text`] values.
    pub fn new(name: impl Into<String>, values: impl IntoIterator<Item = AttributeValue>) -> Self {
        Self {
            name: name.into(),
            name_format: None,
            friendly_name: None,
            values: values.into_iter().collect(),
            encoding: None,
            declared_types: Vec::new(),
        }
    }

    /// Create an attribute without `NameFormat` from text values in iteration order.
    ///
    /// Each string becomes one [`AttributeValue::Text`], including an empty string.
    /// Use [`AttributeNameFormat::text`] to set an explicit format.
    /// Use [`Self::new`] for mixed values or an attribute without values.
    pub fn text(
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::new(name, values.into_iter().map(AttributeValue::new))
    }

    /// Create an attribute with the SAML 2 name and URI format from
    /// Shibboleth IdP 5.3.0's `inetOrgPerson.xml` rules.
    ///
    /// Local names are case-sensitive. Unknown names return `None`.
    /// Each call creates a separate attribute. Pass all values for a name
    /// together to preserve their order. The mapping sets no `FriendlyName`
    /// and performs no LDAP value conversion.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Attribute, AttributeValue};
    ///
    /// let mail = Attribute::from_inet_org_person("mail", [
    ///     AttributeValue::new("alice@example.org"),
    ///     AttributeValue::new("alice@example.net"),
    /// ]).ok_or("unknown local name")?;
    /// assert_eq!(mail.name(), "urn:oid:0.9.2342.19200300.100.1.3");
    /// assert_eq!(mail.inet_org_person_name(), Some("mail"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_inet_org_person(
        local_name: &str,
        values: impl IntoIterator<Item = AttributeValue>,
    ) -> Option<Self> {
        let &(_, name) = INET_ORG_PERSON
            .iter()
            .find(|&&(local, _)| local == local_name)?;
        Some(Self::new(name, values).with_name_format(AttributeNameFormat::Uri))
    }

    /// Map a local name as in [`Self::from_inet_org_person`] and keep text values in order.
    ///
    /// The lookup is case-sensitive and returns `None` for unknown names.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::Attribute;
    ///
    /// let addresses = ["alice@example.org", "alice@example.net"];
    /// let mail = Attribute::from_inet_org_person_text("mail", addresses)
    ///     .ok_or("unknown local name")?;
    /// assert_eq!(mail.inet_org_person_name(), Some("mail"));
    /// assert!(Attribute::from_inet_org_person_text("Mail", addresses).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_inet_org_person_text(
        local_name: &str,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Option<Self> {
        Self::from_inet_org_person(local_name, values.into_iter().map(AttributeValue::new))
    }

    /// Return the local name for a pair issued by [`Self::from_inet_org_person`].
    ///
    /// Unknown names and formats other than [`AttributeNameFormat::Uri`]
    /// return `None`, even when `FriendlyName` matches a local name.
    /// The original attribute retains its name, format and values.
    pub fn inet_org_person_name(&self) -> Option<&'static str> {
        if self.name_format() != Some(&AttributeNameFormat::Uri) {
            return None;
        }
        INET_ORG_PERSON
            .iter()
            .find_map(|&(local, name)| (name == self.name()).then_some(local))
    }

    /// Replace the `NameFormat`.
    ///
    /// [`AttributeNameFormat::Custom`] with the URI of another variant, after
    /// XML Schema whitespace collapse, is stored as that variant. [`crate::SsoAssertion::attributes`] rejects an
    /// [`AttributeNameFormat::Basic`] attribute whose name is not an XML name,
    /// an [`AttributeNameFormat::Uri`] attribute whose name is not an absolute
    /// URI reference, and a `NameFormat` that is not an absolute URI
    /// reference.
    pub fn with_name_format(mut self, name_format: AttributeNameFormat) -> Self {
        self.name_format = Some(match name_format {
            AttributeNameFormat::Custom(uri) => {
                match AttributeNameFormat::from_uri(&collapse_whitespace(&uri)) {
                    AttributeNameFormat::Custom(_) => AttributeNameFormat::Custom(uri),
                    known @ (AttributeNameFormat::Unspecified
                    | AttributeNameFormat::Uri
                    | AttributeNameFormat::Basic) => known,
                }
            }
            AttributeNameFormat::Unspecified
            | AttributeNameFormat::Uri
            | AttributeNameFormat::Basic => name_format,
        });
        self
    }

    /// Replace the `FriendlyName`, a human-readable form of the name such as
    /// `mail` for an OID name.
    ///
    /// A friendly name labels the attribute and does not identify it.
    /// [`Attributes::by_friendly_name`] finds attributes by their label.
    /// [`crate::SsoAssertion::attributes`] rejects one with no
    /// non-whitespace character.
    pub fn with_friendly_name(mut self, friendly_name: impl Into<String>) -> Self {
        self.friendly_name = Some(friendly_name.into());
        self
    }

    pub(crate) fn received(
        name: &str,
        name_format: Option<&str>,
        friendly_name: Option<&str>,
    ) -> Self {
        Self {
            name: name.to_string(),
            name_format: name_format.map(AttributeNameFormat::from_uri),
            friendly_name: friendly_name.map(str::to_string),
            values: Vec::new(),
            encoding: None,
            declared_types: Vec::new(),
        }
    }

    pub(crate) fn read_values(
        &mut self,
        element: &SamlElement,
        structured: &mut StructuredValues,
    ) -> Result<(), SamlError> {
        self.encoding = Some(Encoding::read(self.encoding, element));
        let count = attribute_values(element).count();
        self.values.reserve(count);
        self.declared_types.reserve(count);
        for child in attribute_values(element) {
            let value = AttributeValue::received(child, structured)?;
            self.declared_types
                .push(value.as_str().and(child.xsi_type.clone()));
            self.values.push(value);
        }
        Ok(())
    }

    /// Attribute name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `NameFormat`, when the attribute carries one.
    ///
    /// `None` means the `<Attribute>` has no `NameFormat`. SAML treats that
    /// name as [`AttributeNameFormat::Unspecified`].
    /// [`AttributeNameFormat::as_uri`] gives the URI.
    pub fn name_format(&self) -> Option<&AttributeNameFormat> {
        self.name_format.as_ref()
    }

    /// `FriendlyName`, when the attribute carries one.
    pub fn friendly_name(&self) -> Option<&str> {
        self.friendly_name.as_deref()
    }

    /// Attribute values, in order.
    pub fn values(&self) -> &[AttributeValue] {
        &self.values
    }

    /// Return the namespace URI and local name of the received `xsi:type`
    /// for the text value at the zero-based index in [`Self::values`].
    /// A name without a namespace has a `None` URI. Unknown types keep their names.
    /// Missing, malformed or unbound names, non-text values, locally created
    /// attributes and out-of-range indices return `None`.
    ///
    /// This is a decoding hint. Exclusive canonicalization can leave a prefix
    /// used only in a value outside the signature. Never authorize by this
    /// hint. Check the issuer, attribute name and format against local policy.
    /// Equality and writers ignore the hint. No schema validation takes place.
    pub fn declared_type(&self, index: usize) -> Option<(Option<&str>, &str)> {
        let name = self.declared_types.get(index)?.as_ref()?;
        Some((name.namespace.as_deref(), &name.local))
    }

    /// Pair each value with its optional [declared type](Self::declared_type) in order.
    ///
    /// Filter the pairs together to keep each hint with its original value.
    /// Use the hint only for decoding. Never base authorization on it.
    pub fn values_with_types(
        &self,
    ) -> impl Iterator<Item = (&AttributeValue, Option<(Option<&str>, &str)>)> {
        self.values
            .iter()
            .enumerate()
            .map(|(index, value)| (value, self.declared_type(index)))
    }

    pub(crate) fn effective_name_format(&self) -> String {
        collapse_whitespace(self.name_format().map_or(
            attribute_name_format::UNSPECIFIED,
            AttributeNameFormat::as_uri,
        ))
    }

    pub(crate) fn retain_values(&mut self, mut keep: impl FnMut(&AttributeValue) -> bool) {
        let mut types = std::mem::take(&mut self.declared_types).into_iter();
        self.values.retain(|value| {
            let declared = types.next();
            let retained = keep(value);
            if let Some(name) = declared.filter(|_| retained) {
                self.declared_types.push(name);
            }
            retained
        });
    }

    pub(crate) fn matches_uri_name(&self, name: &str) -> bool {
        self.name == name
            && matches!(
                self.name_format,
                None | Some(AttributeNameFormat::Uri | AttributeNameFormat::Unspecified)
            )
    }

    pub(crate) fn check_writable(
        &self,
        allow_null_attribute_values: bool,
    ) -> Result<(), SamlError> {
        if self.ldap_type().is_some() {
            self.check_ldap_name()?;
        }
        let text = [Some(self.name()), self.friendly_name()]
            .into_iter()
            .flatten()
            .chain(self.values.iter().filter_map(AttributeValue::as_str));
        if !text.flat_map(str::chars).all(crate::xml::is_xml_char) {
            return Err(SamlError::Invalid(format!(
                "attribute {:?} contains a character forbidden by XML 1.0",
                self.name
            )));
        }
        if is_blank(&self.name) {
            return Err(SamlError::Invalid(
                "attribute Name must contain a non-whitespace character".into(),
            ));
        }
        if self.friendly_name.as_deref().is_some_and(is_blank) {
            return Err(SamlError::Invalid(format!(
                "attribute `{}` FriendlyName must contain a non-whitespace character",
                self.name
            )));
        }
        for value in &self.values {
            match value {
                AttributeValue::Text(text) if !text.is_empty() && is_blank(text) => {
                    return Err(SamlError::Invalid(format!(
                        "attribute `{}` value must be empty or contain a non-whitespace character",
                        self.name
                    )));
                }
                AttributeValue::Text(_) => {}
                AttributeValue::NameId(name_id) => {
                    let format = name_id.format().map(NameIdFormat::as_uri);
                    validate_name_id_format(format)?;
                    validate_issued_name_id(format, name_id.value(), name_id.into())?;
                }
                AttributeValue::Null if allow_null_attribute_values => {}
                AttributeValue::Null | AttributeValue::Structured(_) => {
                    return Err(SamlError::Invalid(format!(
                        "attribute `{}` has a value that is not text or a NameID and cannot be written",
                        self.name
                    )));
                }
            }
        }
        if let Some(name_format) = self.name_format.as_ref().map(AttributeNameFormat::as_uri) {
            if !is_absolute_uri_reference(name_format) {
                return Err(SamlError::Invalid(format!(
                    "attribute `{}` NameFormat must be an absolute URI reference with at least one non-whitespace character",
                    self.name
                )));
            }
        }
        match self.name_format {
            Some(AttributeNameFormat::Basic) if !is_name(&self.name) => Err(SamlError::Invalid(
                format!("basic attribute name `{}` is not an XML name", self.name),
            )),
            Some(AttributeNameFormat::Uri) if !is_absolute_uri_reference_ascii(&self.name) => {
                Err(SamlError::Invalid(format!(
                    "uri attribute name `{}` is not an absolute URI reference",
                    self.name
                )))
            }
            Some(
                AttributeNameFormat::Basic
                | AttributeNameFormat::Uri
                | AttributeNameFormat::Unspecified
                | AttributeNameFormat::Custom(_),
            )
            | None => Ok(()),
        }
    }

    /// Borrow every value as text, in order. An attribute without values
    /// gives an empty vector. An empty string counts as one value.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] with the attribute name and the zero-based
    /// index of the first null, NameID, or structured value. Use [`Self::values`]
    /// to inspect the original values.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Attribute, AttributeValue, SamlError};
    ///
    /// let roles = Attribute::text("role", ["staff", "", "admin"]);
    /// assert_eq!(roles.text_values()?, ["staff", "", "admin"]);
    /// assert!(Attribute::new("role", []).text_values()?.is_empty());
    ///
    /// let mixed = Attribute::new("role", [AttributeValue::new("staff"), AttributeValue::Null]);
    /// match mixed.text_values() {
    ///     Err(SamlError::Invalid(message)) => {
    ///         assert!(message.contains("role") && message.contains("index 1"));
    ///         assert_eq!(mixed.values()[1], AttributeValue::Null);
    ///     }
    ///     other => panic!("expected a non-text role, got {other:?}"),
    /// }
    /// # Ok::<(), SamlError>(())
    /// ```
    pub fn text_values(&self) -> Result<Vec<&str>, SamlError> {
        self.values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                value.as_str().ok_or_else(|| {
                    SamlError::Invalid(format!(
                        "attribute `{}` value at index {index} is not text",
                        self.name
                    ))
                })
            })
            .collect()
    }
}

fn is_blank(value: &str) -> bool {
    value.chars().all(is_xml_whitespace_char)
}

/// An ordered collection of attributes, including those advertised by an IdP role.
///
/// # Examples
///
/// ```
/// use saml_rs::{Attribute, Attributes};
///
/// let attributes = Attributes::new([
///     Attribute::text("mail", ["alice@example.com"]),
///     Attribute::text("groups", ["staff", "admins"]),
/// ]);
///
/// let format = saml_rs::AttributeNameFormat::Unspecified;
/// let fields = attributes.in_format(&format);
/// assert_eq!(fields.single_text("mail")?, Some("alice@example.com"));
/// assert_eq!(fields.text_values("groups")?, Some(vec!["staff", "admins"]));
///
/// let mut names = Vec::new();
/// for attribute in &attributes {
///     names.push(attribute.name());
/// }
/// assert_eq!(names, ["mail", "groups"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attributes(Vec<Attribute>);

/// Look up attributes by exact name within one effective `NameFormat`.
///
/// [`Attributes::in_format`] borrows the collection and the requested format.
/// Results borrow only the collection.
#[derive(Debug, Clone, Copy)]
pub struct AttributesInFormat<'a, 'format> {
    attributes: &'a Attributes,
    format: &'format AttributeNameFormat,
}

impl<'a> AttributesInFormat<'a, '_> {
    /// Return the matching attribute or `None` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if multiple attributes match.
    pub fn get(&self, name: &str) -> Result<Option<&'a Attribute>, SamlError> {
        self.attributes.unique(name, self.format)
    }

    /// Borrow all text values in order, including empty strings.
    ///
    /// Returns `None` for an absent attribute and `Some(vec![])` for one without values.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for duplicate matches or any non-text value.
    pub fn text_values(&self, name: &str) -> Result<Option<Vec<&'a str>>, SamlError> {
        self.attributes.text_values(name, self.format)
    }

    /// Borrow one text value, including an empty string, or return `None` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for duplicate matches or a matching
    /// attribute without exactly one text value.
    pub fn single_text(&self, name: &str) -> Result<Option<&'a str>, SamlError> {
        self.attributes.single_text(name, self.format)
    }

    /// Require exactly one text value. An empty string counts as one value.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MissingAttribute`] if absent. Propagates
    /// [`Self::single_text`] errors for ambiguous or non-text values.
    pub fn require_text(&self, name: &str) -> Result<&'a str, SamlError> {
        self.single_text(name)?
            .ok_or_else(|| SamlError::MissingAttribute {
                name: name.to_owned(),
                name_format: self.format.clone(),
            })
    }
}

impl Attributes {
    /// Create an attribute collection in the given order.
    pub fn new(attributes: impl IntoIterator<Item = Attribute>) -> Self {
        attributes.into_iter().collect()
    }

    /// Borrow the attributes as a slice.
    pub fn as_slice(&self) -> &[Attribute] {
        &self.0
    }

    /// Iterate over the attributes in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Attribute> {
        self.0.iter()
    }

    /// Select a format for repeated lookups that reject duplicate matches.
    ///
    /// Formats compare as in [`Self::get_by_name_and_format`]. An omitted
    /// format matches [`AttributeNameFormat::Unspecified`].
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Attribute, AttributeNameFormat, Attributes};
    ///
    /// let attributes = Attributes::new([
    ///     Attribute::text("mail", ["alice@example.org"]),
    ///     Attribute::text("role", ["staff", "admin"]),
    /// ]);
    /// let fields = attributes.in_format(&AttributeNameFormat::Unspecified);
    /// assert_eq!(fields.require_text("mail")?, "alice@example.org");
    /// assert_eq!(fields.text_values("role")?, Some(vec!["staff", "admin"]));
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    pub fn in_format<'a, 'format>(
        &'a self,
        format: &'format AttributeNameFormat,
    ) -> AttributesInFormat<'a, 'format> {
        AttributesInFormat {
            attributes: self,
            format,
        }
    }

    /// Iterate over all attributes with this exact `Name` in collection order.
    ///
    /// The same name can occur in several formats. For account lookup,
    /// select the configured format with [`Self::in_format`].
    pub fn by_name<'a, 'n>(
        &'a self,
        name: &'n str,
    ) -> impl Iterator<Item = &'a Attribute> + use<'a, 'n> {
        self.iter()
            .filter(move |attribute| attribute.name() == name)
    }

    /// Find the first attribute with `name` across all formats.
    #[deprecated(
        note = "use by_name(name).next() for the first match or in_format(&format).get(name) for a unique match"
    )]
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.by_name(name).next()
    }

    /// Find the first attribute with `name` and `name_format`, the pair that
    /// identifies a SAML attribute.
    ///
    /// An attribute without `NameFormat` has the
    /// [`AttributeNameFormat::Unspecified`] format. Formats compare by their
    /// URI after XML Schema whitespace collapse, as a received `NameFormat`
    /// is read, so [`AttributeNameFormat::Custom`] with the `uri` format's URI
    /// finds an [`AttributeNameFormat::Uri`] attribute. The name compares as
    /// sent.
    ///
    /// A received response has one attribute for each pair, so this finds
    /// every value the identity provider sent under it.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Attribute, AttributeNameFormat, AttributeValue, Attributes};
    ///
    /// let attributes = Attributes::new([
    ///     Attribute::text("role", ["staff"]),
    ///     AttributeNameFormat::Basic.text("role", ["admin"]),
    /// ]);
    ///
    /// let basic = attributes.get_by_name_and_format("role", &AttributeNameFormat::Basic);
    /// assert_eq!(basic.map(Attribute::values), Some(&[AttributeValue::new("admin")][..]));
    ///
    /// let unspecified = attributes.get_by_name_and_format("role", &AttributeNameFormat::Unspecified);
    /// assert_eq!(unspecified.map(Attribute::values), Some(&[AttributeValue::new("staff")][..]));
    /// ```
    pub fn get_by_name_and_format(
        &self,
        name: &str,
        name_format: &AttributeNameFormat,
    ) -> Option<&Attribute> {
        self.matching(name, name_format).next()
    }

    fn matching<'a, 'n>(
        &'a self,
        name: &'n str,
        name_format: &AttributeNameFormat,
    ) -> impl Iterator<Item = &'a Attribute> + use<'a, 'n> {
        let name_format = collapse_whitespace(name_format.as_uri());
        self.by_name(name)
            .filter(move |attribute| attribute.effective_name_format() == name_format)
    }

    fn unique(
        &self,
        name: &str,
        name_format: &AttributeNameFormat,
    ) -> Result<Option<&Attribute>, SamlError> {
        let mut matching = self.matching(name, name_format);
        let first = matching.next();
        if matching.next().is_some() {
            return Err(SamlError::Invalid(format!(
                "multiple attributes match `{name}` with NameFormat `{}`",
                name_format.as_uri()
            )));
        }
        Ok(first)
    }

    /// Read all text values by `Name` and `NameFormat`, in order.
    ///
    /// Matches the pair as [`Self::get_by_name_and_format`] does. Returns
    /// `None` for an absent attribute and `Some(vec![])` for one without values.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if multiple attributes match or if
    /// [`Attribute::text_values`] encounters a non-text value.
    pub fn text_values(
        &self,
        name: &str,
        name_format: &AttributeNameFormat,
    ) -> Result<Option<Vec<&str>>, SamlError> {
        self.unique(name, name_format)?
            .map(Attribute::text_values)
            .transpose()
    }

    /// Read a single text value by `Name` and `NameFormat`.
    ///
    /// Matches the pair as [`Self::get_by_name_and_format`] does. Returns
    /// `Ok(None)` when the attribute is absent and `Ok(Some(""))` for an empty
    /// string. For an attribute that can have several values, use
    /// [`Self::text_values`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if multiple attributes match or if the
    /// matching attribute has no values, several values, or a non-text value.
    pub fn single_text(
        &self,
        name: &str,
        name_format: &AttributeNameFormat,
    ) -> Result<Option<&str>, SamlError> {
        let Some(attribute) = self.unique(name, name_format)? else {
            return Ok(None);
        };
        let [AttributeValue::Text(text)] = attribute.values() else {
            return Err(SamlError::Invalid(format!(
                "attribute `{name}` must have exactly one text value"
            )));
        };
        Ok(Some(text))
    }

    /// Iterate over all attributes with this exact `FriendlyName` in collection order.
    ///
    /// A friendly name is a label, not an identifier. The identity provider
    /// chooses it, attributes with different names can share it, and it can
    /// equal the name of another attribute. Select an attribute whose values
    /// decide access with [`Self::get_by_name_and_format`].
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Attribute, AttributeValue, Attributes};
    ///
    /// let attributes = Attributes::new([
    ///     Attribute::text("mail", ["shared@example.com"]),
    ///     Attribute::text("urn:oid:0.9.2342.19200300.100.1.3", ["alice@example.com"])
    ///         .with_friendly_name("mail"),
    /// ]);
    ///
    /// let labelled = attributes.by_friendly_name("mail").map(Attribute::name);
    /// assert_eq!(labelled.collect::<Vec<_>>(), ["urn:oid:0.9.2342.19200300.100.1.3"]);
    /// assert_eq!(
    ///     attributes.first_value("mail"),
    ///     Some(&AttributeValue::new("shared@example.com"))
    /// );
    /// ```
    pub fn by_friendly_name<'a, 'n>(
        &'a self,
        friendly_name: &'n str,
    ) -> impl Iterator<Item = &'a Attribute> + use<'a, 'n> {
        self.iter()
            .filter(move |attribute| attribute.friendly_name() == Some(friendly_name))
    }

    /// Find the first attribute with this display label.
    #[deprecated(note = "use by_friendly_name(label).next() for the first match")]
    pub fn get_by_friendly_name(&self, friendly_name: &str) -> Option<&Attribute> {
        self.by_friendly_name(friendly_name).next()
    }

    /// The first value of the first attribute [`Self::by_name`] finds for `name`.
    ///
    /// `None` when no attribute has `name` or that attribute has no value.
    /// The other values are ignored; read [`Attribute::values`] for an
    /// attribute that can have several. [`AttributeValue::as_str`] gives the
    /// text of a text value. Use [`Self::single_text`] to require exactly one
    /// text value for a specific name and format.
    pub fn first_value(&self, name: &str) -> Option<&AttributeValue> {
        self.by_name(name).next()?.values().first()
    }

    pub(crate) fn received(assertion: &SamlElement, xml: &str) -> Result<Self, SamlError> {
        let mut attributes: Vec<Attribute> = Vec::new();
        let mut positions: HashMap<(&str, String), usize> = HashMap::new();
        let elements: Vec<&SamlElement> = assertion
            .children
            .iter()
            .filter(|child| child.is(namespace::ASSERTION, "AttributeStatement"))
            .flat_map(|statement| &statement.children)
            .collect();
        let mut structured = StructuredValues::read(
            xml,
            None,
            elements
                .iter()
                .filter(|element| element.is(namespace::ASSERTION, "Attribute"))
                .flat_map(|attribute| attribute_values(attribute)),
        )?;
        for element in elements {
            if element.is(namespace::ASSERTION, "EncryptedAttribute") {
                return Err(SamlError::Unsupported(
                    "the assertion carries an EncryptedAttribute that was not decrypted".into(),
                ));
            }
            if !element.is(namespace::ASSERTION, "Attribute") {
                continue;
            }
            let name = element.attr("Name").ok_or_else(|| {
                SamlError::ProtocolProfile(
                    "Attribute is missing required unqualified attribute Name".into(),
                )
            })?;
            let name_format = element.attr("NameFormat").map(collapse_whitespace);
            let identity = (
                name,
                name_format
                    .clone()
                    .unwrap_or_else(|| attribute_name_format::UNSPECIFIED.to_string()),
            );
            let position = positions.entry(identity).or_insert_with(|| {
                attributes.push(Attribute::received(
                    name,
                    name_format.as_deref(),
                    element.attr("FriendlyName"),
                ));
                attributes.len() - 1
            });
            attributes[*position].read_values(element, &mut structured)?;
        }
        Ok(Self::new(attributes))
    }
}

impl FromIterator<Attribute> for Attributes {
    fn from_iter<I: IntoIterator<Item = Attribute>>(attributes: I) -> Self {
        Self(attributes.into_iter().collect())
    }
}

impl IntoIterator for Attributes {
    type Item = Attribute;
    type IntoIter = std::vec::IntoIter<Attribute>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Attributes {
    type Item = &'a Attribute;
    type IntoIter = std::slice::Iter<'a, Attribute>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
