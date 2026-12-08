use crate::config::NameIdFormat;
use crate::constants::attribute_name_format;
use crate::error::SamlError;
use crate::model::{validate_issued_name_id, validate_name_id_format, NameId};
use crate::xml::any_uri::{
    collapse_whitespace, is_absolute_uri_reference, is_absolute_uri_reference_ascii,
};
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::name::is_name;

/// A single SAML attribute value: text, or a `<saml:NameID>` element.
///
/// [`Self::new`] makes a text value. `AttributeValue::from` with a [`NameId`]
/// makes a value whose content is a `<saml:NameID>`, the form that
/// `eduPersonTargetedID` takes in SAML 2.0.
///
/// # Examples
///
/// ```
/// use saml_rs::{Attribute, AttributeNameFormat, AttributeValue, NameId};
///
/// let stored = "https://idp.example.com!https://sp.example.com!6f1ed002ab5595859014ebf0951522d9";
/// let targeted_id = NameId::persistent(stored)?
///     .with_name_qualifier("https://idp.example.com")
///     .with_sp_name_qualifier("https://sp.example.com");
/// let eptid = Attribute::new(
///     "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
///     [AttributeValue::from(targeted_id.clone())],
/// )
/// .with_name_format(AttributeNameFormat::Uri);
///
/// assert_eq!(eptid.values()[0].name_id(), Some(&targeted_id));
/// assert_eq!(eptid.values()[0].as_str(), stored);
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeValue(Content);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Text(String),
    NameId(NameId),
}

impl AttributeValue {
    /// Wrap a text attribute value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Content::Text(value.into()))
    }

    /// Borrow the text of the value. For a `<saml:NameID>` value, this is the
    /// `NameID` text without its `Format` and qualifiers; compare the whole
    /// [`NameId`] from [`Self::name_id`] to identify the principal.
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Content::Text(text) => text,
            Content::NameId(name_id) => name_id.value(),
        }
    }

    /// The `<saml:NameID>` that is the value's content, or `None` for a text
    /// value.
    pub fn name_id(&self) -> Option<&NameId> {
        match &self.0 {
            Content::Text(_) => None,
            Content::NameId(name_id) => Some(name_id),
        }
    }
}

impl From<NameId> for AttributeValue {
    fn from(name_id: NameId) -> Self {
        Self(Content::NameId(name_id))
    }
}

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

/// A SAML `<Attribute>`: a name, an optional `NameFormat`, an optional
/// `FriendlyName`, and its values.
///
/// # Examples
///
/// ```
/// use saml_rs::{Attribute, AttributeNameFormat, AttributeValue};
///
/// let mail = Attribute::new(
///     "urn:oid:0.9.2342.19200300.100.1.3",
///     [AttributeValue::new("alice@example.com")],
/// )
/// .with_name_format(AttributeNameFormat::Uri)
/// .with_friendly_name("mail");
///
/// assert_eq!(mail.name_format(), Some(&AttributeNameFormat::Uri));
/// assert_eq!(mail.friendly_name(), Some("mail"));
/// assert_eq!(mail.values().len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    name: String,
    name_format: Option<AttributeNameFormat>,
    friendly_name: Option<String>,
    values: Vec<AttributeValue>,
}

impl Attribute {
    /// Create an attribute without `NameFormat`, in which case SAML treats
    /// its name as [`AttributeNameFormat::Unspecified`].
    ///
    /// The values are kept in order. An attribute without values writes no
    /// `AttributeValue`.
    pub fn new(name: impl Into<String>, values: impl IntoIterator<Item = AttributeValue>) -> Self {
        Self {
            name: name.into(),
            name_format: None,
            friendly_name: None,
            values: values.into_iter().collect(),
        }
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
    /// [`Attributes::get_by_friendly_name`] finds an attribute by its label.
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
        values: Vec<AttributeValue>,
    ) -> Self {
        Self {
            name: name.to_string(),
            name_format: name_format.map(AttributeNameFormat::from_uri),
            friendly_name: friendly_name.map(str::to_string),
            values,
        }
    }

    pub(super) fn extend_values(&mut self, values: impl IntoIterator<Item = AttributeValue>) {
        self.values.extend(values);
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

    pub(crate) fn matches_uri_name(&self, name: &str) -> bool {
        self.name == name
            && matches!(
                self.name_format,
                None | Some(AttributeNameFormat::Uri | AttributeNameFormat::Unspecified)
            )
    }

    pub(crate) fn check_writable(&self) -> Result<(), SamlError> {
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
            match &value.0 {
                Content::Text(text) if !text.is_empty() && is_blank(text) => {
                    return Err(SamlError::Invalid(format!(
                        "attribute `{}` value must be empty or contain a non-whitespace character",
                        self.name
                    )));
                }
                Content::Text(_) => {}
                Content::NameId(name_id) => {
                    let format = name_id.format().map(NameIdFormat::as_uri);
                    validate_name_id_format(format)?;
                    validate_issued_name_id(format, name_id.value(), name_id.into())?;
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
}

fn is_blank(value: &str) -> bool {
    value.chars().all(is_xml_whitespace_char)
}

/// The attributes of an assertion, in order.
///
/// # Examples
///
/// ```
/// use saml_rs::{Attribute, AttributeValue, Attributes};
///
/// let attributes = Attributes::new([
///     Attribute::new("mail", [AttributeValue::new("alice@example.com")]),
///     Attribute::new("groups", [AttributeValue::new("staff"), AttributeValue::new("admins")]),
/// ]);
///
/// assert_eq!(attributes.first_value("mail"), Some("alice@example.com"));
/// assert_eq!(attributes.first_value("groups"), Some("staff"));
///
/// let mut names = Vec::new();
/// for attribute in &attributes {
///     names.push(attribute.name());
/// }
/// assert_eq!(names, ["mail", "groups"]);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attributes(Vec<Attribute>);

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

    /// Find the first attribute with `name`.
    ///
    /// A received response has one attribute for each `Name` and `NameFormat`
    /// pair, so the same name can appear more than once.
    /// [`Self::get_by_name_and_format`] selects an attribute by both.
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.0.iter().find(|attribute| attribute.name() == name)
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
    ///     Attribute::new("role", [AttributeValue::new("staff")]),
    ///     Attribute::new("role", [AttributeValue::new("admin")])
    ///         .with_name_format(AttributeNameFormat::Basic),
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
        let name_format = collapse_whitespace(name_format.as_uri());
        self.0.iter().find(|attribute| {
            attribute.name() == name
                && collapse_whitespace(attribute.name_format().map_or(
                    attribute_name_format::UNSPECIFIED,
                    AttributeNameFormat::as_uri,
                )) == name_format
        })
    }

    /// Find the first attribute whose `FriendlyName` is `friendly_name`.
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
    ///     Attribute::new("mail", [AttributeValue::new("shared@example.com")]),
    ///     Attribute::new(
    ///         "urn:oid:0.9.2342.19200300.100.1.3",
    ///         [AttributeValue::new("alice@example.com")],
    ///     )
    ///     .with_friendly_name("mail"),
    /// ]);
    ///
    /// let labelled = attributes.get_by_friendly_name("mail");
    /// assert_eq!(labelled.map(Attribute::name), Some("urn:oid:0.9.2342.19200300.100.1.3"));
    /// assert_eq!(attributes.first_value("mail"), Some("shared@example.com"));
    /// ```
    pub fn get_by_friendly_name(&self, friendly_name: &str) -> Option<&Attribute> {
        self.0
            .iter()
            .find(|attribute| attribute.friendly_name() == Some(friendly_name))
    }

    /// The first value of the attribute [`Self::get`] finds for `name`.
    ///
    /// `None` when no attribute has `name` or that attribute has no value.
    /// The other values are ignored; read [`Attribute::values`] for an
    /// attribute that can have several.
    pub fn first_value(&self, name: &str) -> Option<&str> {
        self.get(name)?.values().first().map(AttributeValue::as_str)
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
