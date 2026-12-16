use super::subject::NameId;
use crate::constants::attribute_name_format;
use crate::xml::fragment::Fragment;
use std::sync::Arc;

/// A single SAML attribute value: its text, and what else a received
/// `<AttributeValue>` holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeValue {
    text: String,
    content: ReceivedContent,
}

/// What a received `<AttributeValue>` holds besides its direct text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReceivedContent {
    /// No child element, or a value made with [`AttributeValue::new`].
    Text,
    /// `xsi:nil` is `true` or `1`.
    Null,
    /// One SAML `<NameID>` with no child element and only XML whitespace
    /// beside it.
    NameId(NameId),
    /// Other child elements: the `<AttributeValue>` as standalone XML.
    Structured(Arc<Fragment>),
}

impl AttributeValue {
    /// Wrap a text attribute value.
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            text: value.into(),
            content: ReceivedContent::Text,
        }
    }

    pub(crate) fn received(text: String, content: ReceivedContent) -> Self {
        Self { text, content }
    }

    /// Borrow the direct text of the value. A null value has none, and a value
    /// that holds elements has only the text beside them; read those with
    /// [`Self::is_null`], [`Self::name_id`], and [`Self::structured_xml`].
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether a received `<AttributeValue>` has `xsi:nil` set to `true` or
    /// `1`, which makes it a null value rather than the empty string.
    pub fn is_null(&self) -> bool {
        matches!(self.content, ReceivedContent::Null)
    }

    /// The `<saml:NameID>` that is the content of a received value, or `None`.
    /// Compare the whole [`NameId`], `Format` and qualifiers included, to
    /// identify the principal.
    ///
    /// [`crate::SsoSession::attributes`] sets it when an `<AttributeValue>`
    /// that is not null holds exactly one `<saml:NameID>` with no child
    /// element and only XML whitespace beside it. A value made with
    /// [`Self::new`] has none.
    pub fn name_id(&self) -> Option<&NameId> {
        match &self.content {
            ReceivedContent::NameId(name_id) => Some(name_id),
            ReceivedContent::Text | ReceivedContent::Null | ReceivedContent::Structured(_) => None,
        }
    }

    /// The XML of a received `<AttributeValue>` that is not null and holds
    /// child elements other than one `<saml:NameID>`, or `None`.
    ///
    /// The XML is the element as received, with the namespace declarations
    /// it inherits added to its start tag. Two such values are equal when
    /// this XML and their direct text are identical.
    ///
    /// The first call stores the standalone XML for this value. Clones share
    /// that copy. Reading every value can retain many copies of inherited
    /// namespace declarations.
    pub fn structured_xml(&self) -> Option<&str> {
        match &self.content {
            ReceivedContent::Structured(xml) => Some(xml.xml()),
            ReceivedContent::Text | ReceivedContent::Null | ReceivedContent::NameId(_) => None,
        }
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

/// SAML attribute with one or more values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    name: String,
    name_format: Option<AttributeNameFormat>,
    values: Vec<AttributeValue>,
}

impl Attribute {
    /// Create a SAML attribute.
    ///
    /// `name_format` is the `NameFormat` URI. `None` omits it.
    /// [`crate::RespondSso::attributes`] rejects one that is not an absolute
    /// URI reference.
    pub fn new(
        name: impl Into<String>,
        name_format: Option<String>,
        values: Vec<AttributeValue>,
    ) -> Self {
        Self {
            name: name.into(),
            name_format: name_format.as_deref().map(AttributeNameFormat::from_uri),
            values,
        }
    }

    /// Create a SAML attribute whose name is classified by `name_format`.
    ///
    /// [`AttributeNameFormat::Custom`] with the URI of another variant is
    /// stored as that variant. [`crate::RespondSso::attributes`] rejects an
    /// [`AttributeNameFormat::Basic`] attribute whose name is not an XML name,
    /// and a `NameFormat` that is not an absolute URI reference.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Attribute, AttributeNameFormat, AttributeValue};
    ///
    /// let mail = Attribute::with_name_format(
    ///     "mail",
    ///     AttributeNameFormat::Basic,
    ///     vec![AttributeValue::new("alice@example.com")],
    /// );
    ///
    /// assert_eq!(mail.format(), Some(&AttributeNameFormat::Basic));
    /// assert_eq!(
    ///     mail.name_format(),
    ///     Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
    /// );
    /// ```
    pub fn with_name_format(
        name: impl Into<String>,
        name_format: AttributeNameFormat,
        values: Vec<AttributeValue>,
    ) -> Self {
        let name_format = match name_format {
            AttributeNameFormat::Custom(uri) => AttributeNameFormat::from_uri(&uri),
            AttributeNameFormat::Unspecified
            | AttributeNameFormat::Uri
            | AttributeNameFormat::Basic => name_format,
        };
        Self {
            name: name.into(),
            name_format: Some(name_format),
            values,
        }
    }

    /// Attribute name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `NameFormat` URI, when the attribute carries one.
    pub fn name_format(&self) -> Option<&str> {
        self.name_format.as_ref().map(AttributeNameFormat::as_uri)
    }

    /// `NameFormat`, when the attribute carries one.
    ///
    /// `None` means the `<Attribute>` has no `NameFormat`. SAML treats that
    /// name as [`AttributeNameFormat::Unspecified`].
    pub fn format(&self) -> Option<&AttributeNameFormat> {
        self.name_format.as_ref()
    }

    /// Attribute values.
    pub fn values(&self) -> &[AttributeValue] {
        &self.values
    }
}

/// Collection of SAML attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attributes(Vec<Attribute>);

impl Attributes {
    /// Create an attribute collection.
    pub fn new(values: Vec<Attribute>) -> Self {
        Self(values)
    }

    /// Borrow the attributes as a slice.
    pub fn as_slice(&self) -> &[Attribute] {
        &self.0
    }

    /// Find the first attribute with `name`.
    ///
    /// A received response has one attribute for each `Name` and `NameFormat`
    /// pair, so the same name can appear more than once.
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.0.iter().find(|attribute| attribute.name() == name)
    }
}

impl IntoIterator for Attributes {
    type Item = Attribute;
    type IntoIter = std::vec::IntoIter<Attribute>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
