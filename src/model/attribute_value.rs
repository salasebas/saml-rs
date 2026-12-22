use std::collections::HashMap;
use std::sync::Arc;

use super::subject::NameId;
use crate::config::NameIdFormat;
use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::fragment::{fragments, Fragment, FragmentIndex};
use crate::xml::protocol_element::SamlElement;
use crate::xml::xs_boolean;

const XML_SCHEMA_INSTANCE_NAMESPACE: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// A SAML attribute value: the content of one `AttributeValue`.
///
/// An identity provider writes [`Self::Text`] and [`Self::NameId`] values.
/// [`crate::SsoAssertion::allow_null_attribute_values`] also enables [`Self::Null`]. A
/// service provider, and a reader of metadata entity attributes, reads each
/// received `AttributeValue` as exactly one variant. A null value never reads as the
/// empty string, and element content never reads as text.
///
/// # Examples
///
/// ```
/// use saml_rs::AttributeValue;
///
/// let staff = AttributeValue::new("staff");
/// assert_eq!(staff, AttributeValue::Text("staff".into()));
/// assert_eq!(staff.as_str(), Some("staff"));
///
/// assert_ne!(AttributeValue::Null, AttributeValue::new(""));
/// assert_eq!(AttributeValue::Null.as_str(), None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeValue {
    /// The text of an `AttributeValue` without child elements, whatever its
    /// `xsi:type`. An empty `AttributeValue` is the empty string.
    ///
    /// [`crate::Attribute::declared_type`] reports the type name separately.
    /// Namespace bindings for the text itself, such as an `xs:QName` value,
    /// are unavailable.
    Text(String),
    /// A null value: an empty `AttributeValue` with `xsi:nil` set to `true`
    /// or `1`.
    Null,
    /// A `NameID` of the SAML assertion namespace that is the only child of
    /// its `AttributeValue`, with nothing else but XML whitespace, such as an
    /// `eduPersonTargetedID` value.
    ///
    /// The `NameID` text is read as sent and its `Format` with XML Schema
    /// whitespace collapse, as for the `NameID` of an assertion `Subject`.
    /// The qualifiers are part of the value: compare the whole [`NameId`],
    /// not only [`NameId::value`]. The qualifiers are optional, so key an
    /// account on the issuer, such as [`crate::SsoSession::issuer`], together
    /// with the value.
    NameId(NameId),
    /// Any other content with child elements, including text mixed with
    /// elements and a `NameID` that has child elements of its own.
    Structured(StructuredValue),
}

impl AttributeValue {
    /// A [`Self::Text`] value.
    pub fn new(value: impl Into<String>) -> Self {
        Self::Text(value.into())
    }

    /// The text of a [`Self::Text`] value, and `None` for every other variant.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Null | Self::NameId(_) | Self::Structured(_) => None,
        }
    }

    /// The `NameID` of a [`Self::NameId`] value, and `None` for every other
    /// variant.
    pub fn name_id(&self) -> Option<&NameId> {
        match self {
            Self::NameId(name_id) => Some(name_id),
            Self::Text(_) | Self::Null | Self::Structured(_) => None,
        }
    }

    pub(crate) fn received(
        element: &SamlElement,
        structured: &mut StructuredValues,
    ) -> Result<Self, SamlError> {
        if is_nil(element)? {
            if !element.children.is_empty() || !element.text.is_empty() {
                return Err(SamlError::ProtocolProfile(
                    "an AttributeValue whose xsi:nil is true must be empty".into(),
                ));
            }
            return Ok(Self::Null);
        }
        if element.children.is_empty() {
            return Ok(Self::Text(element.text.to_string()));
        }
        if let Some(name_id) = lone_name_id(element) {
            return Ok(Self::NameId(received_name_id(name_id)));
        }
        let fragment = structured
            .0
            .remove(&element.start)
            .ok_or_else(|| SamlError::xml("AttributeValue is outside the read document"))?;
        Ok(Self::Structured(StructuredValue {
            xml: Arc::new(fragment),
        }))
    }
}

/// An identity provider writes this value as a `<saml:NameID>` inside its
/// `AttributeValue`, the form that `eduPersonTargetedID` takes in SAML 2.0.
impl From<NameId> for AttributeValue {
    fn from(name_id: NameId) -> Self {
        Self::NameId(name_id)
    }
}

/// The XML fragment of each structured `AttributeValue` in one document, by
/// the element's start offset, made in one pass over the document.
pub(crate) struct StructuredValues(HashMap<usize, Fragment>);

impl StructuredValues {
    pub(crate) fn read<'a>(
        xml: &str,
        index: Option<&FragmentIndex>,
        values: impl IntoIterator<Item = &'a SamlElement>,
    ) -> Result<Self, SamlError> {
        let spans: Vec<_> = values
            .into_iter()
            .filter(|value| !value.children.is_empty() && lone_name_id(value).is_none())
            .map(|value| value.start..value.end)
            .collect();
        let captured = fragments(xml, &spans, index)?;
        Ok(Self(
            spans.iter().map(|span| span.start).zip(captured).collect(),
        ))
    }
}

/// The `AttributeValue` children of a `saml:Attribute`, in document order.
pub(crate) fn attribute_values(attribute: &SamlElement) -> impl Iterator<Item = &SamlElement> {
    attribute
        .children
        .iter()
        .filter(|child| child.is(namespace::ASSERTION, "AttributeValue"))
}

fn lone_name_id(element: &SamlElement) -> Option<&SamlElement> {
    let [child] = element.children.as_slice() else {
        return None;
    };
    (child.is(namespace::ASSERTION, "NameID")
        && child.children.is_empty()
        && element.text.chars().all(is_xml_whitespace_char))
    .then_some(child)
}

fn is_nil(element: &SamlElement) -> Result<bool, SamlError> {
    let Some(nil) = element.attr_ns(XML_SCHEMA_INSTANCE_NAMESPACE, "nil") else {
        return Ok(false);
    };
    xs_boolean(Some(nil)).ok_or_else(|| {
        SamlError::ProtocolProfile("AttributeValue xsi:nil must be an xs:boolean".into())
    })
}

pub(crate) fn received_name_id(name_id: &SamlElement) -> NameId {
    let qualifier = |name| name_id.attr(name).map(str::to_owned);
    NameId::received(
        name_id.text.as_str(),
        name_id
            .attr("Format")
            .map(|format| NameIdFormat::from_uri(&collapse_whitespace(format))),
        qualifier("NameQualifier"),
        qualifier("SPNameQualifier"),
        qualifier("SPProvidedID"),
    )
}

/// A received `AttributeValue` with child elements that the crate does not
/// interpret.
///
/// [`AttributeValue::Structured`] holds it. Two values are equal when their
/// XML text is identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredValue {
    xml: Arc<Fragment>,
}

impl StructuredValue {
    /// The `AttributeValue` element as standalone XML: its text as received,
    /// with the namespace declarations it inherits added to its start tag.
    ///
    /// The first call stores the standalone XML. Clones share that copy.
    /// Reading every value can retain many copies of inherited declarations.
    pub fn xml(&self) -> &str {
        self.xml.xml()
    }
}
