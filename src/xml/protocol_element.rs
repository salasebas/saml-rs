//! SAML protocol elements read with their namespaces, for SOAP exchanges.

use std::ops::Range;
use std::sync::Arc;

use quick_xml::events::{BytesStart, Event};
use quick_xml::name::Prefix;
use quick_xml::Reader;

use crate::constants::{name_id_format, namespace};
use crate::error::SamlError;
use crate::xml::dom::{self, NamespaceName, Node, Scopes, XmlLimits};

#[derive(Debug, Clone)]
pub(crate) struct SamlElement {
    pub(crate) local_name: String,
    /// Shared by every name of the document in the same namespace.
    pub(crate) namespace: NamespaceName,
    attributes: Vec<(String, String)>,
    qualified_attributes: Vec<(NamespaceName, String, String)>,
    pub(crate) text: String,
    pub(crate) children: Vec<SamlElement>,
    /// Byte range of the element in the parsed XML.
    pub(crate) span: Range<usize>,
}

impl SamlElement {
    pub(crate) fn attr_ns(&self, namespace: &str, name: &str) -> Option<&str> {
        self.qualified_attributes
            .iter()
            .find(|(ns, key, _)| **ns == *namespace && key == name)
            .map(|(_, _, value)| value.as_str())
    }

    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn required_attr(&self, name: &str) -> Result<String, SamlError> {
        self.attr(name)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                SamlError::ProtocolProfile(format!(
                    "{} is missing required attribute {name}",
                    self.local_name
                ))
            })
    }

    pub(crate) fn is(&self, namespace: &str, local_name: &str) -> bool {
        *self.namespace == *namespace && self.local_name == local_name
    }
}

pub(crate) struct PartyName {
    pub(crate) value: String,
    pub(crate) format: Option<String>,
}

pub(crate) fn parse_saml(xml: &str) -> Result<SamlElement, SamlError> {
    parse_saml_with_limits(xml, XmlLimits::default())
}

pub(crate) fn parse_saml_with_limits(
    xml: &str,
    limits: XmlLimits,
) -> Result<SamlElement, SamlError> {
    let document = dom::parse_with_limits(xml, limits)?;
    let mut elements = resolved_elements(xml, limits)?;
    annotate(&document.root, xml.len(), &mut elements)
}

/// The first non-empty `saml:Issuer` child.
pub(crate) fn issuer(element: &SamlElement) -> Option<PartyName> {
    let issuer = element
        .children
        .iter()
        .find(|child| child.is(namespace::ASSERTION, "Issuer"))?;
    let value = issuer.text.trim();
    if value.is_empty() {
        return None;
    }
    Some(PartyName {
        value: value.to_string(),
        format: issuer.attr("Format").map(str::to_string),
    })
}

pub(crate) fn issuer_format_is_entity(format: Option<&str>) -> bool {
    match format {
        None => true,
        Some(format) => format == name_id_format::ENTITY,
    }
}

/// Top-level and second-level `StatusCode` values of a status response.
pub(crate) fn status_codes(response: &SamlElement) -> Result<(String, Option<String>), SamlError> {
    let mut statuses = response
        .children
        .iter()
        .filter(|child| child.is(namespace::PROTOCOL, "Status"));
    let status = statuses.next().ok_or(SamlError::UndefinedStatus)?;
    if statuses.next().is_some() {
        return Err(SamlError::ProtocolProfile(format!(
            "{} requires one Status",
            response.local_name
        )));
    }
    let code = status
        .children
        .iter()
        .find(|child| child.is(namespace::PROTOCOL, "StatusCode"))
        .ok_or(SamlError::UndefinedStatus)?;
    let top = code
        .attr("Value")
        .filter(|value| !value.is_empty())
        .ok_or(SamlError::UndefinedStatus)?
        .to_string();
    let second = code
        .children
        .iter()
        .find(|child| child.is(namespace::PROTOCOL, "StatusCode"))
        .and_then(|child| child.attr("Value"))
        .map(str::to_string);
    Ok((top, second))
}

struct ResolvedElement {
    local_name: String,
    namespace: NamespaceName,
    unqualified_attributes: Vec<(String, String)>,
    qualified_attributes: Vec<(NamespaceName, String, String)>,
}

fn annotate(
    node: &Node,
    xml_len: usize,
    elements: &mut std::vec::IntoIter<ResolvedElement>,
) -> Result<SamlElement, SamlError> {
    let ResolvedElement {
        local_name,
        namespace,
        unqualified_attributes,
        qualified_attributes,
    } = elements
        .next()
        .ok_or_else(|| SamlError::Xml("protocol element is missing a namespace".into()))?;
    if local_name != node.local_name {
        return Err(SamlError::Xml(
            "protocol element namespace does not match the element".into(),
        ));
    }
    let mut children = Vec::new();
    for child in &node.children {
        children.push(annotate(child, xml_len, elements)?);
    }
    if node.end < node.start || node.end > xml_len {
        return Err(SamlError::Xml("protocol element is incomplete".into()));
    }
    Ok(SamlElement {
        local_name,
        namespace,
        attributes: unqualified_attributes,
        qualified_attributes,
        text: node.text.clone(),
        children,
        span: node.start..node.end,
    })
}

fn resolved_elements(
    xml: &str,
    limits: XmlLimits,
) -> Result<std::vec::IntoIter<ResolvedElement>, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut scopes = Scopes::new(limits);
    let no_namespace = NamespaceName::from("");
    let mut names = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                names.push(resolved_element(&element, &mut scopes, &no_namespace)?);
            }
            Ok(Event::Empty(element)) => {
                names.push(resolved_element(&element, &mut scopes, &no_namespace)?);
                scopes.end();
            }
            Ok(Event::End(_)) => scopes.end(),
            Ok(Event::DocType(_)) => {
                return Err(SamlError::Xml("DOCTYPE is not allowed".into()));
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(SamlError::Xml(err.to_string())),
        }
    }
    Ok(names.into_iter())
}

fn resolved_element(
    element: &BytesStart<'_>,
    scopes: &mut Scopes,
    no_namespace: &NamespaceName,
) -> Result<ResolvedElement, SamlError> {
    scopes.begin();
    let mut attributes = Vec::new();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|err| SamlError::Xml(err.to_string()))?;
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| SamlError::Xml(err.to_string()))?
            .into_owned();
        match attribute.key.as_namespace_binding() {
            Some(declaration) => scopes.declare(declaration, &value, &attribute.value)?,
            None => attributes.push((attribute.key, value)),
        }
    }
    let namespace = scopes
        .element(element.name().prefix().map(Prefix::into_inner))?
        .unwrap_or_else(|| Arc::clone(no_namespace));
    let mut unqualified_attributes = Vec::new();
    let mut qualified_attributes = Vec::new();
    for (key, value) in attributes {
        match key.prefix() {
            Some(prefix) => {
                if let Some(namespace) = scopes.attribute(Some(prefix.into_inner()))? {
                    qualified_attributes.push((
                        namespace,
                        key.local_name().as_ref().to_string(),
                        value,
                    ));
                }
            }
            None => unqualified_attributes.push((key.as_ref().to_string(), value)),
        }
    }
    Ok(ResolvedElement {
        local_name: element.local_name().as_ref().to_string(),
        namespace,
        unqualified_attributes,
        qualified_attributes,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn the_tree_keeps_one_copy_of_each_namespace_name() -> Result<(), SamlError> {
        let name = format!("urn:example:{}", "n".repeat(4_000));
        let xml = format!(
            r#"<p:Root xmlns:p="{name}" xmlns="{name}">{}</p:Root>"#,
            r#"<Child p:a="1" p:b="2"/>"#.repeat(100)
        );

        let root = parse_saml_with_limits(&xml, XmlLimits::default())?;

        let mut copies = HashSet::new();
        for element in std::iter::once(&root).chain(&root.children) {
            assert_eq!(*element.namespace, *name);
            copies.insert(element.namespace.as_ptr());
            for (namespace, _, _) in &element.qualified_attributes {
                copies.insert(namespace.as_ptr());
            }
        }
        assert_eq!(copies.len(), 1, "for {} bytes of input", xml.len());
        Ok(())
    }
}
