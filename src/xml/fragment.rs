//! Cut one element out of a document as standalone XML.

use std::fmt;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use quick_xml::events::{BytesStart, Event};
use quick_xml::name::PrefixDeclaration;
use quick_xml::Reader;

use crate::error::SamlError;

struct Declaration {
    /// Declared prefix. Empty for the default namespace.
    prefix: String,
    /// Namespace URI as written in the document, safe inside double quotes.
    value: String,
}

/// Return the element at `start..end` of `xml` as standalone XML.
///
/// Each namespace an ancestor declares, that is in scope at the element and
/// that the element does not declare itself, is declared on the returned
/// element. That keeps a prefix used only in a QName value, such as
/// `xsi:type="xs:string"`, bound. An inherited default namespace is declared
/// unless an ancestor undeclares it with `xmlns=""`. An element with no
/// inherited namespace is returned unchanged.
///
/// # Errors
///
/// Returns [`SamlError::Xml`] when `xml` is malformed or `start..end` is not
/// one element of it.
pub(crate) fn standalone_element(xml: &str, start: usize, end: usize) -> Result<String, SamlError> {
    let context = contexts(xml, &[start])?
        .pop()
        .ok_or_else(|| SamlError::Xml("element is outside the document".into()))?;
    let (element, name_end) = element_at(xml, start..end)?;
    Ok(declared_on(element, name_end, &context))
}

type Declarations = Arc<[Declaration]>;

struct Context {
    ancestors: Vec<Declarations>,
    own: Declarations,
}

pub(crate) struct Fragment {
    element: String,
    name_end: usize,
    context: Context,
    xml: OnceLock<String>,
}

impl Fragment {
    pub(crate) fn xml(&self) -> &str {
        self.xml.get_or_init(|| self.render())
    }

    fn render(&self) -> String {
        declared_on(&self.element, self.name_end, &self.context)
    }
}

fn declared_on(element: &str, name_end: usize, context: &Context) -> String {
    let inherited = in_scope(context);
    let mut standalone = String::with_capacity(element.len());
    standalone.push_str(&element[..name_end]);
    for declaration in inherited {
        standalone.push_str(" xmlns");
        if !declaration.prefix.is_empty() {
            standalone.push(':');
            standalone.push_str(&declaration.prefix);
        }
        standalone.push_str("=\"");
        standalone.push_str(&declaration.value);
        standalone.push('"');
    }
    standalone.push_str(&element[name_end..]);
    standalone
}

impl PartialEq for Fragment {
    fn eq(&self, other: &Self) -> bool {
        self.render() == other.render()
    }
}

impl Eq for Fragment {}

impl fmt::Debug for Fragment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.render().fmt(f)
    }
}

/// Capture elements in document order, sharing their ancestors' declarations.
pub(crate) fn fragments(xml: &str, spans: &[Range<usize>]) -> Result<Vec<Fragment>, SamlError> {
    let starts: Vec<_> = spans.iter().map(|span| span.start).collect();
    spans
        .iter()
        .zip(contexts(xml, &starts)?)
        .map(|(span, context)| {
            let (element, name_end) = element_at(xml, span.clone())?;
            Ok(Fragment {
                element: element.to_owned(),
                name_end,
                context,
                xml: OnceLock::new(),
            })
        })
        .collect()
}

fn element_at(xml: &str, span: Range<usize>) -> Result<(&str, usize), SamlError> {
    let element = xml
        .get(span)
        .ok_or_else(|| SamlError::Xml("element is outside the document".into()))?;
    let name_end = element
        .find(|ch: char| ch.is_ascii_whitespace() || ch == '/' || ch == '>')
        .ok_or_else(|| SamlError::Xml("element start tag is incomplete".into()))?;
    Ok((element, name_end))
}

fn contexts(xml: &str, starts: &[usize]) -> Result<Vec<Context>, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut ancestors: Vec<Declarations> = Vec::new();
    let mut found = Vec::with_capacity(starts.len());
    while let Some(&start) = starts.get(found.len()) {
        let before = reader.buffer_position() as usize;
        let event = reader
            .read_event()
            .map_err(|err| SamlError::Xml(err.to_string()))?;
        let after = reader.buffer_position() as usize;
        let here = |start: &usize| (before..after).contains(start);
        match event {
            Event::Start(element) => {
                let own = declarations(&element)?;
                while starts.get(found.len()).is_some_and(here) {
                    found.push(Context {
                        ancestors: ancestors.clone(),
                        own: Arc::clone(&own),
                    });
                }
                ancestors.push(own);
            }
            Event::Empty(element) if here(&start) => {
                let own = declarations(&element)?;
                while starts.get(found.len()).is_some_and(here) {
                    found.push(Context {
                        ancestors: ancestors.clone(),
                        own: Arc::clone(&own),
                    });
                }
            }
            Event::End(_) => {
                ancestors.pop();
            }
            Event::DocType(_) => {
                return Err(SamlError::Xml("DOCTYPE is not allowed".into()));
            }
            Event::Eof => {
                return Err(SamlError::Xml("element is outside the document".into()));
            }
            Event::Empty(_)
            | Event::Text(_)
            | Event::CData(_)
            | Event::Comment(_)
            | Event::Decl(_)
            | Event::PI(_)
            | Event::GeneralRef(_) => {}
        }
    }
    Ok(found)
}

fn declarations(element: &BytesStart<'_>) -> Result<Declarations, SamlError> {
    let mut declared = Vec::new();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|err| SamlError::Xml(err.to_string()))?;
        let prefix = match attribute.key.as_namespace_binding() {
            Some(PrefixDeclaration::Default) => String::new(),
            Some(PrefixDeclaration::Named(prefix)) => prefix.to_string(),
            None => continue,
        };
        declared.push(Declaration {
            prefix,
            value: attribute.value.replace('"', "&quot;"),
        });
    }
    Ok(declared.into())
}

/// The innermost declaration of each prefix in `ancestors` that `own` does
/// not redeclare, without undeclarations.
fn in_scope(context: &Context) -> Vec<&Declaration> {
    let mut scope: Vec<&Declaration> = Vec::new();
    for declaration in context.ancestors.iter().flat_map(|level| level.iter()) {
        scope.retain(|known| known.prefix != declaration.prefix);
        scope.push(declaration);
    }
    scope.retain(|declaration| {
        !declaration.value.is_empty()
            && !context
                .own
                .iter()
                .any(|known| known.prefix == declaration.prefix)
    });
    scope
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::dom;

    fn first_grandchild(xml: &str) -> Result<String, SamlError> {
        let document = dom::parse(xml)?;
        let node = document
            .root
            .children
            .first()
            .and_then(|child| child.children.first())
            .ok_or_else(|| SamlError::Xml("fixture has no grandchild".into()))?;
        standalone_element(xml, node.start, node.end)
    }

    #[test]
    fn an_element_that_redeclares_every_inherited_prefix_is_unchanged() -> Result<(), SamlError> {
        let xml = r#"<b:Root xmlns:b="urn:b"><b:Mid><b:Leaf xmlns:b="urn:inner" b:id="1"/></b:Mid></b:Root>"#;
        assert_eq!(
            first_grandchild(xml)?,
            r#"<b:Leaf xmlns:b="urn:inner" b:id="1"/>"#
        );
        Ok(())
    }

    #[test]
    fn every_namespace_in_scope_is_declared_on_the_element() -> Result<(), SamlError> {
        let xml = r#"<a:Root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:unused="urn:unused"><a:Mid xmlns:c="urn:c"><b:Leaf c:id="1"><a:Inner/></b:Leaf></a:Mid></a:Root>"#;
        assert_eq!(
            first_grandchild(xml)?,
            r#"<b:Leaf xmlns:a="urn:a" xmlns:b="urn:b" xmlns:unused="urn:unused" xmlns:c="urn:c" c:id="1"><a:Inner/></b:Leaf>"#
        );
        Ok(())
    }

    #[test]
    fn a_prefix_used_only_in_a_qname_value_is_declared() -> Result<(), SamlError> {
        let xml = r#"<a:Root xmlns:a="urn:a" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema"><a:Mid><a:Value xsi:type="xs:string">v</a:Value></a:Mid></a:Root>"#;
        assert_eq!(
            first_grandchild(xml)?,
            r#"<a:Value xmlns:a="urn:a" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:string">v</a:Value>"#
        );
        Ok(())
    }

    #[test]
    fn an_undeclared_default_namespace_is_not_inherited() -> Result<(), SamlError> {
        let xml =
            r#"<a:Root xmlns="urn:default" xmlns:a="urn:a"><Mid xmlns=""><Leaf/></Mid></a:Root>"#;
        assert_eq!(first_grandchild(xml)?, r#"<Leaf xmlns:a="urn:a"/>"#);
        Ok(())
    }

    #[test]
    fn an_inherited_default_namespace_is_declared_on_the_element() -> Result<(), SamlError> {
        let xml = r#"<Root xmlns="urn:default"><Mid><Leaf id="1">text</Leaf></Mid></Root>"#;
        assert_eq!(
            first_grandchild(xml)?,
            r#"<Leaf xmlns="urn:default" id="1">text</Leaf>"#
        );
        Ok(())
    }

    #[test]
    fn the_innermost_ancestor_declaration_wins() -> Result<(), SamlError> {
        let xml = r#"<a:Root xmlns:a="urn:outer"><a:Mid xmlns:a='urn:"inner"'><a:Leaf/></a:Mid></a:Root>"#;
        assert_eq!(
            first_grandchild(xml)?,
            r#"<a:Leaf xmlns:a="urn:&quot;inner&quot;"/>"#
        );
        Ok(())
    }

    #[test]
    fn a_span_that_is_not_an_element_is_rejected() {
        let xml = r#"<a:Root xmlns:a="urn:a">text</a:Root>"#;
        assert!(matches!(
            standalone_element(xml, xml.len(), xml.len()),
            Err(SamlError::Xml(_))
        ));
    }

    #[test]
    fn siblings_share_declarations_until_xml_is_requested() -> Result<(), SamlError> {
        let xml = r#"<r xmlns:p="urn:example"><v><p:a/></v><v><p:b/></v><v xmlns:p="urn:example"><p:a/></v></r>"#;
        let document = dom::parse(xml)?;
        let spans: Vec<_> = document
            .root
            .children
            .iter()
            .map(|node| node.start..node.end)
            .collect();
        let batch = fragments(xml, &spans)?;
        let [first, second, local] = batch.as_slice() else {
            return Err(SamlError::Xml("expected three fragments".into()));
        };
        assert_eq!(first.element, "<v><p:a/></v>");
        assert_eq!(second.element, "<v><p:b/></v>");
        assert!(Arc::ptr_eq(
            &first.context.ancestors[0],
            &second.context.ancestors[0]
        ));
        assert_ne!(first, second);
        assert!(first.xml.get().is_none());
        assert_eq!(first.xml(), r#"<v xmlns:p="urn:example"><p:a/></v>"#);
        assert!(second.xml.get().is_none());
        assert_eq!(first, local);
        assert!(local.xml.get().is_none());
        Ok(())
    }
}
