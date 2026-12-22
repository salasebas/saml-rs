use std::fmt;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use quick_xml::events::{BytesStart, Event};
use quick_xml::name::PrefixDeclaration;
use quick_xml::Reader;

use crate::error::{xml_err, SamlError};
use crate::xml::utf8_bom_len;

struct Declaration {
    prefix: String,
    value: String,
}

impl Declaration {
    fn serialized_len(&self) -> usize {
        " xmlns=\"\"".len()
            + usize::from(!self.prefix.is_empty())
            + self.prefix.len()
            + self.value.len()
    }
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
/// `start..end` is the span of one element, as the DOM parser reports it.
///
/// # Errors
///
/// Returns [`SamlError::Xml`] when `xml` is malformed or `start` is not in a
/// start tag of it.
pub(crate) fn standalone_element(xml: &str, start: usize, end: usize) -> Result<String, SamlError> {
    let (element, name_end, context) = standalone_parts(xml, start..end)?;
    Ok(declared_on(
        element,
        name_end,
        in_scope(&context).iter().copied(),
    ))
}

fn standalone_parts(xml: &str, span: Range<usize>) -> Result<(&str, usize, Context), SamlError> {
    let context = contexts(xml, &[span.start])?
        .pop()
        .ok_or_else(|| SamlError::xml("element is outside the document"))?;
    let (element, name_end) = element_at(xml, span)?;
    Ok((element, name_end, context))
}

#[cfg(crypto)]
pub(crate) fn write_standalone_element(
    xml: &str,
    span: Range<usize>,
    write: impl FnMut(&str),
) -> Result<(), SamlError> {
    let (element, name_end, context) = standalone_parts(xml, span)?;
    write_declared_on(element, name_end, in_scope(&context).iter().copied(), write);
    Ok(())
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
        declared_on(
            &self.element,
            self.name_end,
            in_scope(&self.context).iter().copied(),
        )
    }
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

#[derive(Debug)]
pub(crate) struct FragmentRoot {
    pub(crate) span: Range<usize>,
    pub(crate) depth: usize,
}

#[derive(Debug)]
pub(crate) struct FragmentIndex {
    pub(crate) ancestors: Vec<usize>,
    pub(crate) roots: Vec<FragmentRoot>,
}

impl FragmentIndex {
    fn contexts(&self, xml: &str, starts: &[usize]) -> Result<Vec<Context>, SamlError> {
        let mut found = Vec::with_capacity(starts.len());
        let mut ancestors = Vec::new();
        while let Some(&start) = starts.get(found.len()) {
            let index = self.roots.partition_point(|root| root.span.end <= start);
            let root = self
                .roots
                .get(index)
                .filter(|root| root.span.contains(&start))
                .ok_or_else(|| SamlError::xml("element is outside the selected subtrees"))?;
            for &offset in self.ancestors.iter().take(root.depth).skip(ancestors.len()) {
                let Event::Start(element) = Reader::from_str(&xml[offset..])
                    .read_event()
                    .map_err(xml_err)?
                else {
                    return Err(SamlError::xml("expected an ancestor start tag"));
                };
                ancestors.push(declarations(&element)?);
            }
            let count = starts.partition_point(|&offset| offset < root.span.end);
            scan_contexts(
                &xml[root.span.clone()],
                root.span.start,
                &starts[..count],
                ancestors[..root.depth].to_vec(),
                &mut found,
            )?;
        }
        Ok(found)
    }
}

/// Capture fragments in the requested order, sharing ancestor declarations.
pub(crate) fn fragments(
    xml: &str,
    spans: &[Range<usize>],
    index: Option<&FragmentIndex>,
) -> Result<Vec<Fragment>, SamlError> {
    let mut order: Vec<usize> = (0..spans.len()).collect();
    order.sort_by_key(|&index| spans[index].start);
    let starts: Vec<usize> = order.iter().map(|&index| spans[index].start).collect();
    let captured = match index {
        Some(index) => index.contexts(xml, &starts)?,
        None => contexts(xml, &starts)?,
    };
    let mut ordered: Vec<_> = order.into_iter().zip(captured).collect();
    ordered.sort_unstable_by_key(|(index, _)| *index);
    spans
        .iter()
        .zip(ordered.into_iter().map(|(_, context)| context))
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
        .ok_or_else(|| SamlError::xml("element is outside the document"))?;
    Ok((element, name_end(element)?))
}

fn name_end(element: &str) -> Result<usize, SamlError> {
    element
        .find(|ch: char| ch.is_ascii_whitespace() || ch == '/' || ch == '>')
        .ok_or_else(|| SamlError::xml("element start tag is incomplete"))
}

/// Return `element` with each of `bindings` declared on it, except a prefix
/// that `element` declares itself.
///
/// Each binding is a prefix, empty for the default namespace, and the
/// namespace URI it binds. An empty URI for the default namespace writes
/// `xmlns=""`.
///
/// # Errors
///
/// Returns [`SamlError::Xml`] when `element` does not start with an element.
#[cfg(any(crypto, test))]
pub(crate) fn with_namespace_declarations<'b>(
    element: &str,
    bindings: impl IntoIterator<Item = (&'b str, &'b str)>,
) -> Result<String, SamlError> {
    let own = match Reader::from_str(element).read_event().map_err(xml_err)? {
        Event::Start(start) | Event::Empty(start) => declarations(&start)?,
        Event::End(_)
        | Event::Text(_)
        | Event::CData(_)
        | Event::Comment(_)
        | Event::Decl(_)
        | Event::PI(_)
        | Event::DocType(_)
        | Event::GeneralRef(_)
        | Event::Eof => return Err(SamlError::xml("expected an element")),
    };
    let added: Vec<Declaration> = bindings
        .into_iter()
        .filter(|(prefix, _)| !own.iter().any(|known| known.prefix == *prefix))
        .map(|(prefix, uri)| Declaration {
            prefix: prefix.to_owned(),
            value: crate::binding::xml_escape(uri),
        })
        .collect();
    Ok(declared_on(element, name_end(element)?, added.iter()))
}

fn declared_on<'a>(
    element: &str,
    name_end: usize,
    declarations: impl Iterator<Item = &'a Declaration> + Clone,
) -> String {
    let added_len = declarations
        .clone()
        .map(Declaration::serialized_len)
        .sum::<usize>();
    let mut declared = String::with_capacity(element.len() + added_len);
    write_declared_on(element, name_end, declarations, |part| {
        declared.push_str(part)
    });
    declared
}

fn write_declared_on<'a>(
    element: &str,
    name_end: usize,
    declarations: impl Iterator<Item = &'a Declaration>,
    mut write: impl FnMut(&str),
) {
    write(&element[..name_end]);
    for declaration in declarations {
        write(" xmlns");
        if !declaration.prefix.is_empty() {
            write(":");
            write(&declaration.prefix);
        }
        write("=\"");
        write(&declaration.value);
        write("\"");
    }
    write(&element[name_end..]);
}

fn contexts(xml: &str, starts: &[usize]) -> Result<Vec<Context>, SamlError> {
    let mut found = Vec::with_capacity(starts.len());
    scan_contexts(xml, utf8_bom_len(xml), starts, Vec::new(), &mut found)?;
    Ok(found)
}

fn scan_contexts(
    xml: &str,
    offset: usize,
    starts: &[usize],
    mut ancestors: Vec<Declarations>,
    found: &mut Vec<Context>,
) -> Result<(), SamlError> {
    let mut reader = Reader::from_str(xml);
    while let Some(&start) = starts.get(found.len()) {
        let before = offset + reader.buffer_position() as usize;
        let event = reader.read_event().map_err(xml_err)?;
        let after = offset + reader.buffer_position() as usize;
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
                return Err(SamlError::xml("DOCTYPE is not allowed"));
            }
            Event::Eof => {
                return Err(SamlError::xml("element is outside the document"));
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
    Ok(())
}

fn declarations(element: &BytesStart<'_>) -> Result<Declarations, SamlError> {
    let mut declared = Vec::new();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(xml_err)?;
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
        let document = dom::parse_document(xml, crate::XmlLimits::default())?;
        let node = document
            .root
            .children
            .first()
            .and_then(|child| child.children.first())
            .ok_or_else(|| SamlError::xml("fixture has no grandchild"))?;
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
    fn a_byte_order_mark_does_not_shift_the_element() -> Result<(), SamlError> {
        let xml = "\u{feff}<r xmlns:p=\"urn:outer\"><m><g><p:c xmlns:p=\"urn:inner\"/></g></m></r>";
        assert_eq!(
            first_grandchild(xml)?,
            r#"<g xmlns:p="urn:outer"><p:c xmlns:p="urn:inner"/></g>"#
        );
        Ok(())
    }

    #[test]
    fn added_declarations_skip_the_prefixes_the_element_declares() -> Result<(), SamlError> {
        assert_eq!(
            with_namespace_declarations(
                r#"<c:Leaf xmlns:d="urn:d:own" c:id="1"/>"#,
                [
                    ("c", "urn:c"),
                    ("d", "urn:d:wrapper"),
                    ("", ""),
                    ("q", r#"urn:"q"&<"#),
                ],
            )?,
            r#"<c:Leaf xmlns:c="urn:c" xmlns="" xmlns:q="urn:&quot;q&quot;&amp;&lt;" xmlns:d="urn:d:own" c:id="1"/>"#
        );
        Ok(())
    }

    #[test]
    fn several_elements_are_returned_in_the_order_of_their_spans() -> Result<(), SamlError> {
        let xml = concat!(
            r#"<a:Root xmlns:a="urn:a">"#,
            r#"<a:Mid xmlns:x="urn:one"><a:V><x:G/></a:V></a:Mid>"#,
            r#"<a:Mid xmlns:x="urn:two"><a:V><x:G/></a:V></a:Mid>"#,
            "</a:Root>",
        );
        let document = dom::parse_document(xml, crate::XmlLimits::default())?;
        let [first, second] = document.root.children.as_slice() else {
            return Err(SamlError::xml("fixture has two children"));
        };
        let value = |mid: &dom::Node| mid.children.first().map(|value| value.start..value.end);
        let spans = [
            value(second).ok_or_else(|| SamlError::xml("missing value"))?,
            value(first).ok_or_else(|| SamlError::xml("missing value"))?,
            first.start..first.end,
        ];

        assert_eq!(
            fragments(xml, &spans, None)?
                .iter()
                .map(Fragment::xml)
                .collect::<Vec<_>>(),
            [
                r#"<a:V xmlns:a="urn:a" xmlns:x="urn:two"><x:G/></a:V>"#,
                r#"<a:V xmlns:a="urn:a" xmlns:x="urn:one"><x:G/></a:V>"#,
                r#"<a:Mid xmlns:a="urn:a" xmlns:x="urn:one"><a:V><x:G/></a:V></a:Mid>"#,
            ]
        );
        Ok(())
    }

    #[test]
    fn a_span_that_is_not_an_element_is_rejected() {
        let xml = r#"<a:Root xmlns:a="urn:a">text</a:Root>"#;
        assert!(matches!(
            standalone_element(xml, xml.len(), xml.len()),
            Err(SamlError::Xml { .. })
        ));
    }

    #[test]
    fn siblings_share_declarations_until_xml_is_requested() -> Result<(), Box<dyn std::error::Error>>
    {
        let xml = r#"<r xmlns:p="urn:example"><v><p:a/></v><v><p:b/></v><v xmlns:p="urn:example"><p:a/></v></r>"#;
        let document = dom::parse_document(xml, crate::XmlLimits::default())?;
        let spans: Vec<_> = document
            .root
            .children
            .iter()
            .map(|node| node.start..node.end)
            .collect();
        let batch = fragments(xml, &spans, None)?;
        let [first, second, local] = batch.as_slice() else {
            return Err("expected three fragments".into());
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
