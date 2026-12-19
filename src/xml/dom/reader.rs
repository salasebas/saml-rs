use std::borrow::Cow;
use std::io::BufRead;

use compact_str::CompactString;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, BytesText, Event};
use quick_xml::name::QName;
use quick_xml::utils::is_whitespace;
use quick_xml::Reader;

use super::element::{self, Element, StartTags};
use super::namespaces::NamespaceName;
use super::{check_xml_chars, is_xml_whitespace_char, ParseMode, QualifiedElement, XmlLimits};
use crate::error::{xml_err, ResourceLimit, SamlError};
use crate::xml::{name::is_ncname, utf8_bom_len};

const SIBLING_INDENT_LOOKAHEAD: usize = 256;

pub(crate) struct Roots<T> {
    pub(crate) elements: Vec<T>,
    outside_content: bool,
}

impl<T> Roots<T> {
    pub(crate) fn single(mut self) -> Result<T, SamlError> {
        if self.elements.len() > 1 {
            return Err(SamlError::xml("multiple document elements"));
        }
        let root = self
            .elements
            .pop()
            .ok_or_else(|| SamlError::xml("no document element"))?;
        if self.outside_content {
            return Err(outside_content_error());
        }
        Ok(root)
    }

    fn exterior_content(&mut self, mode: ParseMode) -> Result<(), SamlError> {
        match mode {
            ParseMode::Roots => {
                self.outside_content = true;
                Ok(())
            }
            ParseMode::Document | ParseMode::StandaloneElement | ParseMode::Fragment => {
                Err(outside_content_error())
            }
        }
    }
}

fn outside_content_error() -> SamlError {
    SamlError::xml("content is not allowed outside the document element")
}

pub(crate) fn parse_qualified_document(
    xml: &str,
    limits: XmlLimits,
) -> Result<QualifiedElement, SamlError> {
    qualified_roots(xml, limits, ParseMode::Document)?.single()
}

pub(crate) fn parse_qualified_roots(
    xml: &str,
    limits: XmlLimits,
) -> Result<Roots<QualifiedElement>, SamlError> {
    qualified_roots(xml, limits, ParseMode::Roots)
}

fn qualified_roots(
    xml: &str,
    limits: XmlLimits,
    mode: ParseMode,
) -> Result<Roots<QualifiedElement>, SamlError> {
    parse_roots_inner::<false, _, _>(
        xml,
        limits,
        mode,
        Option::unwrap_or_default,
        |name, namespace, value| (namespace, name.local_name().into_inner().into(), value),
    )
}

pub(super) fn parse_roots_inner<const SHALLOW: bool, N: Clone, A>(
    xml: &str,
    limits: XmlLimits,
    mode: ParseMode,
    mut element_namespace: impl FnMut(Option<NamespaceName>) -> N,
    attribute: impl Fn(QName<'_>, Option<NamespaceName>, CompactString) -> A,
) -> Result<Roots<Element<N, A>>, SamlError> {
    limits.check_input_bytes(xml.len())?;
    let bom_len = utf8_bom_len(xml);
    check_xml_chars(&xml[bom_len..])?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_comments = true;
    let mut tags = StartTags::new(xml, limits, mode);
    let mut last_start = None;
    let mut stack: Vec<Element<N, A>> = Vec::new();
    let mut roots = Roots {
        elements: Vec::with_capacity(1),
        outside_content: false,
    };
    let mut element_count = 0usize;
    let mut completed = None;

    loop {
        let before = bom_len + reader.buffer_position() as usize;
        let event = reader.read_event().map_err(xml_err)?;
        let after = bom_len + reader.buffer_position() as usize;
        if let Some(child) = completed.take().filter(|_| !SHALLOW || stack.len() <= 1) {
            match stack.last_mut() {
                None => roots.elements.push(child),
                Some(parent) if parent.children.is_empty() && matches!(event, Event::End(_)) => {
                    parent.children = vec![child];
                }
                Some(parent) => parent.children.push(child),
            }
        }
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                limits.count_element(&mut element_count)?;
                limits.check_depth(stack.len().saturating_add(1))?;
                last_start = Some((before, tags.scopes.cumulative_bytes()));
                let node = tags.read(e, before..after, &mut element_namespace, &attribute)?;
                if matches!(event, Event::Empty(_)) {
                    tags.scopes.end();
                    completed = Some(node);
                } else {
                    stack.push(node);
                }
            }
            Event::End(end) => {
                tags.scopes.end();
                let Some(mut node) = stack.pop() else {
                    continue;
                };
                let opening_end = node.end;
                node.end = after;
                let retain = !SHALLOW || stack.len() <= 1;
                if let Some(parent) = stack
                    .last_mut()
                    .filter(|_| last_start == Some((node.start, tags.scopes.cumulative_bytes())))
                {
                    let opening = &xml[node.start..opening_end];
                    let name = end.name();
                    let local = name.local_name().into_inner();
                    let mut indent = IndentRun::default();
                    let mut rest = &xml[after..];
                    loop {
                        let (gap, next) = indent.split(rest);
                        let Some((local_name, text, tail)) =
                            plain_sibling(next, opening, name, local)
                        else {
                            break;
                        };
                        if text.len() > limits.max_element_text_bytes {
                            break;
                        }
                        if !gap.is_empty() {
                            indent.record(&mut parent.text, gap, limits)?;
                        }
                        limits.count_element(&mut element_count)?;
                        let end = xml.len() - tail.len();
                        if !retain {
                            node.end = end;
                            rest = tail;
                            continue;
                        }
                        let start = xml.len() - next.len();
                        let sibling = Element {
                            namespace: node.namespace.clone(),
                            local_name: local_name.into(),
                            xsi_type: node.xsi_type.clone(),
                            attrs: node.attrs.clone(),
                            text: text.into(),
                            children: Vec::new(),
                            start,
                            end,
                        };
                        parent.children.push(node);
                        node = sibling;
                        rest = tail;
                    }
                    indent.flush(&mut parent.text);
                    reader.stream().consume(node.end - after);
                }
                completed = Some(node);
            }
            Event::Text(e) => {
                if e.contains("]]>") {
                    return Err(SamlError::xml("`]]>` is not allowed in text"));
                }
                if let Some(top) = stack.last_mut() {
                    checked_append_text(&mut top.text, &e.xml10_content(), limits)?;
                } else if !is_xml_whitespace(e.as_ref()) {
                    roots.exterior_content(mode)?;
                }
            }
            Event::CData(e) => {
                if let Some(top) = stack.last_mut() {
                    checked_append_text(&mut top.text, &e.xml10_content(), limits)?;
                } else {
                    roots.exterior_content(mode)?;
                }
            }
            Event::GeneralRef(e) => {
                if let Some(top) = stack.last_mut() {
                    push_general_ref(&mut top.text, &e, limits)?;
                } else {
                    roots.exterior_content(mode)?;
                }
            }
            Event::DocType(_) => {
                return Err(SamlError::xml("DOCTYPE is not allowed"));
            }
            Event::PI(instruction) if instruction.target() == "xml-stylesheet" => {
                return Err(SamlError::xml(
                    "xml-stylesheet processing instructions are not allowed",
                ));
            }
            Event::Decl(_) if before != bom_len => {
                return Err(SamlError::xml(
                    "an XML declaration is allowed only at the start of the input",
                ));
            }
            Event::Decl(declaration) => match mode {
                ParseMode::Document | ParseMode::StandaloneElement | ParseMode::Roots => {
                    element::validate_declaration(&declaration)?;
                }
                ParseMode::Fragment => {}
            },
            Event::PI(instruction) if instruction.target().eq_ignore_ascii_case("xml") => {
                return Err(SamlError::xml(format!(
                    "processing instruction target `{}` is reserved",
                    instruction.target()
                )));
            }
            Event::PI(instruction) if !is_ncname(instruction.target()) => {
                return Err(SamlError::xml(
                    "processing instruction target must be an XML NCName",
                ));
            }
            Event::Eof => match stack.last() {
                Some(node) => {
                    return Err(SamlError::xml(format!(
                        "element `{}` is not closed",
                        node.local_name
                    )));
                }
                None => break,
            },
            Event::Comment(_) | Event::PI(_) => {}
        }
    }

    Ok(roots)
}

#[derive(Default)]
struct IndentRun<'a> {
    raw: &'a str,
    normalized: Cow<'a, str>,
    count: usize,
}

impl<'a> IndentRun<'a> {
    fn split(&self, input: &'a str) -> (&'a str, &'a str) {
        if let Some(next) = input
            .strip_prefix(self.raw)
            .filter(|next| next.starts_with('<'))
        {
            return (self.raw, next);
        }
        let len = input
            .bytes()
            .take(SIBLING_INDENT_LOOKAHEAD)
            .take_while(|&byte| is_whitespace(byte))
            .count();
        input.split_at(len)
    }

    fn record(
        &mut self,
        parent: &mut CompactString,
        gap: &'a str,
        limits: XmlLimits,
    ) -> Result<(), SamlError> {
        if gap != self.raw {
            self.flush(parent);
            self.raw = gap;
            let text = if gap.starts_with("\r\n") {
                &gap[1..]
            } else {
                gap
            };
            self.normalized = BytesText::from_escaped(text).xml10_content();
        }
        self.count += 1;
        check_text_limit(parent, self.normalized.len() * self.count, limits)
    }

    fn flush(&mut self, target: &mut CompactString) {
        if self.count == 0 {
            return;
        }
        let len = self.normalized.len() * self.count;
        if target.is_empty() && len > target.capacity() {
            *target = self.normalized.repeat(self.count).into();
        } else {
            target.reserve(len);
            for _ in 0..self.count {
                target.push_str(&self.normalized);
            }
        }
        self.count = 0;
    }
}

// Reader::stream advances the input offset without changing quick-xml's
// element stack. After End we can consume whole siblings in the same scope
// if their prefix and raw attributes match and no namespace budget changed.
// Leave markup, references, line ends and `]]>` in child text to quick-xml.
fn plain_sibling<'a>(
    input: &'a str,
    opening: &str,
    name: QName<'a>,
    local: &'a str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let (qualified, local, body) = if let Some(body) = input.strip_prefix(opening) {
        (name.into_inner(), local, body)
    } else {
        let rest = input.strip_prefix('<')?;
        if rest.starts_with('/') {
            return None;
        }
        let end = rest
            .bytes()
            .position(|byte| is_whitespace(byte) || byte == b'>')?;
        let (candidate, rest) = rest.split_at(end);
        let body = rest.strip_prefix(&opening[1 + name.into_inner().len()..])?;
        let (local, prefix) = QName(candidate).decompose();
        if prefix != name.prefix() || !is_ncname(local.into_inner()) {
            return None;
        }
        (candidate, local.into_inner(), body)
    };
    let end = body
        .bytes()
        .position(|byte| matches!(byte, b'<' | b'&' | b'\r' | b']'))?;
    let (text, rest) = body.split_at(end);
    let (closing, tail) = rest.split_at_checked(qualified.len() + 3)?;
    match closing.as_bytes() {
        [b'<', b'/', name @ .., b'>'] if name == qualified.as_bytes() => Some((local, text, tail)),
        _ => None,
    }
}

fn check_text_limit(target: &str, additional: usize, limits: XmlLimits) -> Result<(), SamlError> {
    if target
        .len()
        .checked_add(additional)
        .is_none_or(|len| len > limits.max_element_text_bytes)
    {
        return Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlElementTextBytes,
            maximum: limits.max_element_text_bytes,
        });
    }
    Ok(())
}

fn checked_append_text(
    target: &mut CompactString,
    text: &str,
    limits: XmlLimits,
) -> Result<(), SamlError> {
    check_text_limit(target, text.len(), limits)?;
    target.push_str(text);
    Ok(())
}

fn is_xml_whitespace(text: &str) -> bool {
    text.chars().all(is_xml_whitespace_char)
}

fn push_general_ref(
    text_content: &mut CompactString,
    e: &BytesRef,
    limits: XmlLimits,
) -> Result<(), SamlError> {
    if let Some(ch) = e.resolve_char_ref().map_err(xml_err)? {
        let mut buf = [0; 4];
        let text = ch.encode_utf8(&mut buf);
        check_xml_chars(text)?;
        checked_append_text(text_content, text, limits)?;
        return Ok(());
    }

    let entity = e.as_ref();
    let resolved = resolve_predefined_entity(entity)
        .ok_or_else(|| SamlError::xml(format!("unrecognized entity `{entity}`")))?;
    checked_append_text(text_content, resolved, limits)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::IndentRun;
    use crate::error::{ResourceLimit, SamlError};
    use crate::xml::dom::{parse_document, parse_qualified_document, XmlLimits};

    #[cfg(crypto)]
    #[test]
    fn shallow_read_validates_discarded_descendants() -> Result<(), Box<dyn std::error::Error>> {
        use crate::xml::dom::parse_shallow_document;

        let xml = "<r xmlns:p='urn:x'><a>x<p:v>1</p:v> <p:v>2</p:v>y</a><key><k/></key></r>";
        let limits = XmlLimits::default();
        let shallow = parse_shallow_document(xml, limits)?;
        let full = parse_document(xml, limits)?.root;
        assert_eq!(shallow.children.len(), 2);
        for (child, expected) in shallow.children.iter().zip(&full.children) {
            assert!(child.children.is_empty());
            assert_eq!(child.local_name, expected.local_name);
            assert_eq!(child.text, expected.text);
            assert_eq!(child.start..child.end, expected.start..expected.end);
        }

        for input in ["<r><a><v/><p:v/></a></r>", "<r><a/><key><k></key></r>"] {
            let expected = parse_document(input, limits)
                .err()
                .ok_or("full read accepted malformed XML")?;
            let actual = parse_shallow_document(input, limits)
                .err()
                .ok_or("shallow read accepted malformed XML")?;
            assert!(matches!(actual, SamlError::Xml { .. }));
            assert_eq!(actual.to_string(), expected.to_string());
        }

        for (input, limits, expected, maximum) in [
            (
                xml,
                XmlLimits {
                    max_elements: 3,
                    ..limits
                },
                ResourceLimit::XmlElements,
                3,
            ),
            (
                xml,
                XmlLimits {
                    max_depth: 2,
                    ..limits
                },
                ResourceLimit::XmlDepth,
                2,
            ),
            (
                "<r><a>x<v>1</v>  <v>2</v></a></r>",
                XmlLimits {
                    max_element_text_bytes: 2,
                    max_elements: 3,
                    ..limits
                },
                ResourceLimit::XmlElementTextBytes,
                2,
            ),
        ] {
            for result in [
                parse_document(input, limits).map(|doc| doc.root),
                parse_shallow_document(input, limits),
            ] {
                assert!(
                    matches!(result, Err(SamlError::LimitExceeded { limit, maximum: cap }) if limit == expected && cap == maximum)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn sibling_lookahead_stops_after_256_whitespace_bytes() {
        let indent = IndentRun::default();
        let exact = format!("{}<v>", " ".repeat(256));
        let longer = format!(" {exact}");
        assert_eq!(indent.split(&exact).1, "<v>");
        assert_eq!(indent.split(&longer).1, " <v>");
    }

    #[test]
    fn indented_siblings_share_attributes_and_keep_their_source_offsets(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = concat!(
            "\u{feff}<r><v xml:lang='en'>x</v>\n  ",
            "<v xml:lang='en'>四</v>\r\n\t<v xml:lang='en'>z</v></r>",
        );
        let limits = XmlLimits {
            max_element_text_bytes: 5,
            ..XmlLimits::default()
        };
        let root = parse_qualified_document(xml, limits)?;
        let starts: Vec<_> = root.descendants().map(|node| node.start).collect();
        assert_eq!(starts, [3, 6, 31, 58]);
        assert_eq!(root.text, "\n  \n\t");
        let values = &root.children;
        assert!(Arc::ptr_eq(&values[0].attrs, &values[1].attrs));
        assert!(Arc::ptr_eq(&values[1].attrs, &values[2].attrs));
        Ok(())
    }

    #[test]
    fn the_parent_text_limit_applies_before_counting_the_next_sibling(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let limits = XmlLimits {
            max_element_text_bytes: 2,
            max_elements: 3,
            ..XmlLimits::default()
        };
        parse_document("<r>x<v>1</v>\r\n<v>2</v></r>", limits)?;
        for xml in [
            "<r>x<v>1</v>\r\n<v>2</v> <v>3</v></r>",
            "<r>x<v>1</v>\r\n<v>2</v>\r\n<v>3</v></r>",
        ] {
            assert!(matches!(
                parse_document(xml, limits),
                Err(SamlError::LimitExceeded {
                    limit: ResourceLimit::XmlElementTextBytes,
                    maximum: 2,
                })
            ));
        }
        Ok(())
    }
}
