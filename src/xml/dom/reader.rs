use std::io::BufRead;

use compact_str::CompactString;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, Event};
use quick_xml::name::QName;
use quick_xml::Reader;

use super::element::{self, Element, StartTags};
use super::namespaces::NamespaceName;
use super::{check_xml_chars, is_xml_whitespace_char, ParseMode, QualifiedElement, XmlLimits};
use crate::error::{xml_err, ResourceLimit, SamlError};
use crate::xml::{name::is_ncname, utf8_bom_len};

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
    let no_namespace = NamespaceName::from("");
    parse_roots_inner(
        xml,
        limits,
        mode,
        |namespace| namespace.unwrap_or_else(|| no_namespace.clone()),
        |name, namespace, value| (namespace, name.local_name().into_inner().into(), value),
    )
}

pub(super) fn parse_roots_inner<N: Clone, A>(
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
    let mut bytes_before_start = tags.scopes.cumulative_bytes();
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
        if let Some(child) = completed.take() {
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
                bytes_before_start = tags.scopes.cumulative_bytes();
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
                if let Some(parent) = stack.last_mut().filter(|_| {
                    node.children.is_empty() && tags.scopes.cumulative_bytes() == bytes_before_start
                }) {
                    let opening = &xml[node.start..opening_end];
                    let name = end.name();
                    let local = name.local_name().into_inner();
                    let mut rest = &xml[after..];
                    while let Some((local_name, text, tail)) =
                        plain_sibling(rest, opening, name, local)
                    {
                        if text.len() > limits.max_element_text_bytes {
                            break;
                        }
                        limits.count_element(&mut element_count)?;
                        let start = xml.len() - rest.len();
                        let sibling = Element {
                            namespace: node.namespace.clone(),
                            local_name: local_name.into(),
                            xsi_type: node.xsi_type.clone(),
                            attrs: node.attrs.clone(),
                            text: text.into(),
                            children: Vec::new(),
                            start,
                            end: xml.len() - tail.len(),
                        };
                        parent.children.push(node);
                        node = sibling;
                        rest = tail;
                    }
                    reader.stream().consume(xml.len() - rest.len() - after);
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

// Reader::stream advances the input offset without changing quick-xml's
// element stack. After End we can consume whole siblings in the same scope
// if their prefix and raw attributes match and no namespace budget changed.
// Leave markup, references, line ending normalization and `]]>` to quick-xml.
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
        let end = rest
            .bytes()
            .position(|byte| quick_xml::utils::is_whitespace(byte) || byte == b'>')?;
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

fn checked_append_text(
    target: &mut CompactString,
    text: &str,
    limits: XmlLimits,
) -> Result<(), SamlError> {
    let next_len =
        target
            .len()
            .checked_add(text.len())
            .ok_or_else(|| SamlError::LimitExceeded {
                limit: ResourceLimit::XmlElementTextBytes,
                maximum: limits.max_element_text_bytes,
            })?;
    if next_len > limits.max_element_text_bytes {
        return Err(SamlError::LimitExceeded {
            limit: ResourceLimit::XmlElementTextBytes,
            maximum: limits.max_element_text_bytes,
        });
    }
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
