//! Minimal read-only XML DOM built on quick-xml.
//!
//! Nodes carry their source byte span so the extractor can return the exact
//! original substring for `context` fields (avoiding any re-serialisation /
//! canonicalisation concerns — verification is delegated to bergshamra).

mod namespaces;

pub(crate) use namespaces::{NamespaceName, Scopes};

use crate::error::SamlError;
use crate::xml::is_xml_char;
use crate::xml::name::is_ncname;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::name::{
    Namespace, NamespaceError, NamespaceResolver, Prefix, PrefixDeclaration, QName, ResolveResult,
};
use quick_xml::{Reader, XmlVersion};

/// Default maximum XML bytes accepted before DOM construction.
pub const DEFAULT_XML_MAX_BYTES: usize = 1024 * 1024;
/// Default maximum nested element depth accepted before DOM construction.
pub const DEFAULT_XML_MAX_DEPTH: usize = 1024;
/// Default maximum element nodes accepted before DOM construction.
pub const DEFAULT_XML_MAX_NODES: usize = 50_000;
/// Default maximum attributes accepted on one element.
pub const DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT: usize = 64;
/// Default maximum decoded bytes accepted for one attribute value.
pub const DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES: usize = 16 * 1024;
/// Default maximum decoded direct text bytes accepted for one element.
pub const DEFAULT_XML_MAX_TEXT_BYTES: usize = DEFAULT_XML_MAX_BYTES;

const XML_LIMIT_EXCEEDED: &str = "ERR_XML_LIMIT_EXCEEDED";
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// Resource limits enforced while parsing XML into the local DOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlLimits {
    /// Maximum input bytes accepted before parsing.
    ///
    /// The parser also counts against this number the decoded bytes of a
    /// namespace name that the document writes with a character or entity
    /// reference or with a literal tab, line feed, or carriage return, or
    /// that holds a quotation mark: once for each element and
    /// attribute name in its namespace, and, while it is the default
    /// namespace, once for each element in its scope that declares a
    /// namespace.
    ///
    /// It also counts the prefix and namespace name of a binding once for
    /// each element that uses the binding in its name or in an attribute
    /// name, when an ancestor declares it and the element's parent does not
    /// use it. Exclusive canonicalization writes the declaration again on each
    /// such element.
    pub max_bytes: usize,
    /// Maximum nested element depth.
    pub max_depth: usize,
    /// Maximum element nodes in the document.
    pub max_nodes: usize,
    /// Maximum attributes on one element.
    ///
    /// The DOM parser and protocol-profile validation also use this number as
    /// the maximum namespace bindings allowed in scope at once.
    pub max_attributes_per_element: usize,
    /// Maximum decoded bytes for one attribute value.
    ///
    /// The parser also uses this number as the maximum total bytes of the
    /// prefixes and namespace names declared on one element and its
    /// ancestors.
    pub max_attribute_value_bytes: usize,
    /// Maximum decoded direct text bytes for one element.
    pub max_text_bytes: usize,
}

impl XmlLimits {
    /// Disable parser resource limits. Intended only for trusted local input.
    pub const fn unbounded() -> Self {
        Self {
            max_bytes: usize::MAX,
            max_depth: usize::MAX,
            max_nodes: usize::MAX,
            max_attributes_per_element: usize::MAX,
            max_attribute_value_bytes: usize::MAX,
            max_text_bytes: usize::MAX,
        }
    }

    pub(crate) fn check_input_bytes(self, len: usize) -> Result<(), SamlError> {
        if len > self.max_bytes {
            return Err(limit_exceeded("max XML bytes", self.max_bytes));
        }
        Ok(())
    }

    pub(crate) fn count_element(self, count: &mut usize) -> Result<(), SamlError> {
        *count = count
            .checked_add(1)
            .ok_or_else(|| limit_exceeded("max XML nodes", self.max_nodes))?;
        if *count > self.max_nodes {
            return Err(limit_exceeded("max XML nodes", self.max_nodes));
        }
        Ok(())
    }

    pub(crate) fn check_depth(self, depth: usize) -> Result<(), SamlError> {
        if depth > self.max_depth {
            return Err(limit_exceeded("max XML depth", self.max_depth));
        }
        Ok(())
    }

    pub(crate) fn checked_depth(self, depth: usize) -> Result<usize, SamlError> {
        let depth = depth
            .checked_add(1)
            .ok_or_else(|| limit_exceeded("max XML depth", self.max_depth))?;
        self.check_depth(depth)?;
        Ok(depth)
    }
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_XML_MAX_BYTES,
            max_depth: DEFAULT_XML_MAX_DEPTH,
            max_nodes: DEFAULT_XML_MAX_NODES,
            max_attributes_per_element: DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT,
            max_attribute_value_bytes: DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES,
            max_text_bytes: DEFAULT_XML_MAX_TEXT_BYTES,
        }
    }
}

/// A parsed XML element.
#[derive(Debug, Clone)]
pub struct Node {
    /// Local element name (namespace prefix stripped).
    pub local_name: String,
    /// The attributes in no namespace, as `(name, unescaped-value)` pairs.
    /// A prefixed attribute is in a namespace and is left out, as is a
    /// namespace declaration (`xmlns` or `xmlns:prefix`), which is not an
    /// attribute.
    pub attrs: Vec<(String, String)>,
    /// Child elements in document order.
    pub children: Vec<Node>,
    /// Concatenated direct text content (unescaped).
    pub text: String,
    /// Byte offset of the element's opening `<` in the source.
    pub start: usize,
    /// Byte offset just past the element's closing `>` in the source.
    pub end: usize,
}

impl Node {
    /// Direct children matching a local name, in document order.
    pub(crate) fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children
            .iter()
            .filter(move |child| child.local_name == name)
    }

    /// First direct child matching a local name.
    #[cfg(crypto)]
    pub(crate) fn child_named(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.local_name == name)
    }

    /// Look up an attribute in no namespace by name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A parsed document (its single root element).
#[derive(Debug, Clone)]
pub struct Document {
    /// Document (root) element.
    pub root: Node,
}

fn local_name_str(name: QName) -> String {
    name.local_name().into_inner().to_owned()
}

pub(crate) fn limit_exceeded(limit: &str, max: usize) -> SamlError {
    SamlError::Invalid(format!("{XML_LIMIT_EXCEEDED}: {limit} exceeded ({max})"))
}

fn checked_append_text(
    target: &mut String,
    text: &str,
    limits: XmlLimits,
) -> Result<(), SamlError> {
    let next_len = target
        .len()
        .checked_add(text.len())
        .ok_or_else(|| limit_exceeded("max XML text bytes", limits.max_text_bytes))?;
    if next_len > limits.max_text_bytes {
        return Err(limit_exceeded("max XML text bytes", limits.max_text_bytes));
    }
    target.push_str(text);
    Ok(())
}

fn check_xml_chars(text: &str) -> Result<(), SamlError> {
    match text.chars().find(|&ch| !is_xml_char(ch)) {
        Some(ch) => Err(SamlError::Xml(format!(
            "character U+{:04X} is not allowed in XML",
            u32::from(ch)
        ))),
        None => Ok(()),
    }
}

fn check_qname(name: &str) -> Result<(), SamlError> {
    if name.splitn(2, ':').all(is_ncname) {
        Ok(())
    } else {
        Err(SamlError::Xml(format!(
            "`{name}` is not a qualified XML name"
        )))
    }
}

fn check_attribute_separation(attributes: &str) -> Result<(), SamlError> {
    let mut open_quote = None;
    let mut after_value = false;
    for ch in attributes.chars() {
        if after_value && !is_xml_whitespace_char(ch) {
            return Err(SamlError::Xml(
                "attributes must be separated by whitespace".into(),
            ));
        }
        after_value = false;
        match open_quote {
            Some(quote) if ch == quote => {
                open_quote = None;
                after_value = true;
            }
            Some(_) => {}
            None if matches!(ch, '"' | '\'') => open_quote = Some(ch),
            None => {}
        }
    }
    Ok(())
}

fn check_prefix_declared(resolved: &ResolveResult<'_>, mode: ParseMode) -> Result<(), SamlError> {
    match (resolved, mode) {
        (ResolveResult::Unknown(prefix), ParseMode::Document | ParseMode::Roots) => Err(
            SamlError::Xml(format!("namespace prefix `{prefix}` is not declared")),
        ),
        (ResolveResult::Unknown(_), ParseMode::Fragment)
        | (ResolveResult::Unbound | ResolveResult::Bound(_), _) => Ok(()),
    }
}

fn namespace_error(error: NamespaceError) -> SamlError {
    match error {
        NamespaceError::TooManyBindings(max) => {
            limit_exceeded("max XML namespace bindings in scope", max)
        }
        other => SamlError::Xml(other.to_string()),
    }
}

fn bind_namespace(
    resolver: &mut NamespaceResolver,
    declaration: PrefixDeclaration,
    namespace: &str,
) -> Result<(), SamlError> {
    if declaration == PrefixDeclaration::Default
        && matches!(namespace, XML_NAMESPACE | XMLNS_NAMESPACE)
    {
        return Err(SamlError::Xml(format!(
            "namespace `{namespace}` cannot be the default namespace"
        )));
    }
    if let (PrefixDeclaration::Named(prefix), "") = (declaration, namespace) {
        return Err(SamlError::Xml(format!(
            "namespace prefix `{prefix}` cannot be undeclared"
        )));
    }
    resolver
        .add(declaration, Namespace(namespace))
        .map_err(namespace_error)
}

fn read_element(
    e: &BytesStart,
    resolver: &mut NamespaceResolver,
    scopes: &mut Scopes,
    limits: XmlLimits,
    mode: ParseMode,
) -> Result<(String, Vec<(String, String)>), SamlError> {
    let level = resolver
        .level()
        .checked_add(1)
        .ok_or_else(|| namespace_error(NamespaceError::TooDeeplyNested(usize::from(u16::MAX))))?;
    resolver.set_level(level);
    scopes.begin();
    check_qname(e.name().into_inner())?;
    check_attribute_separation(e.attributes_raw())?;
    let attrs = read_attrs(e, resolver, scopes, limits)?;

    let (namespace, local_name) = resolver.resolve_element(e.name());
    check_prefix_declared(&namespace, mode)?;
    scopes.element(e.name().prefix().map(Prefix::into_inner))?;
    let mut expanded_names = Vec::with_capacity(attrs.len());
    for (name, _) in &attrs {
        if name.as_namespace_binding().is_some() {
            continue;
        }
        let (namespace, local_name) = resolver.resolve_attribute(*name);
        check_prefix_declared(&namespace, mode)?;
        scopes.attribute(name.prefix().map(Prefix::into_inner))?;
        let expanded_name = (local_name, namespace);
        if expanded_names.contains(&expanded_name) {
            return Err(SamlError::Xml(format!(
                "duplicate attribute `{}`",
                name.into_inner()
            )));
        }
        expanded_names.push(expanded_name);
    }

    Ok((
        local_name.into_inner().to_owned(),
        attrs
            .into_iter()
            .filter(|(name, _)| name.as_namespace_binding().is_none() && name.prefix().is_none())
            .map(|(name, value)| (local_name_str(name), value))
            .collect(),
    ))
}

fn read_attrs<'a>(
    e: &'a BytesStart,
    resolver: &mut NamespaceResolver,
    scopes: &mut Scopes,
    limits: XmlLimits,
) -> Result<Vec<(QName<'a>, String)>, SamlError> {
    let mut out = Vec::new();
    for attr in e.attributes() {
        if out.len() >= limits.max_attributes_per_element {
            return Err(limit_exceeded(
                "max XML attributes per element",
                limits.max_attributes_per_element,
            ));
        }
        let attr = attr.map_err(|err| SamlError::Xml(err.to_string()))?;
        check_qname(attr.key.into_inner())?;
        if attr.value.contains('<') {
            return Err(SamlError::Xml(
                "`<` is not allowed in an attribute value".into(),
            ));
        }
        let value = attr
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|err| SamlError::Xml(err.to_string()))?
            .into_owned();
        if value.len() > limits.max_attribute_value_bytes {
            return Err(limit_exceeded(
                "max XML attribute value bytes",
                limits.max_attribute_value_bytes,
            ));
        }
        check_xml_chars(&value)?;
        if let Some(declaration) = attr.key.as_namespace_binding() {
            bind_namespace(resolver, declaration, &value)?;
            scopes.declare(declaration, &value, &attr.value)?;
        }
        out.push((attr.key, value));
    }
    Ok(out)
}

fn find_lt(bytes: &[u8], before: usize, after: usize) -> usize {
    bytes[before..after]
        .iter()
        .position(|&b| b == b'<')
        .map(|p| before + p)
        .unwrap_or(before)
}

fn push_child(stack: &mut [Node], roots: &mut Vec<Node>, node: Node) {
    match stack.last_mut() {
        Some(parent) => parent.children.push(node),
        None => roots.push(node),
    }
}

#[derive(Clone, Copy)]
enum ParseMode {
    Document,
    Roots,
    Fragment,
}

fn is_xml_whitespace_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

pub(crate) fn is_xml_whitespace(text: &str) -> bool {
    text.chars().all(is_xml_whitespace_char)
}

fn reject_non_document_content(mode: ParseMode) -> Result<(), SamlError> {
    match mode {
        ParseMode::Document | ParseMode::Fragment => Err(SamlError::Xml(
            "content is not allowed outside the document element".into(),
        )),
        ParseMode::Roots => Ok(()),
    }
}

fn push_general_ref(node: &mut Node, e: BytesRef, limits: XmlLimits) -> Result<(), SamlError> {
    if let Some(ch) = e
        .resolve_char_ref()
        .map_err(|err| SamlError::Xml(err.to_string()))?
    {
        let mut buf = [0; 4];
        let text = ch.encode_utf8(&mut buf);
        check_xml_chars(text)?;
        checked_append_text(&mut node.text, text, limits)?;
        return Ok(());
    }

    let entity = e.as_ref();
    let resolved = resolve_predefined_entity(entity)
        .ok_or_else(|| SamlError::Xml(format!("unrecognized entity `{entity}`")))?;
    checked_append_text(&mut node.text, resolved, limits)?;
    Ok(())
}

/// Parse `xml` into a well-formed [`Document`] with one document element.
///
/// `xml` must also be namespace-well-formed: it declares every namespace
/// prefix it uses.
pub fn parse(xml: &str) -> Result<Document, SamlError> {
    parse_with_limits(xml, XmlLimits::default())
}

/// Parse `xml` into a well-formed [`Document`] with explicit resource limits.
pub fn parse_with_limits(xml: &str, limits: XmlLimits) -> Result<Document, SamlError> {
    parse_single_root(xml, limits, ParseMode::Document)
}

/// Parse one element cut out of a larger document, such as an extracted
/// `context` value. A namespace prefix it uses may be declared on an ancestor
/// that is not part of `xml`; every other [`parse_with_limits`] check applies.
pub(crate) fn parse_fragment_with_limits(
    xml: &str,
    limits: XmlLimits,
) -> Result<Document, SamlError> {
    parse_single_root(xml, limits, ParseMode::Fragment)
}

fn parse_single_root(xml: &str, limits: XmlLimits, mode: ParseMode) -> Result<Document, SamlError> {
    let mut roots = parse_roots_inner(xml, limits, mode)?;
    let root = match roots.len() {
        0 => return Err(SamlError::Xml("no document element".into())),
        1 => roots
            .pop()
            .ok_or_else(|| SamlError::Xml("no document element".into()))?,
        _ => return Err(SamlError::Xml("multiple document elements".into())),
    };
    Ok(Document { root })
}

/// Parse every top-level element (used to detect multiple root descriptors).
///
/// Each element must be well-formed and declare every namespace prefix it
/// uses.
pub fn parse_roots(xml: &str) -> Result<Vec<Node>, SamlError> {
    parse_roots_with_limits(xml, XmlLimits::default())
}

/// Parse every top-level element with explicit resource limits.
pub fn parse_roots_with_limits(xml: &str, limits: XmlLimits) -> Result<Vec<Node>, SamlError> {
    parse_roots_inner(xml, limits, ParseMode::Roots)
}

fn parse_roots_inner(
    xml: &str,
    limits: XmlLimits,
    mode: ParseMode,
) -> Result<Vec<Node>, SamlError> {
    limits.check_input_bytes(xml.len())?;
    check_xml_chars(xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_comments = true;
    let mut resolver = NamespaceResolver::default();
    resolver.set_max_namespace_bindings(limits.max_attributes_per_element);
    let mut scopes = Scopes::new(limits);
    let bytes = xml.as_bytes();
    let mut stack: Vec<Node> = Vec::new();
    let mut roots: Vec<Node> = Vec::new();
    let mut node_count = 0usize;

    loop {
        let before = reader.buffer_position() as usize;
        let event = reader
            .read_event()
            .map_err(|err| SamlError::Xml(err.to_string()))?;
        let after = reader.buffer_position() as usize;
        match event {
            Event::Start(e) => {
                limits.count_element(&mut node_count)?;
                limits.check_depth(stack.len().saturating_add(1))?;
                let start = find_lt(bytes, before, after);
                let (local_name, attrs) =
                    read_element(&e, &mut resolver, &mut scopes, limits, mode)?;
                stack.push(Node {
                    local_name,
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                    start,
                    end: 0,
                });
            }
            Event::Empty(e) => {
                limits.count_element(&mut node_count)?;
                limits.check_depth(stack.len().saturating_add(1))?;
                let start = find_lt(bytes, before, after);
                let (local_name, attrs) =
                    read_element(&e, &mut resolver, &mut scopes, limits, mode)?;
                let node = Node {
                    local_name,
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                    start,
                    end: after,
                };
                resolver.pop();
                scopes.end();
                push_child(&mut stack, &mut roots, node);
            }
            Event::End(_) => {
                resolver.pop();
                scopes.end();
                if let Some(mut node) = stack.pop() {
                    node.end = after;
                    push_child(&mut stack, &mut roots, node);
                }
            }
            Event::Text(e) => {
                if e.contains("]]>") {
                    return Err(SamlError::Xml("`]]>` is not allowed in text".into()));
                }
                if let Some(top) = stack.last_mut() {
                    checked_append_text(&mut top.text, &e.xml10_content(), limits)?;
                } else if !is_xml_whitespace(e.as_ref()) {
                    reject_non_document_content(mode)?;
                }
            }
            Event::CData(e) => {
                if let Some(top) = stack.last_mut() {
                    checked_append_text(&mut top.text, &e.xml10_content(), limits)?;
                } else {
                    reject_non_document_content(mode)?;
                }
            }
            Event::GeneralRef(e) => {
                if let Some(top) = stack.last_mut() {
                    push_general_ref(top, e, limits)?;
                } else {
                    reject_non_document_content(mode)?;
                }
            }
            // Hardening (adapted from openauth-saml): reject DTDs so the parser
            // can never be steered into entity-expansion / XXE territory.
            Event::DocType(_) => {
                return Err(SamlError::Xml("DOCTYPE is not allowed".into()));
            }
            Event::PI(instruction) if instruction.target() == "xml-stylesheet" => {
                return Err(SamlError::Xml(
                    "xml-stylesheet processing instructions are not allowed".into(),
                ));
            }
            Event::Decl(_) if before != 0 => {
                return Err(SamlError::Xml(
                    "an XML declaration is allowed only at the start of the input".into(),
                ));
            }
            Event::PI(instruction) if instruction.target().eq_ignore_ascii_case("xml") => {
                return Err(SamlError::Xml(format!(
                    "processing instruction target `{}` is reserved",
                    instruction.target()
                )));
            }
            Event::Eof => match stack.last() {
                Some(node) => {
                    return Err(SamlError::Xml(format!(
                        "element `{}` is not closed",
                        node.local_name
                    )));
                }
                None => break,
            },
            _ => {}
        }
    }

    Ok(roots)
}

#[cfg(test)]
mod tests;
