use std::borrow::Cow;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use compact_str::CompactString;
use quick_xml::events::attributes::{Attribute as XmlAttribute, Attributes};
use quick_xml::events::{BytesDecl, BytesStart};
use quick_xml::name::{
    Namespace, NamespaceError, NamespaceResolver, Prefix, PrefixDeclaration, QName,
};
use quick_xml::{utils::is_whitespace, XmlVersion};

use super::namespaces::{
    check_declaration, same_namespace, NamespaceName, Resolved, Scopes, XMLNS_NAMESPACE,
};
use super::{check_xml_chars, namespace_error, ParseMode, XmlLimits};
use crate::error::{xml_err, ResourceLimit, SamlError};
use crate::xml::name::{is_ncname, ExpandedName};

pub(crate) struct Element<N, A> {
    pub(crate) namespace: N,
    pub(crate) local_name: CompactString,
    pub(crate) xsi_type: Option<Arc<ExpandedName>>,
    pub(crate) attrs: Arc<[A]>,
    pub(crate) children: Vec<Self>,
    pub(crate) text: CompactString,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

pub(crate) type Node = Element<(), LocalAttribute>;
pub(crate) type QualifiedElement =
    Element<NamespaceName, (Option<NamespaceName>, CompactString, CompactString)>;

#[derive(Debug, Clone)]
pub(crate) struct LocalAttribute {
    pub(crate) name: CompactString,
    pub(crate) value: CompactString,
    pub(super) qualified: bool,
}

pub(super) fn local_attribute(
    name: QName<'_>,
    namespace: Option<NamespaceName>,
    value: CompactString,
) -> LocalAttribute {
    LocalAttribute {
        name: name.local_name().into_inner().into(),
        qualified: namespace.is_some() || name.prefix().is_some(),
        value,
    }
}

impl<N, A> Element<N, A> {
    /// This element and every element below it, in document order.
    pub(crate) fn descendants(&self) -> impl Iterator<Item = &Self> {
        let mut pending = vec![self];
        std::iter::from_fn(move || {
            let element = pending.pop()?;
            pending.extend(element.children.iter().rev());
            Some(element)
        })
    }
}

impl<N: Clone, A> Element<N, A> {
    fn clone_without_children(&self) -> Self {
        Self {
            namespace: self.namespace.clone(),
            local_name: self.local_name.clone(),
            xsi_type: self.xsi_type.clone(),
            attrs: self.attrs.clone(),
            children: Vec::with_capacity(self.children.len()),
            text: self.text.clone(),
            start: self.start,
            end: self.end,
        }
    }
}

impl<N: Clone, A> Clone for Element<N, A> {
    fn clone(&self) -> Self {
        let mut root = self.clone_without_children();
        let mut open: Vec<(Self, std::slice::Iter<'_, Self>)> = Vec::new();
        let mut children = self.children.iter();
        loop {
            if let Some(child) = children.next() {
                let parent_children = std::mem::replace(&mut children, child.children.iter());
                open.push((child.clone_without_children(), parent_children));
                continue;
            }
            let Some((copy, parent_children)) = open.pop() else {
                return root;
            };
            children = parent_children;
            match open.last_mut() {
                Some((parent, _)) => parent.children.push(copy),
                None => root.children.push(copy),
            }
        }
    }
}

impl<N, A> Drop for Element<N, A> {
    fn drop(&mut self) {
        let mut pending = std::mem::take(&mut self.children);
        while let Some(mut element) = pending.pop() {
            let available = element.children.capacity() - element.children.len();
            if element.children.capacity() > pending.capacity() && available >= pending.len() {
                std::mem::swap(&mut pending, &mut element.children);
            }
            pending.append(&mut element.children);
        }
    }
}

impl<N: fmt::Debug, A: fmt::Debug> fmt::Debug for Element<N, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Element")
            .field("namespace", &self.namespace)
            .field("local_name", &self.local_name)
            .field("attrs", &self.attrs)
            .field("child_count", &self.children.len())
            .field("text", &self.text)
            .field("start", &self.start)
            .field("end", &self.end)
            .finish()
    }
}

impl<N, A> Element<N, A> {
    pub(crate) fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children
            .iter()
            .filter(move |child| child.local_name == name)
    }

    pub(crate) fn child_named(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.local_name == name)
    }
}

pub(crate) trait Attribute {
    fn parts(&self) -> (bool, &str, &str);
}

impl Attribute for LocalAttribute {
    fn parts(&self) -> (bool, &str, &str) {
        (self.qualified, &self.name, &self.value)
    }
}

impl<S: AsRef<str>> Attribute for (Option<NamespaceName>, S, S) {
    fn parts(&self) -> (bool, &str, &str) {
        (self.0.is_some(), self.1.as_ref(), self.2.as_ref())
    }
}

impl<N, A: Attribute> Element<N, A> {
    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .map(Attribute::parts)
            .find_map(|(qualified, local, value)| (!qualified && local == name).then_some(value))
    }
}

struct PendingAttribute<'xml> {
    name: QName<'xml>,
    local: &'xml str,
    value: CompactString,
    namespace: Resolved<'xml>,
}

struct PlainAttributes<'xml, A> {
    source: &'xml str,
    attrs: Arc<[A]>,
}

pub(super) struct StartTags<'xml, A> {
    previous: [Option<PlainAttributes<'xml, A>>; 4],
    xml: &'xml str,
    mode: ParseMode,
    limits: XmlLimits,
    pub(super) scopes: Scopes<'xml>,
    pending: Vec<PendingAttribute<'xml>>,
}

impl<'xml, A> StartTags<'xml, A> {
    pub(super) fn new(xml: &'xml str, limits: XmlLimits, mode: ParseMode) -> Self {
        Self {
            xml,
            mode,
            limits,
            scopes: Scopes::new(limits),
            pending: Vec::new(),
            previous: [const { None }; 4],
        }
    }

    pub(super) fn read<N>(
        &mut self,
        element: &BytesStart<'_>,
        span: Range<usize>,
        element_namespace: impl FnOnce(Option<NamespaceName>) -> N,
        attribute: impl Fn(QName<'_>, Option<NamespaceName>, CompactString) -> A,
    ) -> Result<Element<N, A>, SamlError> {
        self.scopes.begin()?;
        let name = element.name();
        let (local_name, prefix) = checked_qname(name)?;
        // BytesStart::attributes borrows the event. Use the same tag and
        // offset in the source so prefixes can live until their end tag.
        let tag = &self.xml[span.start + 1..][..element.len()];
        let name_len = name.into_inner().len();
        let raw = &tag[name_len..];
        let slot = name_len % self.previous.len();
        let cached = self.previous[slot]
            .as_ref()
            .filter(|entry| entry.source == raw)
            .map(|entry| Arc::clone(&entry.attrs));
        let reusable = if cached.is_none() && !raw.is_empty() {
            check_attribute_separation(raw)?;
            self.read_attrs(Attributes::new(tag, name_len))?
        } else {
            false
        };

        let resolution = self.scopes.element(prefix)?;
        let namespace = bound_namespace(&resolution, self.mode)?.cloned();
        if matches!(self.mode, ParseMode::StandaloneElement)
            && namespace.as_deref() == Some(XMLNS_NAMESPACE)
        {
            return Err(SamlError::xml("element names cannot use the xmlns prefix"));
        }
        let namespace = element_namespace(namespace);
        let xsi_type = self.resolve_attributes()?;
        let attrs = if let Some(attrs) = cached {
            attrs
        } else if self.pending.is_empty() {
            Arc::default()
        } else {
            self.pending
                .drain(..)
                .map(|attr| {
                    let namespace = match attr.namespace {
                        Resolved::Bound(name) => Some(name),
                        Resolved::Unbound | Resolved::Unknown(_) => None,
                    };
                    attribute(attr.name, namespace, attr.value)
                })
                .collect()
        };
        if reusable && !attrs.is_empty() {
            self.previous[slot] = Some(PlainAttributes {
                source: raw,
                attrs: Arc::clone(&attrs),
            });
        }
        Ok(Element {
            local_name: local_name.into(),
            namespace,
            xsi_type,
            attrs,
            children: Vec::new(),
            text: CompactString::default(),
            start: span.start,
            end: span.end,
        })
    }

    fn resolve_attributes(&mut self) -> Result<Option<Arc<ExpandedName>>, SamlError> {
        let mut xsi_type = None;
        for i in 0..self.pending.len() {
            let (previous, remaining) = self.pending.split_at_mut(i);
            let current = &mut remaining[0];
            current.namespace = self
                .scopes
                .attribute(current.name.prefix().map(Prefix::into_inner))?;
            if previous.iter().any(|known| {
                known.local == current.local && same_namespace(&known.namespace, &current.namespace)
            }) {
                let name = current.name.into_inner();
                return Err(SamlError::xml(format!("duplicate attribute `{name}`")));
            }
            let attr_namespace = bound_namespace(&current.namespace, self.mode)?;
            if current.local == "type"
                && attr_namespace.map(AsRef::as_ref)
                    == Some("http://www.w3.org/2001/XMLSchema-instance")
            {
                xsi_type = self.scopes.expand_qname(&current.value);
            }
        }
        Ok(xsi_type)
    }

    fn read_attrs(&mut self, attrs: Attributes<'xml>) -> Result<bool, SamlError> {
        let mut unqualified = true;
        for (index, attr) in attrs.enumerate() {
            if index >= self.limits.max_attributes_per_element {
                return Err(SamlError::LimitExceeded {
                    limit: ResourceLimit::XmlAttributesPerElement,
                    maximum: self.limits.max_attributes_per_element,
                });
            }
            let attr = attr.map_err(xml_err)?;
            let (local, prefix) = checked_qname(attr.key)?;
            let value = normalized_attribute_value(&attr)?;
            if value.len() > self.limits.max_attribute_value_bytes {
                return Err(SamlError::LimitExceeded {
                    limit: ResourceLimit::XmlAttributeValueBytes,
                    maximum: self.limits.max_attribute_value_bytes,
                });
            }
            if let Cow::Owned(decoded) = &value {
                check_xml_chars(decoded)?;
            }
            if let Some(declaration) = attr.key.as_namespace_binding() {
                unqualified = false;
                self.scopes.declare(declaration, &value, &attr.value)?;
            } else {
                unqualified &= prefix.is_none();
                self.pending.push(PendingAttribute {
                    name: attr.key,
                    local,
                    value: value.into(),
                    namespace: Resolved::Unbound,
                });
            }
        }
        Ok(unqualified)
    }
}

fn normalized_attribute_value<'a>(attr: &'a XmlAttribute<'_>) -> Result<Cow<'a, str>, SamlError> {
    let mut literal = true;
    for byte in attr.value.bytes() {
        literal &= (byte >= b' ') & (byte != b'&') & (byte != b'<');
    }
    if literal {
        return Ok(Cow::Borrowed(&attr.value));
    }
    if attr.value.contains('<') {
        return Err(SamlError::xml("`<` is not allowed in an attribute value"));
    }
    attr.normalized_value(XmlVersion::Implicit1_0)
        .map_err(xml_err)
}

fn begin_scope(resolver: &mut NamespaceResolver) -> Result<(), SamlError> {
    let level = resolver
        .level()
        .checked_add(1)
        .ok_or_else(|| namespace_error(NamespaceError::TooDeeplyNested(usize::from(u16::MAX))))?;
    resolver.set_level(level);
    Ok(())
}

pub(crate) fn push_normalized_namespaces(
    resolver: &mut NamespaceResolver,
    element: &BytesStart<'_>,
) -> Result<(), SamlError> {
    begin_scope(resolver)?;
    for attribute in element.attributes() {
        let attribute = attribute.map_err(xml_err)?;
        if let Some(declaration) = attribute.key.as_namespace_binding() {
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(xml_err)?;
            bind_namespace(resolver, declaration, &value)?;
        }
    }
    Ok(())
}

fn checked_qname(name: QName<'_>) -> Result<(&str, Option<&str>), SamlError> {
    let (local, prefix) = name.decompose();
    let local = local.into_inner();
    let prefix = prefix.map(Prefix::into_inner);
    let valid = |part: &str| {
        (!part.is_empty() && part.as_bytes().iter().all(u8::is_ascii_alphabetic)) || is_ncname(part)
    };
    if valid(local) && prefix.is_none_or(valid) {
        Ok((local, prefix))
    } else {
        let name = name.into_inner();
        Err(SamlError::xml(format!(
            "`{name}` is not a qualified XML name"
        )))
    }
}

pub(super) fn validate_declaration(declaration: &BytesDecl<'_>) -> Result<(), SamlError> {
    let error = || SamlError::xml("malformed XML declaration");
    let declaration = BytesStart::from_content(declaration.as_ref(), "xml".len());
    check_attribute_separation(declaration.attributes_raw())?;
    let mut previous = 0;
    for attribute in declaration.attributes() {
        let attribute = attribute.map_err(xml_err)?;
        let order = match (attribute.key.into_inner(), attribute.value.as_ref()) {
            ("version", version)
                if version.strip_prefix("1.").is_some_and(|minor| {
                    !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit())
                }) =>
            {
                1
            }
            ("encoding", encoding) => {
                let mut bytes = encoding.bytes();
                if !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                    || !bytes.all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
                {
                    return Err(error());
                }
                2
            }
            ("standalone", "yes" | "no") => 3,
            _ => return Err(error()),
        };
        if order <= previous || (previous == 0 && order != 1) {
            return Err(error());
        }
        previous = order;
    }
    if previous == 0 {
        return Err(error());
    }
    Ok(())
}

fn check_attribute_separation(attributes: &str) -> Result<(), SamlError> {
    let mut bytes = attributes.bytes();
    while let Some(quote) = bytes.find(|&b| matches!(b, b'"' | b'\'')) {
        if bytes.any(|b| b == quote) && bytes.next().is_some_and(|b| !is_whitespace(b)) {
            return Err(SamlError::xml("attributes must be separated by whitespace"));
        }
    }
    Ok(())
}

fn bound_namespace<'r>(
    resolved: &'r Resolved<'_>,
    mode: ParseMode,
) -> Result<Option<&'r NamespaceName>, SamlError> {
    match (resolved, mode) {
        (Resolved::Bound(namespace), _) => Ok(Some(namespace)),
        (Resolved::Unbound, _) | (Resolved::Unknown(_), ParseMode::Fragment) => Ok(None),
        (
            Resolved::Unknown(prefix),
            ParseMode::Document | ParseMode::StandaloneElement | ParseMode::Roots,
        ) => Err(SamlError::xml(format!(
            "namespace prefix `{prefix}` is not declared"
        ))),
    }
}

fn bind_namespace(
    resolver: &mut NamespaceResolver,
    declaration: PrefixDeclaration,
    namespace: &str,
) -> Result<(), SamlError> {
    check_declaration(declaration, namespace)?;
    resolver
        .add(declaration, Namespace(namespace))
        .map_err(namespace_error)
}
