use std::fmt;
use std::ops::Range;

use quick_xml::events::{BytesDecl, BytesStart};
use quick_xml::name::{
    Namespace, NamespaceError, NamespaceResolver, Prefix, PrefixDeclaration, QName,
};
use quick_xml::XmlVersion;

use super::namespaces::{
    check_declaration, same_namespace, NamespaceName, Resolved, Scopes, XMLNS_NAMESPACE,
};
use super::{check_xml_chars, is_xml_whitespace_char, namespace_error, ParseMode, XmlLimits};
use crate::error::{xml_err, ResourceLimit, SamlError};
use crate::xml::name::is_ncname;

pub(crate) struct Element<N, A> {
    pub(crate) namespace: N,
    pub(crate) local_name: String,
    pub(crate) xsi_type: Option<std::sync::Arc<crate::xml::name::ExpandedName>>,
    pub(crate) attrs: Vec<A>,
    pub(crate) children: Vec<Self>,
    pub(crate) text: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

pub(crate) type Node = Element<(), LocalAttribute>;
pub(crate) type QualifiedElement = Element<NamespaceName, (Option<NamespaceName>, String, String)>;

#[derive(Debug, Clone)]
pub(crate) struct LocalAttribute {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(super) qualified: bool,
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

impl<N: Clone, A: Clone> Element<N, A> {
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

impl<N: Clone, A: Clone> Clone for Element<N, A> {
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

pub(super) fn read_element<N, A>(
    e: &BytesStart,
    scopes: &mut Scopes,
    limits: XmlLimits,
    mode: ParseMode,
    span: Range<usize>,
    element_namespace: impl FnOnce(Option<NamespaceName>, &str) -> N,
    attribute: impl Fn(QName<'_>, Option<NamespaceName>, String) -> A,
) -> Result<Element<N, A>, SamlError> {
    scopes.begin()?;
    check_qname(e.name().into_inner())?;
    check_attribute_separation(e.attributes_raw())?;
    let attrs = read_attrs(e, scopes, limits)?;

    let (local_name, prefix) = e.name().decompose();
    let namespace = bound_namespace(&scopes.element(prefix.map(Prefix::into_inner))?, mode)?;
    if matches!(mode, ParseMode::StandaloneElement) && namespace.as_deref() == Some(XMLNS_NAMESPACE)
    {
        return Err(SamlError::xml("element names cannot use the xmlns prefix"));
    }
    let namespace = element_namespace(namespace, local_name.into_inner());
    let mut expanded_names: Vec<(&str, Resolved<'_>)> =
        Vec::with_capacity(attrs.len().saturating_sub(1));
    let mut attributes = Vec::with_capacity(attrs.len());
    let mut xsi_type = None;
    let mut attrs = attrs.into_iter();
    while let Some((name, value)) = attrs.next() {
        let (local_name, prefix) = name.decompose();
        let local_name = local_name.into_inner();
        let resolved = scopes.attribute(prefix.map(Prefix::into_inner))?;
        if expanded_names.iter().any(|(known, known_namespace)| {
            *known == local_name && same_namespace(known_namespace, &resolved)
        }) {
            return Err(SamlError::xml(format!(
                "duplicate attribute `{}`",
                name.into_inner()
            )));
        }
        let attr_namespace = bound_namespace(&resolved, mode)?;
        if local_name == "type"
            && attr_namespace.as_deref() == Some("http://www.w3.org/2001/XMLSchema-instance")
        {
            xsi_type = scopes.expand_qname(&value);
        }
        attributes.push(attribute(name, attr_namespace, value));
        if !attrs.as_slice().is_empty() {
            expanded_names.push((local_name, resolved));
        }
    }

    Ok(Element {
        local_name: local_name.into_inner().to_owned(),
        namespace,
        xsi_type,
        attrs: attributes,
        children: Vec::new(),
        text: String::new(),
        start: span.start,
        end: span.end,
    })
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

fn read_attrs<'a>(
    e: &'a BytesStart,
    scopes: &mut Scopes,
    limits: XmlLimits,
) -> Result<Vec<(QName<'a>, String)>, SamlError> {
    let mut out = Vec::new();
    for (index, attr) in e.attributes().enumerate() {
        if index >= limits.max_attributes_per_element {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlAttributesPerElement,
                maximum: limits.max_attributes_per_element,
            });
        }
        let attr = attr.map_err(xml_err)?;
        check_qname(attr.key.into_inner())?;
        if attr.value.contains('<') {
            return Err(SamlError::xml("`<` is not allowed in an attribute value"));
        }
        let value = attr
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(xml_err)?;
        if value.len() > limits.max_attribute_value_bytes {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlAttributeValueBytes,
                maximum: limits.max_attribute_value_bytes,
            });
        }
        check_xml_chars(&value)?;
        if let Some(declaration) = attr.key.as_namespace_binding() {
            scopes.declare(declaration, &value, &attr.value)?;
        } else {
            out.push((attr.key, value.into_owned()));
        }
    }
    Ok(out)
}

fn check_qname(name: &str) -> Result<(), SamlError> {
    if name.splitn(2, ':').all(is_ncname) {
        Ok(())
    } else {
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
    let mut open_quote = None;
    let mut after_value = false;
    for ch in attributes.chars() {
        if after_value && !is_xml_whitespace_char(ch) {
            return Err(SamlError::xml("attributes must be separated by whitespace"));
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

fn bound_namespace(
    resolved: &Resolved<'_>,
    mode: ParseMode,
) -> Result<Option<NamespaceName>, SamlError> {
    match (resolved, mode) {
        (Resolved::Bound(namespace), _) => Ok(Some(NamespaceName::clone(namespace))),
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
