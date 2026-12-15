use std::collections::HashSet;
use std::sync::Arc;

use quick_xml::name::{NamespaceError, PrefixDeclaration};

use super::{namespace_error, XmlLimits};
use crate::error::{ResourceLimit, SamlError};

pub(super) const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
pub(super) const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// A namespace name that the reader stores once for each document.
///
/// [`Scopes`] interns every namespace name of a document, so two names from
/// one document are equal exactly when they share one allocation.
pub(crate) type NamespaceName = Arc<str>;

/// The namespace a name resolves to.
pub(super) enum Resolved<'n> {
    Bound(NamespaceName),
    Unbound,
    Unknown(&'n str),
}

/// The namespace declarations in scope while the reader reads one document.
///
/// The prefixes and namespace names declared on an element and its ancestors
/// total at most [`XmlLimits::max_attribute_value_bytes`], because
/// canonicalization copies the namespaces in scope for each element.
///
/// A namespace name written with a character or entity reference, or holding
/// a quotation mark that canonical XML writes as `&quot;`, counts against
/// [`XmlLimits::max_bytes`] again for each element and attribute name in that
/// namespace, and, while it is the default namespace, for each element in its
/// scope that declares a namespace. In uppsala versions before 0.12.2, the
/// signature verifier's parser keeps a decoded copy of such a name in each of
/// those places when it reads the document or a canonical form of part of
/// it. From 0.12.2 it stores the name once and copies it again for each
/// name and declaration in that namespace on an element it reads.
pub(super) struct Scopes {
    names: HashSet<NamespaceName>,
    xml: NamespaceName,
    xmlns: NamespaceName,
    declarations: Vec<Declaration>,
    depth: usize,
    element_declares: bool,
    bindings: usize,
    max_bindings: usize,
    name_bytes: usize,
    max_name_bytes: usize,
    decoded_bytes: usize,
    max_decoded_bytes: usize,
}

struct Declaration {
    depth: usize,
    prefix: Option<Box<str>>,
    name: Option<NamespaceName>,
    bytes: usize,
    copied_per_use: bool,
}

impl Scopes {
    pub(super) fn new(limits: XmlLimits) -> Self {
        let xml = NamespaceName::from(XML_NAMESPACE);
        let xmlns = NamespaceName::from(XMLNS_NAMESPACE);
        Self {
            names: HashSet::from([Arc::clone(&xml), Arc::clone(&xmlns)]),
            xml,
            xmlns,
            declarations: Vec::new(),
            depth: 0,
            element_declares: false,
            bindings: 0,
            max_bindings: limits.max_attributes_per_element,
            name_bytes: 0,
            max_name_bytes: limits.max_attribute_value_bytes,
            decoded_bytes: 0,
            max_decoded_bytes: limits.max_bytes,
        }
    }

    /// Open the scope of the next element.
    pub(super) fn begin(&mut self) -> Result<(), SamlError> {
        if self.depth >= usize::from(u16::MAX) {
            return Err(namespace_error(NamespaceError::TooDeeplyNested(
                usize::from(u16::MAX),
            )));
        }
        self.depth += 1;
        self.element_declares = false;
        Ok(())
    }

    /// Close the scope of the innermost open element.
    pub(super) fn end(&mut self) {
        while let Some(declaration) = self
            .declarations
            .pop_if(|declaration| declaration.depth == self.depth)
        {
            self.name_bytes -= declaration.bytes;
            if declaration.prefix.as_deref() != Some("xml") {
                self.bindings -= 1;
            }
        }
        self.depth = self.depth.saturating_sub(1);
    }

    /// Bind `declaration` to `name`, whose spelling in the document is
    /// `written`, in the scope of the innermost open element.
    pub(super) fn declare(
        &mut self,
        declaration: PrefixDeclaration<'_>,
        name: &str,
        written: &str,
    ) -> Result<(), SamlError> {
        check_declaration(declaration, name)?;
        if !self.element_declares {
            self.element_declares = true;
            self.count_default_name()?;
        }
        let prefix = match declaration {
            PrefixDeclaration::Named(prefix) => Some(Box::from(prefix)),
            PrefixDeclaration::Default => None,
        };
        if prefix.as_deref() != Some("xml") {
            if self.bindings >= self.max_bindings {
                return Err(SamlError::LimitExceeded {
                    limit: ResourceLimit::XmlNamespaceBindings,
                    maximum: self.max_bindings,
                });
            }
            self.bindings += 1;
        }
        let bytes = prefix.as_deref().map_or(0, str::len) + name.len();
        self.name_bytes = self
            .name_bytes
            .checked_add(bytes)
            .filter(|&total| total <= self.max_name_bytes)
            .ok_or(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlNamespaceNameBytesInScope,
                maximum: self.max_name_bytes,
            })?;
        let copied_per_use = written.contains('&') || name.contains('"');
        let name = (!name.is_empty()).then(|| self.intern(name));
        self.declarations.push(Declaration {
            depth: self.depth,
            prefix,
            name,
            bytes,
            copied_per_use,
        });
        Ok(())
    }

    /// Resolve the prefix of an element name, which takes the default
    /// namespace when it has none.
    pub(super) fn element<'n>(
        &mut self,
        prefix: Option<&'n str>,
    ) -> Result<Resolved<'n>, SamlError> {
        self.resolve(prefix, true)
    }

    /// Resolve the prefix of an attribute name, which is in no namespace when
    /// it has none.
    pub(super) fn attribute<'n>(
        &mut self,
        prefix: Option<&'n str>,
    ) -> Result<Resolved<'n>, SamlError> {
        self.resolve(prefix, false)
    }

    fn resolve<'n>(
        &mut self,
        prefix: Option<&'n str>,
        takes_default: bool,
    ) -> Result<Resolved<'n>, SamlError> {
        let declaration = match (prefix, takes_default) {
            (None, false) => return Ok(Resolved::Unbound),
            (Some("xmlns"), _) => return Ok(Resolved::Bound(Arc::clone(&self.xmlns))),
            (Some("xml"), _) => match self.innermost(prefix) {
                Some(declaration) => Some(declaration),
                None => return Ok(Resolved::Bound(Arc::clone(&self.xml))),
            },
            (prefix, _) => self.innermost(prefix),
        };
        let bound = declaration.and_then(|declaration| {
            declaration
                .name
                .as_ref()
                .map(|name| (Arc::clone(name), declaration.copied_per_use))
        });
        match (bound, prefix) {
            (Some((name, copied_per_use)), _) => {
                if copied_per_use {
                    self.count_decoded(name.len())?;
                }
                Ok(Resolved::Bound(name))
            }
            (None, None) => Ok(Resolved::Unbound),
            (None, Some(prefix)) => Ok(Resolved::Unknown(prefix)),
        }
    }

    fn innermost(&self, prefix: Option<&str>) -> Option<&Declaration> {
        self.declarations
            .iter()
            .rev()
            .find(|declaration| declaration.prefix.as_deref() == prefix)
    }

    fn count_default_name(&mut self) -> Result<(), SamlError> {
        let decoded = self
            .innermost(None)
            .filter(|declaration| declaration.copied_per_use)
            .and_then(|declaration| declaration.name.as_ref())
            .map_or(0, |name| name.len());
        self.count_decoded(decoded)
    }

    fn count_decoded(&mut self, bytes: usize) -> Result<(), SamlError> {
        self.decoded_bytes = self
            .decoded_bytes
            .checked_add(bytes)
            .filter(|&total| total <= self.max_decoded_bytes)
            .ok_or(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlDecodedNamespaceNameBytes,
                maximum: self.max_decoded_bytes,
            })?;
        Ok(())
    }

    fn intern(&mut self, name: &str) -> NamespaceName {
        if let Some(interned) = self.names.get(name) {
            return Arc::clone(interned);
        }
        let interned = NamespaceName::from(name);
        self.names.insert(Arc::clone(&interned));
        interned
    }
}

/// Whether two names resolved in one document are in the same namespace. An
/// undeclared prefix, which a fragment may use, stands for its own namespace.
pub(super) fn same_namespace(left: &Resolved<'_>, right: &Resolved<'_>) -> bool {
    match (left, right) {
        (Resolved::Bound(left), Resolved::Bound(right)) => Arc::ptr_eq(left, right),
        (Resolved::Unbound, Resolved::Unbound) => true,
        (Resolved::Unknown(left), Resolved::Unknown(right)) => left == right,
        (Resolved::Bound(_) | Resolved::Unbound | Resolved::Unknown(_), _) => false,
    }
}

/// Refuse a namespace declaration that Namespaces in XML 1.0 §3 reserves or
/// forbids.
pub(super) fn check_declaration(
    declaration: PrefixDeclaration<'_>,
    name: &str,
) -> Result<(), SamlError> {
    match declaration {
        PrefixDeclaration::Default if matches!(name, XML_NAMESPACE | XMLNS_NAMESPACE) => {
            Err(SamlError::xml(format!(
                "namespace `{name}` cannot be the default namespace"
            )))
        }
        PrefixDeclaration::Named("xml") if name != XML_NAMESPACE => Err(SamlError::xml(
            "the `xml` prefix is bound only to the XML namespace",
        )),
        PrefixDeclaration::Named("xmlns") => {
            Err(SamlError::xml("the `xmlns` prefix cannot be declared"))
        }
        PrefixDeclaration::Named(prefix)
            if prefix != "xml" && matches!(name, XML_NAMESPACE | XMLNS_NAMESPACE) =>
        {
            Err(SamlError::xml(format!(
                "namespace `{name}` cannot be bound to the prefix `{prefix}`"
            )))
        }
        PrefixDeclaration::Named(prefix) if name.is_empty() => Err(SamlError::xml(format!(
            "namespace prefix `{prefix}` cannot be undeclared"
        ))),
        PrefixDeclaration::Default | PrefixDeclaration::Named(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use crate::error::{ResourceLimit, SamlError};
    use crate::xml::dom::{parse_document, parse_qualified_document, XmlLimits};

    #[test]
    fn the_qualified_tree_keeps_one_copy_of_each_namespace_name() -> Result<(), SamlError> {
        let name = format!("urn:example:{}", "n".repeat(4_000));
        let xml = format!(
            r#"<p:Root xmlns:p="{name}" xmlns="{name}">{}</p:Root>"#,
            r#"<Child p:a="1" p:b="2"/>"#.repeat(100)
        );

        let root = parse_qualified_document(&xml, XmlLimits::default())?;

        let mut copies = HashSet::new();
        for element in std::iter::once(&root).chain(&root.children) {
            copies.insert(element.namespace.as_ptr());
            copies.extend(
                element
                    .attrs
                    .iter()
                    .filter_map(|(namespace, _, _)| namespace.as_deref().map(str::as_ptr)),
            );
        }
        assert_eq!(copies.len(), 1, "for {} bytes of input", xml.len());
        Ok(())
    }

    #[test]
    fn a_namespace_name_written_with_a_reference_counts_for_each_name_that_uses_it(
    ) -> Result<(), SamlError> {
        let limits = XmlLimits {
            max_bytes: 2_000,
            ..XmlLimits::default()
        };
        let reference = format!("urn:&#97;{}", "b".repeat(95));
        let literal = format!("urn:a{}", "b".repeat(95));
        let quoted = format!("urn:a\"{}", "b".repeat(94));
        let xml_reference = "&#x68;ttp://www.w3.org/XML/1998/namespace";
        let xml_literal = "http://www.w3.org/XML/1998/namespace";
        let elements: fn(&str, usize) -> String = |name, children| {
            format!(
                r#"<p:r xmlns:p="{name}">{}</p:r>"#,
                "<p:e/>".repeat(children)
            )
        };
        let attributes: fn(&str, usize) -> String = |name, count| {
            let attributes: String = (0..count)
                .map(|index| format!(r#" p:a{index}="""#))
                .collect();
            format!(r#"<r xmlns:p="{name}"{attributes}/>"#)
        };
        let declaring_children: fn(&str, usize) -> String = |name, children| {
            format!(
                r#"<r xmlns="{name}">{}</r>"#,
                r#"<x:e xmlns:x="urn:x"/>"#.repeat(children)
            )
        };
        let single_quoted: fn(&str, usize) -> String =
            |name, children| format!("<p:r xmlns:p='{name}'>{}</p:r>", "<p:e/>".repeat(children));
        let xml_attributes: fn(&str, usize) -> String = |name, count| {
            let attributes: String = (0..count)
                .map(|index| format!(r#" xml:a{index}="""#))
                .collect();
            format!(r#"<r xmlns:xml="{name}"{attributes}/>"#)
        };

        for (document, counted, uncounted, most) in [
            (elements, reference.as_str(), literal.as_str(), 19),
            (attributes, &reference, &literal, 20),
            (declaring_children, &reference, &literal, 19),
            (single_quoted, &quoted, &literal, 19),
            (xml_attributes, xml_reference, xml_literal, 55),
        ] {
            parse_document(&document(counted, most), limits)?;
            parse_document(&document(uncounted, most + 1), limits)?;
            let over = parse_document(&document(counted, most + 1), limits);
            assert!(
                matches!(
                    over,
                    Err(SamlError::LimitExceeded {
                        limit: ResourceLimit::XmlDecodedNamespaceNameBytes,
                        maximum: 2_000,
                    })
                ),
                "{}: {over:?}",
                document(counted, most + 1)
            );
        }
        Ok(())
    }

    #[test]
    fn the_prefixes_and_names_declared_on_an_element_and_its_ancestors_total_at_most_one_attribute_value(
    ) -> Result<(), SamlError> {
        let limits = XmlLimits {
            max_attribute_value_bytes: 100,
            ..XmlLimits::default()
        };
        let name = |bytes: usize| "n".repeat(bytes);
        let prefix = |bytes: usize| "p".repeat(bytes);

        for xml in [
            format!(r#"<r xmlns:a="{}" xmlns:b="{}"/>"#, name(49), name(49)),
            format!(r#"<r xmlns:{}="{}"/>"#, prefix(60), name(40)),
            format!(
                r#"<r><a xmlns:a="{}"/><b xmlns:b="{}"/></r>"#,
                name(99),
                name(99)
            ),
        ] {
            parse_document(&xml, limits)?;
        }
        for xml in [
            format!(r#"<r xmlns:a="{}" xmlns:b="{}"/>"#, name(49), name(50)),
            format!(r#"<r xmlns:{}="{}"/>"#, prefix(61), name(40)),
            format!(
                r#"<r xmlns:a="{}"><e xmlns:a="{}"/></r>"#,
                name(49),
                name(50)
            ),
        ] {
            let over = parse_document(&xml, limits);
            assert!(
                matches!(
                    over,
                    Err(SamlError::LimitExceeded {
                        limit: ResourceLimit::XmlNamespaceNameBytesInScope,
                        maximum: 100,
                    })
                ),
                "{xml}: {over:?}"
            );
        }
        Ok(())
    }
}
