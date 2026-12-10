//! Namespace declarations in scope while one document is read.

use std::collections::HashSet;
use std::sync::Arc;

use quick_xml::name::PrefixDeclaration;

use super::{limit_exceeded, XmlLimits, XMLNS_NAMESPACE, XML_NAMESPACE};
use crate::error::SamlError;

/// A namespace name that [`Scopes`] stores once for each document, so every
/// name in that namespace shares one allocation.
pub(crate) type NamespaceName = Arc<str>;

/// The namespace declarations in scope while the reader reads one document.
///
/// The prefixes and namespace names declared on an element and its ancestors
/// total at most [`XmlLimits::max_attribute_value_bytes`], because inclusive
/// canonicalization copies the namespaces in scope for each element.
///
/// A namespace name written with a character or entity reference or with a
/// literal tab, line feed, or carriage return, or holding a quotation mark
/// that canonical XML writes as `&quot;`, counts against
/// [`XmlLimits::max_bytes`] again for each element and attribute name in that
/// namespace, and, while it is the default namespace, for each element in its
/// scope that declares a namespace. The parser of the signature verifier
/// keeps a decoded or normalized copy of such a name in each of those places,
/// when it reads the document or a canonical form of part of it.
///
/// A binding that an element uses in its name or in an attribute name, that
/// is declared on an ancestor, and that the element's parent does not use,
/// counts its prefix and namespace name against [`XmlLimits::max_bytes`] once
/// for that element. Exclusive canonicalization writes the declaration again
/// on each such element.
pub(crate) struct Scopes {
    names: HashSet<NamespaceName>,
    xml: NamespaceName,
    xmlns: NamespaceName,
    declarations: Vec<Declaration>,
    depth: usize,
    element_declares: bool,
    name_bytes: usize,
    max_name_bytes: usize,
    decoded_bytes: usize,
    max_decoded_bytes: usize,
    uses: Vec<Use>,
    redeclared_bytes: usize,
}

/// A declaration, by its index among the declarations in scope, that the open
/// element at `depth` uses.
struct Use {
    depth: usize,
    declaration: usize,
}

struct Declaration {
    depth: usize,
    prefix: Option<Box<str>>,
    name: Option<NamespaceName>,
    bytes: usize,
    copied_per_use: bool,
}

impl Scopes {
    pub(crate) fn new(limits: XmlLimits) -> Self {
        let xml = NamespaceName::from(XML_NAMESPACE);
        let xmlns = NamespaceName::from(XMLNS_NAMESPACE);
        Self {
            names: HashSet::from([Arc::clone(&xml), Arc::clone(&xmlns)]),
            xml,
            xmlns,
            declarations: Vec::new(),
            depth: 0,
            element_declares: false,
            name_bytes: 0,
            max_name_bytes: limits.max_attribute_value_bytes,
            decoded_bytes: 0,
            max_decoded_bytes: limits.max_bytes,
            uses: Vec::new(),
            redeclared_bytes: 0,
        }
    }

    /// Open the scope of the next element.
    pub(crate) fn begin(&mut self) {
        self.depth += 1;
        self.element_declares = false;
    }

    /// Close the scope of the innermost open element.
    pub(crate) fn end(&mut self) {
        while self
            .uses
            .last()
            .is_some_and(|used| used.depth == self.depth)
        {
            self.uses.pop();
        }
        while self
            .declarations
            .last()
            .is_some_and(|declaration| declaration.depth == self.depth)
        {
            if let Some(declaration) = self.declarations.pop() {
                self.name_bytes -= declaration.bytes;
            }
        }
        self.depth = self.depth.saturating_sub(1);
    }

    /// Bind `declaration` to `name`, whose spelling in the document is
    /// `written`, in the scope of the innermost open element.
    pub(crate) fn declare(
        &mut self,
        declaration: PrefixDeclaration<'_>,
        name: &str,
        written: &str,
    ) -> Result<(), SamlError> {
        if !self.element_declares {
            self.element_declares = true;
            self.count_default_name()?;
        }
        let prefix = match declaration {
            PrefixDeclaration::Named(prefix) => Some(prefix),
            PrefixDeclaration::Default => None,
        };
        let bytes = prefix.map_or(0, str::len) + name.len();
        self.name_bytes = self
            .name_bytes
            .checked_add(bytes)
            .filter(|&total| total <= self.max_name_bytes)
            .ok_or_else(|| {
                limit_exceeded("max XML namespace name bytes in scope", self.max_name_bytes)
            })?;
        let copied_per_use = written.contains(['&', '\t', '\n', '\r']) || name.contains('"');
        let name = (!name.is_empty()).then(|| self.intern(name));
        self.declarations.push(Declaration {
            depth: self.depth,
            prefix: prefix.map(Box::from),
            name,
            bytes,
            copied_per_use,
        });
        Ok(())
    }

    /// The namespace of an element name with `prefix`, which takes the
    /// default namespace when it has none. `None` when the name is in no
    /// namespace or its prefix is not declared.
    pub(crate) fn element(
        &mut self,
        prefix: Option<&str>,
    ) -> Result<Option<NamespaceName>, SamlError> {
        self.resolve(prefix)
    }

    /// The namespace of an attribute name with `prefix`. An attribute name
    /// without a prefix is in no namespace.
    pub(crate) fn attribute(
        &mut self,
        prefix: Option<&str>,
    ) -> Result<Option<NamespaceName>, SamlError> {
        match prefix {
            Some(prefix) => self.resolve(Some(prefix)),
            None => Ok(None),
        }
    }

    fn resolve(&mut self, prefix: Option<&str>) -> Result<Option<NamespaceName>, SamlError> {
        let innermost = self.innermost(prefix);
        if let Some(index) = innermost {
            self.count_use(index)?;
        }
        let bound = match (innermost.map(|index| &self.declarations[index]), prefix) {
            (Some(declaration), _) => declaration
                .name
                .as_ref()
                .map(|name| (Arc::clone(name), declaration.copied_per_use)),
            (None, Some("xml")) => Some((Arc::clone(&self.xml), false)),
            (None, Some("xmlns")) => Some((Arc::clone(&self.xmlns), false)),
            (None, _) => None,
        };
        let Some((name, copied_per_use)) = bound else {
            return Ok(None);
        };
        if copied_per_use {
            self.count_decoded(name.len())?;
        }
        Ok(Some(name))
    }

    fn count_use(&mut self, declaration: usize) -> Result<(), SamlError> {
        let depth = self.depth;
        let used_at = |at: usize| {
            self.uses
                .iter()
                .rev()
                .take_while(|used| used.depth >= at)
                .any(|used| used.depth == at && used.declaration == declaration)
        };
        if used_at(depth) {
            return Ok(());
        }
        let used_by_parent = used_at(depth.saturating_sub(1));
        self.uses.push(Use { depth, declaration });
        let declared = &self.declarations[declaration];
        if used_by_parent || declared.depth == depth {
            return Ok(());
        }
        self.redeclared_bytes = self
            .redeclared_bytes
            .checked_add(declared.bytes)
            .filter(|&total| total <= self.max_decoded_bytes)
            .ok_or_else(|| {
                limit_exceeded(
                    "max XML namespace redeclaration bytes",
                    self.max_decoded_bytes,
                )
            })?;
        Ok(())
    }

    /// The index of the declaration that binds `prefix` in the innermost
    /// open scope.
    fn innermost(&self, prefix: Option<&str>) -> Option<usize> {
        self.declarations
            .iter()
            .rposition(|declaration| declaration.prefix.as_deref() == prefix)
    }

    fn count_default_name(&mut self) -> Result<(), SamlError> {
        let decoded = self
            .innermost(None)
            .map(|index| &self.declarations[index])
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
            .ok_or_else(|| {
                limit_exceeded(
                    "max XML decoded namespace name bytes",
                    self.max_decoded_bytes,
                )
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
