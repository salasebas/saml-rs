use quick_xml::name::NamespaceError;

use crate::error::{xml_err, ResourceLimit, SamlError};
use crate::xml::is_xml_char;

const DEFAULT_XML_MAX_BYTES: usize = 1024 * 1024;
const DEFAULT_XML_MAX_DEPTH: usize = 1024;
const DEFAULT_XML_MAX_ELEMENTS: usize = 50_000;
const DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT: usize = 64;
const DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES: usize = 16 * 1024;
const DEFAULT_XML_MAX_ELEMENT_TEXT_BYTES: usize = DEFAULT_XML_MAX_BYTES;

/// Resource limits enforced while parsing XML into the local DOM.
///
/// Start from [`Default`](Default::default) or [`Self::unbounded`] and assign
/// the limits you change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct XmlLimits {
    /// Maximum input bytes accepted before parsing.
    ///
    /// The parser applies this maximum separately to two other totals.
    ///
    /// A namespace name counts toward the first total if it contains a quotation
    /// mark or the document writes it with a reference, literal tab, line feed,
    /// or carriage return. The parser counts its decoded bytes once per element
    /// and attribute name in that namespace. While the name is the default
    /// namespace, it also counts once per element in its scope that declares
    /// a namespace. Exceeding this total returns
    /// [`ResourceLimit::XmlDecodedNamespaceNameBytes`].
    ///
    /// The second total bounds the declarations that exclusive canonicalization
    /// can repeat. When an element or one of its attributes uses an inherited
    /// binding that the parent does not use, the parser counts the bytes of
    /// the prefix and namespace name once for that element. Exceeding this
    /// total returns [`ResourceLimit::XmlNamespaceRedeclarationBytes`].
    ///
    /// Defaults to 1 MiB (1,048,576 bytes).
    pub max_bytes: usize,
    /// Maximum nested element depth.
    ///
    /// Even when this value is higher, the parser refuses nesting deeper than
    /// 65,535 levels, and signing, signature verification, decryption, and
    /// the encryption of identifiers and attributes refuse nesting deeper
    /// than 128 levels.
    ///
    /// Defaults to 1,024.
    pub max_depth: usize,
    /// Maximum elements in the XML document.
    ///
    /// Defaults to 50,000.
    pub max_elements: usize,
    /// Maximum attributes on one element.
    ///
    /// The DOM parser and protocol-profile validation also use this number as
    /// the maximum namespace declarations on one element and its ancestors.
    /// A declaration of the `xml` prefix does not count.
    ///
    /// Defaults to 64.
    pub max_attributes_per_element: usize,
    /// Maximum decoded bytes for one attribute value.
    ///
    /// The DOM parser also uses this number as the maximum total bytes of the
    /// prefixes and namespace names declared on one element and its
    /// ancestors. Exceeding that total returns
    /// [`ResourceLimit::XmlNamespaceNameBytesInScope`].
    ///
    /// Defaults to 16 KiB (16,384 bytes).
    pub max_attribute_value_bytes: usize,
    /// Maximum decoded direct text bytes for one element.
    ///
    /// Defaults to 1 MiB (1,048,576 bytes).
    pub max_element_text_bytes: usize,
}

impl XmlLimits {
    /// Disable parser resource limits. Intended only for trusted local input.
    ///
    /// The depth caps that [`Self::max_depth`] describes still apply.
    pub const fn unbounded() -> Self {
        Self {
            max_bytes: usize::MAX,
            max_depth: usize::MAX,
            max_elements: usize::MAX,
            max_attributes_per_element: usize::MAX,
            max_attribute_value_bytes: usize::MAX,
            max_element_text_bytes: usize::MAX,
        }
    }

    pub(crate) fn check_input_bytes(self, len: usize) -> Result<(), SamlError> {
        if len > self.max_bytes {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlBytes,
                maximum: self.max_bytes,
            });
        }
        Ok(())
    }

    pub(crate) fn count_element(self, count: &mut usize) -> Result<(), SamlError> {
        *count = count
            .checked_add(1)
            .ok_or_else(|| SamlError::LimitExceeded {
                limit: ResourceLimit::XmlElements,
                maximum: self.max_elements,
            })?;
        if *count > self.max_elements {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlElements,
                maximum: self.max_elements,
            });
        }
        Ok(())
    }

    pub(crate) fn check_depth(self, depth: usize) -> Result<(), SamlError> {
        if depth > self.max_depth {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlDepth,
                maximum: self.max_depth,
            });
        }
        Ok(())
    }

    pub(crate) fn checked_depth(self, depth: usize) -> Result<usize, SamlError> {
        let depth = depth
            .checked_add(1)
            .ok_or_else(|| SamlError::LimitExceeded {
                limit: ResourceLimit::XmlDepth,
                maximum: self.max_depth,
            })?;
        self.check_depth(depth)?;
        Ok(depth)
    }
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_XML_MAX_BYTES,
            max_depth: DEFAULT_XML_MAX_DEPTH,
            max_elements: DEFAULT_XML_MAX_ELEMENTS,
            max_attributes_per_element: DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT,
            max_attribute_value_bytes: DEFAULT_XML_MAX_ATTRIBUTE_VALUE_BYTES,
            max_element_text_bytes: DEFAULT_XML_MAX_ELEMENT_TEXT_BYTES,
        }
    }
}

mod element;
mod namespaces;
mod reader;

use element::local_attribute;
pub(crate) use element::push_normalized_namespaces;
pub(crate) use element::{Attribute, Element, Node, QualifiedElement};
use namespaces::NamespaceName;
use reader::parse_roots_inner;

#[derive(Debug, Clone)]
pub(crate) struct Document {
    pub root: Node,
}

fn check_xml_chars(text: &str) -> Result<(), SamlError> {
    // A str cannot contain surrogates. Above U+001F, XML 1.0 §2.2
    // excludes only U+FFFE and U+FFFF, both starting with 0xEF in UTF-8.
    let mut plain = true;
    for byte in text.bytes() {
        plain &=
            ((byte >= b' ') & (byte != 0xef)) | (byte == b'\n') | (byte == b'\r') | (byte == b'\t');
    }
    if plain {
        return Ok(());
    }
    match text.chars().find(|&ch| !is_xml_char(ch)) {
        Some(ch) => Err(SamlError::xml(format!(
            "character U+{:04X} is not allowed in XML",
            u32::from(ch)
        ))),
        None => Ok(()),
    }
}

pub(crate) fn reader_err(error: quick_xml::Error) -> SamlError {
    match error {
        quick_xml::Error::Namespace(error) => namespace_error(error),
        other @ (quick_xml::Error::Io(_)
        | quick_xml::Error::Syntax(_)
        | quick_xml::Error::IllFormed(_)
        | quick_xml::Error::InvalidAttr(_)
        | quick_xml::Error::Encoding(_)
        | quick_xml::Error::Escape(_)) => xml_err(other),
    }
}

fn namespace_error(error: NamespaceError) -> SamlError {
    match error {
        NamespaceError::TooManyBindings(max) => SamlError::LimitExceeded {
            limit: ResourceLimit::XmlNamespaceBindings,
            maximum: max,
        },
        NamespaceError::TooDeeplyNested(max) => SamlError::LimitExceeded {
            limit: ResourceLimit::XmlDepth,
            maximum: max,
        },
        other @ (NamespaceError::UnknownPrefix(_)
        | NamespaceError::InvalidXmlPrefixBind(_)
        | NamespaceError::InvalidXmlnsPrefixBind(_)
        | NamespaceError::InvalidPrefixForXml(_)
        | NamespaceError::InvalidPrefixForXmlns(_)) => xml_err(other),
    }
}

#[derive(Clone, Copy)]
enum ParseMode {
    Document,
    StandaloneElement,
    Roots,
    Fragment,
}

pub(crate) fn is_xml_whitespace_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

pub(crate) fn parse_document(xml: &str, limits: XmlLimits) -> Result<Document, SamlError> {
    parse_single_root(xml, limits, ParseMode::Document)
}

pub(crate) fn parse_standalone_element(
    xml: &str,
    limits: XmlLimits,
) -> Result<(Node, String), SamlError> {
    let mut namespace = None;
    let roots = parse_roots_inner(
        xml,
        limits,
        ParseMode::StandaloneElement,
        |_, uri, _| {
            namespace.get_or_insert_with(|| uri.map_or("", AsRef::as_ref).to_owned());
        },
        local_attribute,
    )?;
    Ok((single_root(roots)?, namespace.unwrap_or_default()))
}

pub(crate) fn parse_fragment_with_limits(
    xml: &str,
    limits: XmlLimits,
) -> Result<Document, SamlError> {
    parse_single_root(xml, limits, ParseMode::Fragment)
}

fn parse_single_root(xml: &str, limits: XmlLimits, mode: ParseMode) -> Result<Document, SamlError> {
    let roots = parse_roots_inner(xml, limits, mode, |_, _, _| {}, local_attribute)?;
    Ok(Document {
        root: single_root(roots)?,
    })
}

fn single_root<T>(mut roots: Vec<T>) -> Result<T, SamlError> {
    if roots.len() > 1 {
        return Err(SamlError::xml("multiple document elements"));
    }
    roots
        .pop()
        .ok_or_else(|| SamlError::xml("no document element"))
}

#[cfg(test)]
pub(crate) fn parse_all_roots(xml: &str, limits: XmlLimits) -> Result<Vec<Node>, SamlError> {
    parse_roots_with_element_names(xml, limits, |_, _, _| {})
}

pub(crate) fn parse_roots_with_element_names(
    xml: &str,
    limits: XmlLimits,
    mut on_name: impl FnMut(usize, Option<&str>, &str),
) -> Result<Vec<Node>, SamlError> {
    parse_roots_inner(
        xml,
        limits,
        ParseMode::Roots,
        |start, namespace, name| on_name(start, namespace.map(AsRef::as_ref), name),
        local_attribute,
    )
}

pub(crate) fn parse_qualified_document(
    xml: &str,
    limits: XmlLimits,
) -> Result<QualifiedElement, SamlError> {
    let no_namespace = NamespaceName::from("");
    single_root(parse_roots_inner(
        xml,
        limits,
        ParseMode::Document,
        |_, namespace, _| NamespaceName::clone(namespace.unwrap_or(&no_namespace)),
        |name, namespace, value| (namespace, name.local_name().into_inner().into(), value),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn document_and_root_list_parsers_apply_their_limits() -> Result<(), Box<dyn std::error::Error>>
    {
        let shallow = XmlLimits {
            max_depth: 1,
            ..XmlLimits::default()
        };
        assert_eq!(
            parse_document("<a><b/></a>", XmlLimits::default())?
                .root
                .local_name,
            "a"
        );
        assert!(matches!(
            parse_document("<a/><b/>", XmlLimits::default()),
            Err(SamlError::Xml { message, .. }) if message == "multiple document elements"
        ));
        assert!(matches!(
            parse_document("<a><b/></a>", shallow),
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlDepth,
                maximum: 1,
            })
        ));
        assert_eq!(parse_all_roots("<a/><b/>", XmlLimits::default())?.len(), 2);
        assert!(matches!(
            parse_all_roots("<a><b/></a><c/>", shallow),
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::XmlDepth,
                maximum: 1,
            })
        ));
        Ok(())
    }

    #[test]
    fn rejects_doctype() {
        let xml = "<!DOCTYPE foo [<!ENTITY x \"y\">]><foo/>";
        assert!(matches!(
            parse_document(xml, XmlLimits::default()),
            Err(SamlError::Xml { message, .. }) if message == "DOCTYPE is not allowed"
        ));
    }

    #[test]
    fn parses_root_and_attrs() -> Result<(), SamlError> {
        let doc = parse_document(
            "<a:Root xmlns:id=\"urn:declared\" xmlns:a=\"urn:x\" id=\"1\"><b>hi</b></a:Root>",
            XmlLimits::default(),
        )?;
        assert_eq!(doc.root.local_name, "Root");
        let attributes: Vec<_> = doc
            .root
            .attrs
            .iter()
            .map(|attribute| (attribute.name.as_str(), attribute.value.as_str()))
            .collect();
        assert_eq!(attributes, [("id", "1")]);
        assert_eq!(doc.root.attr("id"), Some("1"));
        assert_eq!(doc.root.children.len(), 1);
        assert_eq!(doc.root.children[0].text, "hi");
        Ok(())
    }

    #[test]
    fn attr_reads_only_the_attribute_in_no_namespace() -> Result<(), SamlError> {
        let cases = [
            (
                r#"<Root xmlns:x="urn:x" x:value="qualified" value="plain"/>"#,
                Some("plain"),
            ),
            (
                r#"<Root xmlns:x="urn:x" value="plain" x:value="qualified"/>"#,
                Some("plain"),
            ),
            (r#"<Root xmlns:x="urn:x" x:value="qualified"/>"#, None),
            (
                r#"<Root xmlns:value="urn:declared" value="plain"/>"#,
                Some("plain"),
            ),
            (r#"<Root xmlns:value="urn:declared"/>"#, None),
            (r#"<Root xmlns="urn:default"/>"#, None),
        ];
        for (xml, value) in cases {
            let root = parse_document(xml, XmlLimits::default())?.root;
            assert_eq!(root.attr("value"), value, "{xml}");
            assert_eq!(root.attr("xmlns"), None, "{xml}");
        }
        let fragment = parse_fragment_with_limits(
            r#"<p:Root p:value="undeclared prefix"/>"#,
            XmlLimits::default(),
        )?;
        assert_eq!(fragment.root.attr("value"), None);
        Ok(())
    }

    #[test]
    fn parses_escaped_attribute_and_text_values() -> Result<(), SamlError> {
        let doc = parse_document(
            "<Root value=\"one &amp; two\"><Child>three &lt; four</Child></Root>",
            XmlLimits::default(),
        )?;

        assert_eq!(doc.root.attr("value"), Some("one & two"));
        assert_eq!(doc.root.children[0].text, "three < four");
        Ok(())
    }

    #[test]
    fn parse_normalizes_literal_line_endings_in_text_and_cdata() -> Result<(), SamlError> {
        let cases = [
            ("<a>x\ny</a>", "x\ny"),
            ("<a>x\r\ny</a>", "x\ny"),
            ("<a>x\ry</a>", "x\ny"),
            ("<a>x\r\r\ny</a>", "x\n\ny"),
            ("<a><![CDATA[x\r\ny\rz]]></a>", "x\ny\nz"),
            ("<a>x\r<![CDATA[\ny]]></a>", "x\n\ny"),
            ("<a><![CDATA[x\r]]>\ny</a>", "x\n\ny"),
            ("<a>x\r<!---->\ny</a>", "x\n\ny"),
            ("<a>x\r&amp;\ny</a>", "x\n&\ny"),
            ("<a>x&#xD;y</a>", "x\ry"),
            ("<a>x&#xD;\ny</a>", "x\r\ny"),
            ("<a>x&#xD;\r\ny</a>", "x\r\ny"),
            ("<a>x\r&#xA;y</a>", "x\n\ny"),
        ];
        for (xml, text) in cases {
            assert_eq!(
                parse_document(xml, XmlLimits::default())?.root.text,
                text,
                "{xml:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_normalizes_literal_whitespace_in_attribute_values_to_spaces() -> Result<(), SamlError>
    {
        let root = parse_document(
            "<a v=\"x\ty\nz\rw\r\nv\" r=\"x&#9;y&#10;z&#13;&#10;w\"/>",
            XmlLimits::default(),
        )?
        .root;

        assert_eq!(root.attr("v"), Some("x y z w v"));
        assert_eq!(root.attr("r"), Some("x\ty\nz\r\nw"));
        Ok(())
    }

    #[test]
    fn line_ending_normalization_keeps_source_offsets() -> Result<(), SamlError> {
        let xml = "<a>\r\n<b>x\r\ny</b>\r\n</a>";

        let doc = parse_document(xml, XmlLimits::default())?;

        let child = &doc.root.children[0];
        assert_eq!(&xml[child.start..child.end], "<b>x\r\ny</b>");
        assert_eq!(child.text, "x\ny");
        assert_eq!(&xml[doc.root.start..doc.root.end], xml);
        Ok(())
    }

    #[test]
    fn a_byte_order_mark_keeps_source_offsets() -> Result<(), SamlError> {
        for xml in [
            "\u{feff}<a><b/>text</a>",
            "\u{feff}<?xml version=\"1.0\"?>\n<a><b/>text</a>",
        ] {
            let doc = parse_document(xml, XmlLimits::default())?;

            assert_eq!(
                &xml[doc.root.start..doc.root.end],
                "<a><b/>text</a>",
                "{xml:?}"
            );
            let child = &doc.root.children[0];
            assert_eq!(&xml[child.start..child.end], "<b/>", "{xml:?}");
        }
        Ok(())
    }

    #[test]
    fn parse_rejects_multiple_document_elements() {
        let result = parse_document("<Root/><Second/>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_text_before_document_element() {
        let result = parse_document("outside<Root/>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_text_after_document_element() {
        let result = parse_document("<Root/>outside", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_cdata_outside_document_element() {
        let result = parse_document("<Root/><![CDATA[outside]]>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_reference_outside_document_element() {
        let result = parse_document("<Root/>&amp;", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_accepts_xml_misc_around_document_element() -> Result<(), SamlError> {
        let xml = concat!(
            "<?xml version=\"1.0\"?>\n",
            "<!-- before --><?before allowed?>\n",
            "<Root/>\n",
            "<?after allowed?><!-- after -->",
        );

        let document = parse_document(xml, XmlLimits::default())?;

        assert_eq!(document.root.local_name, "Root");
        Ok(())
    }

    #[test]
    fn parse_rejects_stylesheet_processing_instruction() {
        let result = parse_document(
            "<?xml-stylesheet href=\"external.xsl\"?><Root/>",
            XmlLimits::default(),
        );

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn processing_instruction_targets_are_ncnames_other_than_xml() -> Result<(), SamlError> {
        let refused = [
            "<?1target data?><Root/>",
            "<?-target data?><Root/>",
            "<?p:target data?><Root/>",
            "<Root><?p:target data?></Root>",
            "<Root/><?p:target?>",
            "<?XML version=\"1.0\"?><Root/>",
            "<Root><?Xml data?></Root>",
            "<Root/><?xml version=\"1.0\"?>",
            "<Root><?xml version=\"1.0\"?></Root>",
        ];
        for xml in refused {
            for (mode, result) in [
                (
                    "document",
                    parse_document(xml, XmlLimits::default()).map(drop),
                ),
                (
                    "roots",
                    parse_all_roots(xml, XmlLimits::default()).map(drop),
                ),
                (
                    "fragment",
                    parse_fragment_with_limits(xml, XmlLimits::default()).map(drop),
                ),
                (
                    "standalone element",
                    parse_standalone_element(xml, XmlLimits::default()).map(drop),
                ),
            ] {
                assert!(
                    matches!(result, Err(SamlError::Xml { .. })),
                    "{mode} {xml:?}: {result:?}"
                );
            }
        }
        for xml in [
            "<?target data?><Root/>",
            "<Root><?xml-model href=\"model.rnc\"?><?_target?></Root>",
        ] {
            parse_document(xml, XmlLimits::default())?;
            parse_all_roots(xml, XmlLimits::default())?;
            parse_fragment_with_limits(xml, XmlLimits::default())?;
            parse_standalone_element(xml, XmlLimits::default())?;
        }
        Ok(())
    }

    #[test]
    fn parse_rejects_unclosed_element_after_document_element() {
        let result = parse_document("<Root/><Second>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_roots_rejects_unclosed_element() {
        let result = parse_all_roots("<Root/><Second>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_less_than_in_attribute_value() {
        let result = parse_document("<Root value=\"one<two\"/>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_characters_outside_the_xml_char_range() {
        for xml in [
            "<Root>\u{1}</Root>",
            "<Root value=\"\u{1F}\"/>",
            "<Root>\u{FFFE}</Root>",
            "<Root>四\u{FFFF}</Root>",
            "<Root>&#1;</Root>",
            "<Root value=\"&#x1F;\"/>",
            "<Root>&#xFFFF;</Root>",
        ] {
            let result = parse_document(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn parse_rejects_double_hyphen_in_comment() {
        let result = parse_document("<Root><!-- one -- two --></Root>", XmlLimits::default());

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn parse_rejects_remaining_well_formedness_errors() {
        for xml in [
            "<a>]]></a>",
            "<a><b>one</b><b>two</b><b>]]></b></a>",
            "<a><b>one</b><b>&bad;</b></a>",
            "<a><b>one</b><b>two</c></a>",
            "<a><b>one</b><c>two</b></a>",
            "<p:a xmlns:p='u'><p:b>x</p:b><p:1>y</p:1></p:a>",
            "<p:a xmlns:p='u'><p:b>x</p:b><p:c:d>y</p:c:d></p:a>",
            "<a x=\"1\"y=\"2\"/>",
            "<1a/>",
            "<a 1x=\"v\"/>",
            "<a\u{A0}x=\"1\"/>",
            "<a><?xml version=\"1.0\"?></a>",
            "<?XML version=\"1.0\"?><a/>",
            "<a:b:c xmlns:a=\"u\"/>",
            "<a xmlns:p=\"\"/>",
        ] {
            let result = parse_document(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn parse_rejects_undeclared_namespace_prefix() {
        for xml in [
            "<p:Root/>",
            "<a><b>x</b><p:b>y</p:b></a>",
            "<Root p:value=\"1\"/>",
            "<a:Root xmlns:a=\"urn:a\"><b:Child/></a:Root>",
            "<Root><a:Child xmlns:a=\"urn:a\"/><a:Child/></Root>",
            "<Root><Child xmlns:a=\"urn:a\"></Child><a:Child/></Root>",
        ] {
            let result = parse_document(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn parse_roots_rejects_undeclared_namespace_prefix() {
        for xml in [
            "<Root/><p:Second/>",
            "<a:Root xmlns:a=\"urn:a\"></a:Root><a:Second/>",
        ] {
            let result = parse_all_roots(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn parse_rejects_reserved_namespace_bindings() {
        for xml in [
            "<Root xmlns:xmlns=\"urn:a\"/>",
            "<Root xmlns:xml=\"urn:a\"/>",
            "<Root xmlns:p=\"http://www.w3.org/XML/1998/namespace\"/>",
            "<Root xmlns:p=\"http://www.w3.org/2000/xmlns/\"/>",
            "<Root xmlns:p=\"&#x68;ttp://www.w3.org/XML/1998/namespace\"/>",
            "<Root xmlns=\"http://www.w3.org/XML/1998/namespace\"/>",
            "<Root xmlns=\"http://www.w3.org/2000/xmlns/\"/>",
            "<Root xmlns=\"&#x68;ttp://www.w3.org/2000/xmlns/\"/>",
        ] {
            let result = parse_document(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn parse_rejects_attributes_with_the_same_expanded_name() {
        for xml in [
            "<Root xmlns:a=\"urn:a\" xmlns:b=\"urn:a\" a:value=\"1\" b:value=\"2\"/>",
            "<Root xmlns:a=\"urn:a\" xmlns:b=\"&#x75;rn:a\" a:value=\"1\" b:value=\"2\"/>",
            "<Root xmlns:a=\"urn:a\"><Child a:value=\"1\" xmlns:b=\"urn:a\" b:value=\"2\"/></Root>",
        ] {
            let result = parse_document(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn parse_accepts_prefixes_declared_on_an_ancestor_and_the_xml_prefix() -> Result<(), SamlError>
    {
        let document = parse_document(
            concat!(
                "<a:Root xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" xml:lang=\"en\">",
                "<a:Child a:value=\"1\" b:value=\"2\" value=\"3\"/>",
                "</a:Root>",
            ),
            XmlLimits::default(),
        )?;

        assert_eq!(document.root.attrs.len(), 1);
        assert_eq!(document.root.attr("lang"), None);
        assert_eq!(document.root.children[0].attrs.len(), 3);
        assert_eq!(document.root.children[0].attr("value"), Some("3"));
        Ok(())
    }

    #[test]
    fn parse_accepts_the_xml_namespace_written_with_a_character_reference() -> Result<(), SamlError>
    {
        let document = parse_document(
            concat!(
                "<Root xmlns:xml=\"&#x68;ttp://www.w3.org/XML/1998/namespace\" ",
                "xmlns:a=\"&#x75;rn:a\" xml:lang=\"en\" a:value=\"1\"/>",
            ),
            XmlLimits::default(),
        )?;

        assert_eq!(document.root.attrs.len(), 2);
        assert_eq!(document.root.attr("lang"), None);
        Ok(())
    }

    #[test]
    fn parse_fragment_accepts_prefixes_declared_outside_it() -> Result<(), SamlError> {
        let document = parse_fragment_with_limits(
            "<saml:Assertion ID=\"_1\"><saml:Issuer>idp</saml:Issuer></saml:Assertion>",
            XmlLimits::default(),
        )?;

        assert_eq!(document.root.children[0].text, "idp");
        Ok(())
    }

    #[test]
    fn parse_fragment_keeps_the_other_well_formedness_checks() {
        for xml in [
            "<saml:Assertion><saml:Issuer>",
            "<saml:Assertion ID=\"<\"/>",
            "<saml:Assertion>\u{1}</saml:Assertion>",
            "<saml:Assertion/><saml:Assertion/>",
            "<saml:Assertion a:ID=\"1\" a:ID=\"2\"/>",
            "<saml:Assertion>]]></saml:Assertion>",
            "<saml:Assertion:x/>",
            "<saml:Assertion ID=\"1\"Version=\"2.0\"/>",
            "<saml:Assertion xmlns:p=\"\"/>",
        ] {
            let result = parse_fragment_with_limits(xml, XmlLimits::default());

            assert!(matches!(result, Err(SamlError::Xml { .. })), "{xml:?}");
        }
    }

    #[test]
    fn element_names_include_each_sibling_at_its_source_offset() -> Result<(), SamlError> {
        let xml = "\u{feff}<r xmlns='u'><a>1</a><a>四</a><é>3</é><a xmlns='v'>4</a></r>";
        let mut names = Vec::new();
        parse_roots_with_element_names(xml, XmlLimits::default(), |offset, uri, name| {
            names.push((offset, uri.map(str::to_owned), name.to_owned()));
        })?;
        let expected = [
            (3, "u", "r"),
            (16, "u", "a"),
            (24, "u", "a"),
            (34, "u", "é"),
            (44, "v", "a"),
        ];
        assert_eq!(
            names,
            expected.map(|(offset, uri, name)| (offset, Some(uri.to_owned()), name.to_owned()))
        );
        Ok(())
    }

    #[test]
    fn parse_roots_preserves_multiple_root_collection() -> Result<(), SamlError> {
        let roots = parse_all_roots("<Root/><Second/>", XmlLimits::default())?;

        assert_eq!(roots.len(), 2);
        Ok(())
    }

    fn limit_hit<T>(result: &Result<T, SamlError>, expected: ResourceLimit) -> bool {
        matches!(result, Err(SamlError::LimitExceeded { limit, .. }) if *limit == expected)
    }

    #[test]
    fn rejects_xml_over_byte_limit() {
        let limits = XmlLimits {
            max_bytes: 4,
            ..Default::default()
        };

        assert!(limit_hit(
            &parse_document("<Root/>", limits),
            ResourceLimit::XmlBytes
        ));
    }

    #[test]
    fn rejects_xml_over_depth_limit() {
        let limits = XmlLimits {
            max_depth: 2,
            ..Default::default()
        };

        assert!(limit_hit(
            &parse_document("<a><b><c/></b></a>", limits),
            ResourceLimit::XmlDepth
        ));
    }

    #[test]
    fn rejects_xml_over_element_limit() -> Result<(), Box<dyn std::error::Error>> {
        let limits = XmlLimits {
            max_elements: 2,
            ..Default::default()
        };

        let error = parse_document("<a><b/><c/></a>", limits)
            .err()
            .ok_or("expected the XML element limit to be exceeded")?;
        assert!(matches!(
            error,
            SamlError::LimitExceeded {
                limit: ResourceLimit::XmlElements,
                maximum: 2,
            }
        ));
        assert_eq!(error.to_string(), "XML elements limit exceeded (maximum 2)");
        assert!(limit_hit(
            &parse_document("<a><b>x</b><b>y</b></a>", limits),
            ResourceLimit::XmlElements
        ));
        Ok(())
    }

    #[test]
    fn rejects_xml_over_attribute_count_limit() {
        let limits = XmlLimits {
            max_attributes_per_element: 1,
            ..Default::default()
        };

        assert!(limit_hit(
            &parse_document("<a x=\"1\" y=\"2\"/>", limits),
            ResourceLimit::XmlAttributesPerElement
        ));
    }

    #[test]
    fn rejects_xml_over_default_attribute_count_limit() {
        let mut xml = String::from("<Response");
        for index in 0..=DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT {
            let _ = write!(xml, " attr{index}=\"value{index}\"");
        }
        xml.push_str("/>");

        assert!(limit_hit(
            &parse_document(&xml, XmlLimits::default()),
            ResourceLimit::XmlAttributesPerElement
        ));
    }

    #[test]
    fn rejects_xml_over_default_namespace_declaration_count_limit() {
        let mut xml = String::from("<Response");
        for index in 0..=DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT {
            let _ = write!(xml, " xmlns:p{index}=\"urn:test:{index}\"");
        }
        xml.push_str("/>");

        assert!(limit_hit(
            &parse_document(&xml, XmlLimits::default()),
            ResourceLimit::XmlAttributesPerElement
        ));
    }

    fn nested_namespace_bindings(levels: usize) -> String {
        let mut xml = String::new();
        for index in 0..levels {
            let _ = write!(xml, "<e{index} xmlns:p{index}=\"urn:test:{index}\">");
        }
        for index in (0..levels).rev() {
            let _ = write!(xml, "</e{index}>");
        }
        xml
    }

    #[test]
    fn rejects_xml_over_default_namespace_bindings_in_scope_limit() -> Result<(), SamlError> {
        parse_document(
            &nested_namespace_bindings(DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT),
            XmlLimits::default(),
        )?;

        assert!(limit_hit(
            &parse_document(
                &nested_namespace_bindings(DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT + 1),
                XmlLimits::default()
            ),
            ResourceLimit::XmlNamespaceBindings
        ));
        Ok(())
    }

    #[test]
    fn duplicate_attribute_returns_xml_error() {
        let result = parse_document(
            "<Response ID=\"first\" ID=\"second\"/>",
            XmlLimits::default(),
        );

        assert!(matches!(result, Err(SamlError::Xml { .. })));
    }

    #[test]
    fn rejects_xml_over_attribute_value_limit() {
        let limits = XmlLimits {
            max_attribute_value_bytes: 3,
            ..Default::default()
        };

        assert!(limit_hit(
            &parse_document("<a x=\"1234\"/>", limits),
            ResourceLimit::XmlAttributeValueBytes
        ));
    }

    #[test]
    fn rejects_xml_over_element_text_limit() -> Result<(), Box<dyn std::error::Error>> {
        let limits = XmlLimits {
            max_element_text_bytes: 3,
            ..Default::default()
        };

        parse_document("<a><b>x</b><b>四</b></a>", limits)?;
        assert!(limit_hit(
            &parse_document("<a><b>x</b><b>四x</b></a>", limits),
            ResourceLimit::XmlElementTextBytes
        ));
        let error = parse_document("<a>1234</a>", limits)
            .err()
            .ok_or("expected the XML element text limit to be exceeded")?;
        assert!(matches!(
            error,
            SamlError::LimitExceeded {
                limit: ResourceLimit::XmlElementTextBytes,
                maximum: 3,
            }
        ));
        assert_eq!(
            error.to_string(),
            "XML text bytes per element limit exceeded (maximum 3)"
        );
        Ok(())
    }
}
