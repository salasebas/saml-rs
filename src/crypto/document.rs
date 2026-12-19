use crate::error::{xml_err, ResourceLimit, SamlError};
use bergshamra::xml::Document;
use uppsala::{parser::DEFAULT_MAX_DEPTH, XmlError};

// bergshamra's `decrypt` and `sign` parse with uppsala's default depth cap, and
// its canonicalization recurses once per nesting level, so a deeper cap could
// exhaust the thread stack.
pub(super) const MAX_DEPTH: usize = DEFAULT_MAX_DEPTH as usize;

pub(crate) fn parse_document(xml: &str) -> Result<Document<'_>, SamlError> {
    uppsala::parse(xml).map_err(parse_error)
}

pub(super) fn parse_error(error: XmlError) -> SamlError {
    if exceeds_depth_cap(&error) {
        SamlError::LimitExceeded {
            limit: ResourceLimit::XmlDepth,
            maximum: MAX_DEPTH,
        }
    } else {
        xml_err(error)
    }
}

// uppsala names its depth cap only in the message text.
fn exceeds_depth_cap(error: &XmlError) -> bool {
    matches!(
        error,
        XmlError::Parse(parse)
            if parse.message == format!("Element nesting exceeds maximum depth of {MAX_DEPTH}")
    )
}

#[cfg(test)]
mod tests {
    use super::parse_document;
    use crate::xml::dom::{parse_qualified_document, QualifiedElement, XmlLimits};
    use bergshamra::xml::{Document, NodeId, NodeKind};

    #[derive(Debug, PartialEq)]
    struct ElementReading {
        namespace: String,
        local_name: String,
        attributes: Vec<(Option<String>, String, String)>,
        text: String,
        span: Option<std::ops::Range<usize>>,
    }

    fn dom_reading(root: &QualifiedElement) -> Vec<ElementReading> {
        root.descendants()
            .map(|element| {
                let mut attributes: Vec<_> = element
                    .attrs
                    .iter()
                    .map(|(namespace, local_name, value)| {
                        (
                            namespace.as_deref().map(str::to_owned),
                            local_name.to_string(),
                            value.to_string(),
                        )
                    })
                    .collect();
                attributes.sort();
                ElementReading {
                    namespace: element.namespace.to_string(),
                    local_name: element.local_name.to_string(),
                    attributes,
                    text: element.text.to_string(),
                    span: Some(element.start..element.end),
                }
            })
            .collect()
    }

    fn crypto_reading(document: &Document<'_>) -> Vec<ElementReading> {
        let Some(root) = document.document_element() else {
            return Vec::new();
        };
        std::iter::once(root)
            .chain(document.descendants(root))
            .filter_map(|id| Some((id, document.element(id)?)))
            .map(|(id, element)| {
                let mut attributes: Vec<_> = element
                    .attributes
                    .iter()
                    .map(|attribute| {
                        (
                            attribute.name.namespace_uri.as_deref().map(str::to_owned),
                            attribute.name.local_name.to_string(),
                            attribute.value.to_string(),
                        )
                    })
                    .collect();
                attributes.sort();
                ElementReading {
                    namespace: element
                        .name
                        .namespace_uri
                        .as_deref()
                        .unwrap_or_default()
                        .to_owned(),
                    local_name: element.name.local_name.to_string(),
                    attributes,
                    text: direct_text(document, id),
                    span: document.node_range(id),
                }
            })
            .collect()
    }

    fn direct_text(document: &Document<'_>, element: NodeId) -> String {
        document
            .children_iter(element)
            .filter_map(|child| match document.node_kind(child)? {
                NodeKind::Text(text) | NodeKind::CData(text) => Some(text.as_ref()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn signature_processing_reads_the_elements_the_dom_reads(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let inputs = [
            "<a b=\"1&#9;2&#10;3&#13;4\"/>",
            "<a>1\r\n2\r3\n4</a>",
            "<a>1&#13;2&#xD;&#10;3</a>",
            "<a>1<![CDATA[2\n<&]]>3</a>",
            "<a b=\"&lt;&amp;&quot;&apos;&gt;\">&lt;&amp;&gt;</a>",
            "<a>1<!--c-->2<?p d?>3<b/>4</a>",
            "<p:a xmlns:p=\"urn:1\" xmlns=\"urn:d\">\n  <b p:x=\"1\" y=\"2\"><p:c xmlns:p=\"urn:2\"/></b>\n  <d xmlns=\"\"/>\n</p:a>",
            "<a xml:lang=\"en\"/>",
            concat!(
                "<r><v>1</v>\r\n        <v>2</v>\r\n        ",
                "<v>3</v>\r\n        <v>4</v> \t<v>5</v>tail</r>",
            ),
            concat!(
                "<p:r xmlns:p='urn:1'>before<p:v p:a='1'>one</p:v>\n  ",
                "<p:v p:a='1'>四</p:v>\r\n\t\r \r\n<p:é p:a='1'>two</p:é>\r",
                "<p:v p:a='1'>three</p:v>  &amp; next\n",
                "<p:v p:a='1'>four</p:v>\n  <p:v p:a='1'>a&#13;b</p:v>\n",
                "<p:v xmlns:p='urn:2' p:a='1'>five</p:v>\n  <p:v p:a='1'>six</p:v>after</p:r>",
            ),
            concat!(
                "\u{feff}<p:a xmlns:p='urn:1'>",
                "<p:b p:x='a&#10;b'>one</p:b><p:b p:x='a&#10;b'>四</p:b>",
                "<p:é p:x='a&#10;b'>five</p:é><p:b p:x='a&#10;b'>six</p:b>",
                "<p:b p:x='a&#10;b'>longer</p:b><p:b p:x='a&#10;b'>x&amp;y</p:b>",
                "<p:b p:x='a&#10;b'>a\rb</p:b><p:b p:x='a&#10;b'>a<![CDATA[<]]>b</p:b>",
                "<p:b p:x='a&#10;b'>before<c/>after</p:b>",
                "<p:b xmlns:p='urn:2' p:x='a&#10;b'>two</p:b><p:b p:x='a&#10;b'>one</p:b>",
                "</p:a>",
            ),
            "\u{feff}<?xml version=\"1.0\"?>\n<!--c-->\n<a><b>1</b></a>",
        ];
        for xml in inputs {
            let dom = parse_qualified_document(xml, XmlLimits::default())?;
            let document = parse_document(xml)?;
            assert_eq!(dom_reading(&dom), crypto_reading(&document), "{xml:?}");
        }
        Ok(())
    }
}
