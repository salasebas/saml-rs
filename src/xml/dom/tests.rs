use super::*;

#[test]
fn rejects_doctype() {
    let xml = "<!DOCTYPE foo [<!ENTITY x \"y\">]><foo/>";
    assert!(parse(xml).is_err());
}

#[test]
fn parses_root_and_attrs() -> Result<(), SamlError> {
    let doc = parse("<a:Root xmlns:a=\"urn:x\" id=\"1\"><b>hi</b></a:Root>")?;
    assert_eq!(doc.root.local_name, "Root");
    assert_eq!(doc.root.attr("id"), Some("1"));
    assert_eq!(doc.root.children.len(), 1);
    assert_eq!(doc.root.children[0].text, "hi");
    Ok(())
}

#[test]
fn parses_escaped_attribute_and_text_values() -> Result<(), SamlError> {
    let doc = parse("<Root value=\"one &amp; two\"><Child>three &lt; four</Child></Root>")?;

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
        assert_eq!(parse(xml)?.root.text, text, "{xml:?}");
    }
    Ok(())
}

#[test]
fn line_ending_normalization_keeps_source_offsets() -> Result<(), SamlError> {
    let xml = "<a>\r\n<b>x\r\ny</b>\r\n</a>";

    let doc = parse(xml)?;

    let child = &doc.root.children[0];
    assert_eq!(&xml[child.start..child.end], "<b>x\r\ny</b>");
    assert_eq!(child.text, "x\ny");
    assert_eq!(&xml[doc.root.start..doc.root.end], xml);
    Ok(())
}

#[test]
fn parse_rejects_multiple_document_elements() {
    let result = parse("<Root/><Second/>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_text_before_document_element() {
    let result = parse("outside<Root/>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_text_after_document_element() {
    let result = parse("<Root/>outside");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_cdata_outside_document_element() {
    let result = parse("<Root/><![CDATA[outside]]>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_reference_outside_document_element() {
    let result = parse("<Root/>&amp;");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_accepts_xml_misc_around_document_element() -> Result<(), SamlError> {
    let xml = concat!(
        "<?xml version=\"1.0\"?>\n",
        "<!-- before --><?before allowed?>\n",
        "<Root/>\n",
        "<?after allowed?><!-- after -->",
    );

    let document = parse(xml)?;

    assert_eq!(document.root.local_name, "Root");
    Ok(())
}

#[test]
fn parse_rejects_stylesheet_processing_instruction() {
    let result = parse("<?xml-stylesheet href=\"external.xsl\"?><Root/>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_unclosed_element_after_document_element() {
    let result = parse("<Root/><Second>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_roots_rejects_unclosed_element() {
    let result = parse_roots("<Root/><Second>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_less_than_in_attribute_value() {
    let result = parse("<Root value=\"one<two\"/>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_characters_outside_the_xml_char_range() {
    for xml in [
        "<Root>\u{1}</Root>",
        "<Root value=\"\u{1F}\"/>",
        "<Root>\u{FFFE}</Root>",
        "<Root>&#1;</Root>",
        "<Root value=\"&#x1F;\"/>",
        "<Root>&#xFFFF;</Root>",
    ] {
        let result = parse(xml);

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
    }
}

#[test]
fn parse_rejects_double_hyphen_in_comment() {
    let result = parse("<Root><!-- one -- two --></Root>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn parse_rejects_remaining_well_formedness_errors() {
    for xml in [
        "<a>]]></a>",
        "<a x=\"1\"y=\"2\"/>",
        "<1a/>",
        "<a 1x=\"v\"/>",
        "<a\u{A0}x=\"1\"/>",
        "<a><?xml version=\"1.0\"?></a>",
        "<?XML version=\"1.0\"?><a/>",
        "<a:b:c xmlns:a=\"u\"/>",
        "<a xmlns:p=\"\"/>",
    ] {
        let result = parse(xml);

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
    }
}

#[test]
fn parse_rejects_undeclared_namespace_prefix() {
    for xml in [
        "<p:Root/>",
        "<Root p:value=\"1\"/>",
        "<a:Root xmlns:a=\"urn:a\"><b:Child/></a:Root>",
        "<Root><a:Child xmlns:a=\"urn:a\"/><a:Child/></Root>",
        "<Root><Child xmlns:a=\"urn:a\"></Child><a:Child/></Root>",
    ] {
        let result = parse(xml);

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
    }
}

#[test]
fn parse_roots_rejects_undeclared_namespace_prefix() {
    for xml in [
        "<Root/><p:Second/>",
        "<a:Root xmlns:a=\"urn:a\"></a:Root><a:Second/>",
    ] {
        let result = parse_roots(xml);

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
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
        let result = parse(xml);

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
    }
}

#[test]
fn parse_rejects_attributes_with_the_same_expanded_name() {
    for xml in [
        "<Root xmlns:a=\"urn:a\" xmlns:b=\"urn:a\" a:value=\"1\" b:value=\"2\"/>",
        "<Root xmlns:a=\"urn:a\" xmlns:b=\"&#x75;rn:a\" a:value=\"1\" b:value=\"2\"/>",
        "<Root xmlns:a=\"urn:a\"><Child a:value=\"1\" xmlns:b=\"urn:a\" b:value=\"2\"/></Root>",
    ] {
        let result = parse(xml);

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
    }
}

#[test]
fn parse_accepts_prefixes_declared_on_an_ancestor_and_the_xml_prefix() -> Result<(), SamlError> {
    let document = parse(concat!(
        "<a:Root xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" xml:lang=\"en\">",
        "<a:Child a:value=\"1\" b:value=\"2\" value=\"3\"/>",
        "</a:Root>",
    ))?;

    assert_eq!(document.root.attr("lang"), None);
    assert_eq!(
        document.root.children[0].attrs,
        vec![("value".to_string(), "3".to_string())]
    );
    Ok(())
}

#[test]
fn parse_accepts_the_xml_namespace_written_with_a_character_reference() -> Result<(), SamlError> {
    let document = parse(concat!(
        "<Root xmlns:xml=\"&#x68;ttp://www.w3.org/XML/1998/namespace\" ",
        "xmlns:a=\"&#x75;rn:a\" xml:lang=\"en\" a:value=\"1\"/>",
    ))?;

    assert!(document.root.attrs.is_empty());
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

        assert!(matches!(result, Err(SamlError::Xml(_))), "{xml:?}");
    }
}

#[test]
fn parse_roots_preserves_multiple_root_collection() -> Result<(), SamlError> {
    let roots = parse_roots("<Root/><Second/>")?;

    assert_eq!(roots.len(), 2);
    Ok(())
}

fn limit_hit<T>(result: Result<T, SamlError>) -> bool {
    matches!(result, Err(SamlError::Invalid(message)) if message.contains(XML_LIMIT_EXCEEDED))
}

#[test]
fn rejects_xml_over_byte_limit() {
    let limits = XmlLimits {
        max_bytes: 4,
        ..Default::default()
    };

    assert!(limit_hit(parse_with_limits("<Root/>", limits)));
}

#[test]
fn rejects_xml_over_depth_limit() {
    let limits = XmlLimits {
        max_depth: 2,
        ..Default::default()
    };

    assert!(limit_hit(parse_with_limits("<a><b><c/></b></a>", limits)));
}

#[test]
fn rejects_xml_over_node_limit() {
    let limits = XmlLimits {
        max_nodes: 2,
        ..Default::default()
    };

    assert!(limit_hit(parse_with_limits("<a><b/><c/></a>", limits)));
}

#[test]
fn rejects_xml_over_attribute_count_limit() {
    let limits = XmlLimits {
        max_attributes_per_element: 1,
        ..Default::default()
    };

    assert!(limit_hit(parse_with_limits("<a x=\"1\" y=\"2\"/>", limits)));
}

#[test]
fn rejects_xml_over_default_attribute_count_limit() {
    let mut xml = String::from("<Response");
    for index in 0..=DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT {
        xml.push_str(&format!(" attr{index}=\"value{index}\""));
    }
    xml.push_str("/>");

    assert!(limit_hit(parse(&xml)));
}

#[test]
fn rejects_xml_over_default_namespace_declaration_count_limit() {
    let mut xml = String::from("<Response");
    for index in 0..=DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT {
        xml.push_str(&format!(" xmlns:p{index}=\"urn:test:{index}\""));
    }
    xml.push_str("/>");

    assert!(limit_hit(parse(&xml)));
}

fn nested_namespace_bindings(levels: usize) -> String {
    let mut xml = String::new();
    for index in 0..levels {
        xml.push_str(&format!("<e{index} xmlns:p{index}=\"urn:test:{index}\">"));
    }
    for index in (0..levels).rev() {
        xml.push_str(&format!("</e{index}>"));
    }
    xml
}

#[test]
fn rejects_xml_over_default_namespace_bindings_in_scope_limit() -> Result<(), SamlError> {
    parse(&nested_namespace_bindings(
        DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT,
    ))?;

    assert!(limit_hit(parse(&nested_namespace_bindings(
        DEFAULT_XML_MAX_ATTRIBUTES_PER_ELEMENT + 1
    ))));
    Ok(())
}

#[test]
fn duplicate_attribute_returns_xml_error() {
    let result = parse("<Response ID=\"first\" ID=\"second\"/>");

    assert!(matches!(result, Err(SamlError::Xml(_))));
}

#[test]
fn rejects_xml_over_attribute_value_limit() {
    let limits = XmlLimits {
        max_attribute_value_bytes: 3,
        ..Default::default()
    };

    assert!(limit_hit(parse_with_limits("<a x=\"1234\"/>", limits)));
}

#[test]
fn rejects_xml_over_text_limit() {
    let limits = XmlLimits {
        max_text_bytes: 3,
        ..Default::default()
    };

    assert!(limit_hit(parse_with_limits("<a>1234</a>", limits)));
}

fn limit_named<T>(result: Result<T, SamlError>, expected: &str) -> bool {
    matches!(result, Err(SamlError::Invalid(message)) if message == expected)
}

#[test]
fn a_namespace_name_the_signature_parser_copies_counts_for_each_name_that_uses_it(
) -> Result<(), SamlError> {
    let limits = XmlLimits {
        max_bytes: 2_000,
        ..XmlLimits::default()
    };
    let reference = format!("urn:&#97;{}", "b".repeat(95));
    let literal = format!("urn:a{}", "b".repeat(95));
    let quoted = format!("urn:a\"{}", "b".repeat(94));
    let [tab, line_feed, carriage_return] =
        ["\t", "\n", "\r"].map(|whitespace| format!("urn:{whitespace}{}", "b".repeat(95)));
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
        (elements, &tab, &literal, 19),
        (elements, &line_feed, &literal, 19),
        (elements, &carriage_return, &literal, 19),
        (xml_attributes, xml_reference, xml_literal, 55),
    ] {
        parse_with_limits(&document(counted, most), limits)?;
        parse_with_limits(&document(uncounted, most + 1), limits)?;
        let over = document(counted, most + 1);
        assert!(
            limit_named(
                parse_with_limits(&over, limits),
                "ERR_XML_LIMIT_EXCEEDED: max XML decoded namespace name bytes exceeded (2000)"
            ),
            "{over}"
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
        parse_with_limits(&xml, limits)?;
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
        assert!(
            limit_named(
                parse_with_limits(&xml, limits),
                "ERR_XML_LIMIT_EXCEEDED: max XML namespace name bytes in scope exceeded (100)"
            ),
            "{xml}"
        );
    }
    Ok(())
}
