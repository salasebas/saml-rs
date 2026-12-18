use super::dom::{self, Attribute, Element, XmlLimits};
use crate::error::SamlError;
use crate::util::{camel_case, Value};

#[derive(Debug, Clone)]
pub(crate) struct ExtractorField<'src> {
    key: &'static str,
    local_path: &'static [&'static str],
    attributes: &'static [&'static str],
    context: bool,
    shortcut: Option<&'src str>,
}

impl<'src> ExtractorField<'src> {
    pub(crate) fn new(key: &'static str, path: &'static [&'static str]) -> Self {
        Self {
            key,
            local_path: path,
            attributes: &[],
            context: false,
            shortcut: None,
        }
    }

    pub(crate) fn attrs(mut self, attributes: &'static [&'static str]) -> Self {
        self.attributes = attributes;
        self
    }

    pub(crate) fn capture_source(mut self) -> Self {
        self.context = true;
        self
    }

    pub(crate) fn source_xml(mut self, xml: &'src str) -> Self {
        self.shortcut = Some(xml);
        self
    }
}

fn select_path<'a, N, A>(
    root: &'a Element<N, A>,
    path: &[&str],
    matches: &mut Vec<&'a Element<N, A>>,
) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if root.local_name != *first {
        return;
    }
    if rest.is_empty() {
        matches.push(root);
    } else {
        for child in &root.children {
            select_path(child, rest, matches);
        }
    }
}

fn one_or_array(mut values: Vec<Value>) -> Value {
    if values.len() == 1 {
        values.pop().unwrap_or(Value::Null)
    } else {
        Value::Array(values)
    }
}

fn extract_field<N, A: Attribute>(
    src: &str,
    root: &Element<N, A>,
    field: &ExtractorField<'_>,
) -> Value {
    let mut nodes = Vec::new();
    select_path(root, field.local_path, &mut nodes);

    if field.context {
        return match nodes.len() {
            0 => Value::Null,
            1 => Value::Str(src[nodes[0].start..nodes[0].end].to_string()),
            _ => Value::Array(
                nodes
                    .iter()
                    .map(|n| Value::Str(src[n.start..n.end].to_string()))
                    .collect(),
            ),
        };
    }

    if field.attributes.len() > 1 {
        let objs: Vec<Value> = nodes
            .iter()
            .map(|n| {
                let entries: Vec<(String, Value)> = field
                    .attributes
                    .iter()
                    .filter_map(|a| {
                        n.attr(a)
                            .map(|v| (camel_case(a), Value::Str(v.to_string())))
                    })
                    .collect();
                Value::Object(entries)
            })
            .collect();
        return one_or_array(objs);
    }

    if field.attributes.len() == 1 {
        let attr = field.attributes[0];
        return match nodes.iter().find_map(|n| n.attr(attr)) {
            Some(v) => Value::Str(v.to_string()),
            None => Value::Null,
        };
    }

    match nodes.len() {
        0 => Value::Null,
        1 => Value::Str(nodes[0].text.to_string()),
        _ => Value::Array(
            nodes
                .iter()
                .map(|n| Value::Str(n.text.to_string()))
                .collect(),
        ),
    }
}

#[cfg(test)]
pub(crate) fn extract(xml: &str, fields: &[ExtractorField<'_>]) -> Result<Value, SamlError> {
    extract_with_limits(xml, fields, XmlLimits::default())
}

pub(crate) fn extract_with_limits(
    xml: &str,
    fields: &[ExtractorField<'_>],
    limits: XmlLimits,
) -> Result<Value, SamlError> {
    let root_doc = dom::parse_fragment_with_limits(xml, limits)?;
    extract_from_root(xml, &root_doc.root, None, fields, limits)
}

pub(crate) fn extract_from_root<N, A: Attribute>(
    xml: &str,
    root: &Element<N, A>,
    selected: Option<&Element<N, A>>,
    fields: &[ExtractorField<'_>],
    limits: XmlLimits,
) -> Result<Value, SamlError> {
    let mut shortcut_docs: Vec<(&str, dom::Document)> = Vec::new();
    let mut out: Vec<(String, Value)> = Vec::with_capacity(fields.len());
    for field in fields {
        let value = match field.shortcut {
            Some(shortcut) if shortcut == xml => extract_field(xml, root, field),
            Some(shortcut) => {
                if let Some(node) = selected.filter(|node| {
                    let source = &xml[node.start..node.end];
                    std::ptr::eq(source, shortcut) || source == shortcut
                }) {
                    extract_field(xml, node, field)
                } else {
                    let doc = cached_shortcut(&mut shortcut_docs, shortcut, limits)?;
                    extract_field(shortcut, &doc.root, field)
                }
            }
            None => extract_field(xml, root, field),
        };
        out.push((field.key.to_string(), value));
    }
    Ok(Value::Object(out))
}

fn cached_shortcut<'cache, 'src>(
    cache: &'cache mut Vec<(&'src str, dom::Document)>,
    shortcut: &'src str,
    limits: XmlLimits,
) -> Result<&'cache dom::Document, SamlError> {
    if let Some(index) = cache.iter().position(|(cached, _)| *cached == shortcut) {
        return Ok(&cache[index].1);
    }
    cache.push((shortcut, dom::parse_fragment_with_limits(shortcut, limits)?));
    let index = cache.len() - 1;
    Ok(&cache[index].1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::fields;

    const RESPONSE: &str = include_str!("../../tests/fixtures/misc/response.xml");

    fn assertion_of(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
        let field = ExtractorField::new("a", &["Response", "Assertion"]).capture_source();
        let value = extract(xml, std::slice::from_ref(&field))?;
        Ok(value.get_str("a").ok_or("assertion present")?.to_string())
    }

    #[test]
    fn camel_case_matches_camelcase_lib() {
        assert_eq!(camel_case("ID"), "id");
        assert_eq!(camel_case("IssueInstant"), "issueInstant");
        assert_eq!(camel_case("SessionNotOnOrAfter"), "sessionNotOnOrAfter");
        assert_eq!(camel_case("WantAssertionsSigned"), "wantAssertionsSigned");
        assert_eq!(camel_case("isDefault"), "isDefault");
        assert_eq!(
            camel_case("AssertionConsumerServiceURL"),
            "assertionConsumerServiceUrl"
        );
    }

    #[test]
    fn multiple_and_single_attributes() -> Result<(), Box<dyn std::error::Error>> {
        let result = extract(
            RESPONSE,
            &[ExtractorField::new("response", &["Response"]).attrs(&["ID", "Destination"])],
        )?;
        assert_eq!(
            result.get_str("response.id"),
            Some("_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6")
        );
        assert_eq!(
            result.get_str("response.destination"),
            Some("http://sp.example.com/demo1/index.php?acs")
        );

        let status = extract(
            RESPONSE,
            &[
                ExtractorField::new("statusCode", &["Response", "Status", "StatusCode"])
                    .attrs(&["Value"]),
            ],
        )?;
        assert_eq!(
            status.get_str("statusCode"),
            Some("urn:oasis:names:tc:SAML:2.0:status:Success")
        );
        Ok(())
    }

    #[test]
    fn inner_text_and_context() -> Result<(), Box<dyn std::error::Error>> {
        let audience = extract(
            RESPONSE,
            &[ExtractorField::new(
                "audience",
                &[
                    "Response",
                    "Assertion",
                    "Conditions",
                    "AudienceRestriction",
                    "Audience",
                ],
            )],
        )?;
        assert_eq!(
            audience.get_str("audience"),
            Some("https://sp.example.com/metadata")
        );

        let ctx = extract(
            RESPONSE,
            &[
                ExtractorField::new("status", &["Response", "Status"]).capture_source(),
                ExtractorField::new("sig", &["Response", "Signature"]).capture_source(),
            ],
        )?;
        assert!(ctx
            .get_str("status")
            .unwrap_or_default()
            .contains("StatusCode"));
        assert!(ctx.get("sig").map(Value::is_null).unwrap_or(false));
        Ok(())
    }

    #[test]
    fn context_span_preserves_source_around_non_element_events(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = concat!(
            "<?xml version=\"1.0\"?>",
            "<!--before response-->",
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">",
            "<?target instruction?>",
            "<saml:Assertion ID=\"a1\"><![CDATA[text]]><!--inside-->",
            "<saml:Subject>subject</saml:Subject></saml:Assertion>",
            "</samlp:Response>",
        );
        let expected = concat!(
            "<saml:Assertion ID=\"a1\"><![CDATA[text]]><!--inside-->",
            "<saml:Subject>subject</saml:Subject></saml:Assertion>",
        );
        let result = extract(
            xml,
            &[ExtractorField::new("assertion", &["Response", "Assertion"]).capture_source()],
        )?;

        assert_eq!(result.get_str("assertion"), Some(expected));
        Ok(())
    }

    #[test]
    fn login_response_field_set() -> Result<(), Box<dyn std::error::Error>> {
        let assertion = assertion_of(RESPONSE)?;
        let result = extract(RESPONSE, &fields::login_response_fields(&assertion))?;
        assert_eq!(
            result.get_str("nameID"),
            Some("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7")
        );
        assert_eq!(
            result.get_str("issuer"),
            Some("https://idp.example.com/metadata")
        );
        assert_eq!(
            result.get_str("response.inResponseTo"),
            Some("_41e758fee373d51639552c4b040b1090e97f6685")
        );
        Ok(())
    }

    #[test]
    fn login_response_fields_read_name_id_qualifiers() -> Result<(), Box<dyn std::error::Error>> {
        let response = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r"><saml:Assertion ID="_a"><saml:Subject><saml:NameID NameQualifier="https://idp.example.com" SPNameQualifier="https://sp.example.com" Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" SPProvidedID="alias">pseudonym</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"#;
        let assertion = assertion_of(response)?;
        let result = extract(response, &fields::login_response_fields(&assertion))?;
        assert_eq!(
            [
                result.get_str("nameIDQualifiers.nameQualifier"),
                result.get_str("nameIDQualifiers.spNameQualifier"),
                result.get_str("nameIDQualifiers.spProvidedId"),
            ],
            [
                Some("https://idp.example.com"),
                Some("https://sp.example.com"),
                Some("alias"),
            ]
        );

        let result = extract(
            RESPONSE,
            &fields::login_response_fields(&assertion_of(RESPONSE)?),
        )?;
        assert_eq!(result.get_str("nameIDQualifiers.nameQualifier"), None);
        Ok(())
    }

    #[test]
    fn identical_shortcut_strings_stay_distinct_from_other_documents(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let shared = "<Assertion ID=\"one\"><NameID>shared</NameID></Assertion>";
        let shared_again = shared.to_string();
        let other = "<Assertion ID=\"two\"><NameID>other</NameID></Assertion>";
        let root = "<Response><Issuer>root-issuer</Issuer></Response>";
        let result = extract(
            root,
            &[
                ExtractorField::new("sharedId", &["Assertion"])
                    .attrs(&["ID"])
                    .source_xml(shared),
                ExtractorField::new("sharedName", &["Assertion", "NameID"])
                    .source_xml(&shared_again),
                ExtractorField::new("otherName", &["Assertion", "NameID"]).source_xml(other),
                ExtractorField::new("issuer", &["Response", "Issuer"]),
                ExtractorField::new("sharedContext", &["Assertion"])
                    .capture_source()
                    .source_xml(shared),
            ],
        )?;

        assert_eq!(result.get_str("sharedId"), Some("one"));
        assert_eq!(result.get_str("sharedName"), Some("shared"));
        assert_eq!(result.get_str("otherName"), Some("other"));
        assert_eq!(result.get_str("issuer"), Some("root-issuer"));
        assert_eq!(result.get_str("sharedContext"), Some(shared));
        Ok(())
    }

    #[test]
    fn reused_assertion_preserves_source_and_does_not_replace_other_shortcuts(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let first = "<s:Assertion><s:Issuer>first</s:Issuer></s:Assertion>";
        let second = "<s:Assertion><s:Issuer>second</s:Issuer></s:Assertion>";
        let xml = format!(
            r#"<Response xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion">{first}{second}</Response>"#
        );
        let limits = XmlLimits::default();
        let document = dom::parse_document(&xml, limits)?;
        let selected = document
            .root
            .children_named("Assertion")
            .nth(1)
            .ok_or("second assertion")?;
        let fields = [
            ExtractorField::new("issuer", &["Assertion", "Issuer"]).source_xml(second),
            ExtractorField::new("source", &["Assertion", "Issuer"])
                .capture_source()
                .source_xml(second),
            ExtractorField::new("other", &["Assertion", "Issuer"]).source_xml(first),
        ];
        assert_eq!(
            extract_from_root(&xml, &document.root, Some(selected), &fields, limits)?,
            extract(&xml, &fields)?
        );
        Ok(())
    }

    #[test]
    fn shortcut_equal_to_the_root_document_reads_that_document(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = "<Assertion ID=\"a\"><NameID>n</NameID></Assertion>";
        let owned = xml.to_string();
        let result = extract(
            xml,
            &[
                ExtractorField::new("id", &["Assertion"])
                    .attrs(&["ID"])
                    .source_xml(&owned),
                ExtractorField::new("name", &["Assertion", "NameID"]),
                ExtractorField::new("context", &["Assertion"])
                    .capture_source()
                    .source_xml(&owned),
            ],
        )?;

        assert_eq!(result.get_str("id"), Some("a"));
        assert_eq!(result.get_str("name"), Some("n"));
        assert_eq!(result.get_str("context"), Some(xml));
        Ok(())
    }

    #[test]
    fn shortcut_parser_limits_still_apply() {
        let limits = XmlLimits {
            max_bytes: 4,
            ..XmlLimits::default()
        };
        let result = extract_with_limits(
            "<R/>",
            &[ExtractorField::new("name", &["Assertion", "NameID"]).source_xml("<Assertion/>")],
            limits,
        );

        assert!(
            matches!(
                result,
                Err(SamlError::LimitExceeded {
                    limit: crate::ResourceLimit::XmlBytes,
                    maximum: 4
                })
            ),
            "expected the shortcut to exceed max_bytes, got {result:?}"
        );
    }
}
