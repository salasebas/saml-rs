use std::hint::black_box;
use std::path::PathBuf;

use super::{measure, IDP, REQUEST};
use crate::error::xml_err;
use crate::metadata::IdpMetadata;
use crate::soap::read_soap_body;
use crate::xml::dom::{parse_document, parse_qualified_document, XmlLimits};
use crate::SamlError;

const SOAP: &str = include_str!("../../../tests/fixtures/interop/pysaml2-7.5.5/manage-name-id.xml");

#[test]
#[ignore = "release benchmark of XML readers on a shared corpus"]
fn readers() -> Result<(), Box<dyn std::error::Error>> {
    let directory = PathBuf::from(
        std::env::var_os("SAML_BENCH_CORPUS")
            .ok_or("set SAML_BENCH_CORPUS to the generated corpus")?,
    );
    let limits = XmlLimits::default();
    for (name, values) in [("rsa", 3), ("groups-100", 103), ("groups-500", 503)] {
        let xml = std::fs::read_to_string(directory.join(format!("{name}.xml")))?;
        compare(name, &xml)?;
        let tag = "saml:AttributeValue";
        assert_eq!(xml.matches(tag).count(), values * 2);
        let mut distinct = xml.clone();
        for (index, (start, tag)) in xml.match_indices(tag).enumerate() {
            let replacement = format!("saml:GroupValue{:04}", index / 2);
            assert_eq!(tag.len(), replacement.len());
            distinct.replace_range(start..start + tag.len(), &replacement);
        }
        compare(&format!("{name}-distinct"), &distinct)?;
        let declaration = r#"xmlns:xs="http://www.w3.org/2001/XMLSchema""#;
        assert_eq!(xml.matches(declaration).count(), values);
        let mut namespaces = xml.clone();
        for (index, (start, binding)) in xml.match_indices(declaration).enumerate() {
            let replacement = binding.replace("2001", &format!("{index:04}"));
            namespaces.replace_range(start..start + binding.len(), &replacement);
        }
        compare(&format!("{name}-namespaces"), &namespaces)?;
    }
    let aggregate = std::fs::read_to_string(directory.join("aggregate-1000.xml"))?;
    for (name, xml) in [
        ("metadata", IDP),
        ("aggregate", aggregate.as_str()),
        ("soap", SOAP),
        ("request", std::str::from_utf8(REQUEST)?),
    ] {
        measure(&format!("qualified/{name}"), || {
            parse_qualified_document(black_box(xml), limits)
        })?;
    }
    measure("read/metadata", || IdpMetadata::from_xml(black_box(IDP)))?;
    measure("read/soap", || read_soap_body(black_box(SOAP), limits))?;
    Ok(())
}

fn compare(name: &str, xml: &str) -> Result<(), SamlError> {
    let limits = XmlLimits::default();
    measure(&format!("parse/{name}"), || {
        parse_document(black_box(xml), limits)
    })?;
    measure(&format!("qualified/{name}"), || {
        parse_qualified_document(black_box(xml), limits)
    })?;
    measure(&format!("uppsala/{name}"), || {
        uppsala::parse(black_box(xml)).map_err(xml_err)
    })?;
    measure(&format!("bergshamra-owned/{name}"), || {
        bergshamra::xml::XmlDocument::parse(black_box(xml).to_owned()).map_err(xml_err)
    })
}
