use saml_rs::util::Value;
use saml_rs::xml::{extract, ExtractorField};

const RESPONSE: &str = include_str!("../../tests/fixtures/misc/response_signed.xml");

#[test]
fn fetch_multiple_attributes() -> Result<(), Box<dyn std::error::Error>> {
    let r = extract(
        RESPONSE,
        &[ExtractorField::new("response", &["Response"]).attrs(&["ID", "Destination"])],
    )?;
    assert_eq!(
        r.get_str("response.id"),
        Some("_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6")
    );
    assert_eq!(
        r.get_str("response.destination"),
        Some("http://sp.example.com/demo1/index.php?acs")
    );
    Ok(())
}

#[test]
fn fetch_single_attributes() -> Result<(), Box<dyn std::error::Error>> {
    let r = extract(
        RESPONSE,
        &[
            ExtractorField::new("statusCode", &["Response", "Status", "StatusCode"])
                .attrs(&["Value"]),
        ],
    )?;
    assert_eq!(
        r.get_str("statusCode"),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
    Ok(())
}

#[test]
fn fetch_inner_context_of_leaf_node() -> Result<(), Box<dyn std::error::Error>> {
    let r = extract(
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
        r.get_str("audience"),
        Some("https://sp.example.com/metadata")
    );
    Ok(())
}

#[test]
fn fetch_entire_context_of_non_existing_node() -> Result<(), Box<dyn std::error::Error>> {
    let r = extract(
        RESPONSE,
        &[ExtractorField::new(
            "assertionSignature",
            &["Response", "Assertion", "Signature"],
        )
        .capture_source()],
    )?;
    assert!(r
        .get("assertionSignature")
        .map(Value::is_null)
        .unwrap_or(false));
    Ok(())
}

#[test]
fn fetch_entire_context_of_existing_node() -> Result<(), Box<dyn std::error::Error>> {
    let r = extract(
        RESPONSE,
        &[ExtractorField::new("messageSignature", &["Response", "Signature"]).capture_source()],
    )?;
    assert!(!r
        .get("messageSignature")
        .map(Value::is_null)
        .unwrap_or(true));
    Ok(())
}
