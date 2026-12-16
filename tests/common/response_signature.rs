pub(crate) fn without_response_signature(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let doc = roxmltree::Document::parse(xml)?;
    let signature = doc
        .root_element()
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature")))
        .ok_or("missing response signature")?;
    let mut unsigned = xml.to_owned();
    unsigned.replace_range(signature.range(), "");
    Ok(unsigned)
}
