use crate::SamlError;

/// A schema validator that rejects XML by returning an error reason.
///
/// The callback receives a complete peer document after baseline parser checks,
/// including SOAP envelopes and protocol documents after decryption. It must
/// support the schemas for every input used by the configured role. It can run
/// more than once per operation and must not rely on call counts.
/// No callback is installed by default. Built-in protocol checks always run.
///
/// The document is the decoded characters, and its XML declaration still
/// names the encoding the document arrived in, such as `UTF-16` for a UTF-16
/// browser binding message. A callback that hands the string's bytes to an
/// XML parser tells the parser that they are UTF-8.
pub type SchemaValidator = fn(&str) -> Result<(), String>;

pub(crate) fn validator_addresses_equal(
    left: Option<SchemaValidator>,
    right: Option<SchemaValidator>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => std::ptr::fn_addr_eq(left, right),
        (None, Some(_)) | (Some(_), None) => false,
    }
}

pub(crate) fn validate(xml: &str, validator: Option<SchemaValidator>) -> Result<(), SamlError> {
    if let Some(validate) = validator {
        validate(xml).map_err(SamlError::Invalid)?;
    }
    Ok(())
}

pub(crate) fn document(
    xml: &str,
    limits: crate::XmlLimits,
    validator: Option<SchemaValidator>,
) -> Result<crate::xml::dom::QualifiedElement, SamlError> {
    let root = crate::xml::dom::parse_qualified_document(xml, limits)?;
    validate(xml, validator)?;
    Ok(root)
}
