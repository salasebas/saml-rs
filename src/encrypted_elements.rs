#[cfg(crypto)]
use crate::constants::ParserType;
use crate::error::SamlError;
use crate::flow::FlowOptions;
#[cfg(crypto)]
use crate::xml::XmlLimits;

#[cfg(crypto)]
pub(crate) fn carries_encrypted_elements(saml_content: &str) -> Result<bool, SamlError> {
    crate::crypto::enc::carries_encrypted_assertion_elements(saml_content)
}

#[cfg(not(crypto))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "The provider parses XML and can fail through this interface"
)]
pub(crate) fn carries_encrypted_elements(_saml_content: &str) -> Result<bool, SamlError> {
    Ok(false)
}

#[cfg(crypto)]
pub(crate) fn decrypt_verified_assertion_elements(
    saml_content: &str,
    assertion: Option<&str>,
    opts: &FlowOptions<'_>,
) -> Result<(String, Option<String>), SamlError> {
    use crate::constants::ParserType;
    use crate::crypto::{enc::decrypt_assertion_elements, keys::load_decryption_keys};
    use crate::xml::validate_protocol_profile;

    let keys = load_decryption_keys(opts.decryption_keys)?;
    let content = decrypt_assertion_elements(
        saml_content,
        &keys,
        opts.into(),
        opts.xml_limits,
        opts.assertion_elements,
    )?;
    crate::schema::document(&content, opts.xml_limits, opts.schema_validator)?;
    validate_protocol_profile(&content, ParserType::SamlResponse, opts.xml_limits)?;
    let assertion = assertion
        .map(|assertion| {
            let position = direct_assertion_position(saml_content, assertion, opts.xml_limits)?;
            direct_assertion(&content, position, opts.xml_limits)
        })
        .transpose()?;
    Ok((content, assertion))
}

#[cfg(crypto)]
fn direct_assertion_position(
    response: &str,
    assertion: &str,
    limits: XmlLimits,
) -> Result<usize, SamlError> {
    let start = response
        .find(assertion)
        .ok_or(SamlError::SignedReferenceMismatch)?;
    let document = crate::xml::dom::parse_document(response, limits)?;
    let position = document
        .root
        .children_named("Assertion")
        .position(|node| node.start == start);
    position.ok_or(SamlError::SignedReferenceMismatch)
}

#[cfg(crypto)]
fn direct_assertion(
    response: &str,
    position: usize,
    limits: XmlLimits,
) -> Result<String, SamlError> {
    let document = crate::xml::dom::parse_document(response, limits)?;
    let node = document
        .root
        .children_named("Assertion")
        .nth(position)
        .ok_or(SamlError::SignedReferenceMismatch)?;
    Ok(response[node.start..node.end].to_string())
}

#[cfg(not(crypto))]
pub(crate) fn decrypt_verified_assertion_elements(
    _saml_content: &str,
    _assertion: Option<&str>,
    _opts: &FlowOptions<'_>,
) -> Result<(String, Option<String>), SamlError> {
    Err(SamlError::Unsupported(
        "XML decryption requires a crypto provider feature".into(),
    ))
}

#[cfg(crypto)]
pub(crate) fn should_decrypt_assertions(
    root: &crate::xml::dom::Node,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
) -> bool {
    !opts.decryption_keys.is_empty()
        && parser_type == ParserType::SamlResponse
        && (opts.require_encrypted_assertions || root.child_named("EncryptedAssertion").is_some())
}

#[cfg(crypto)]
pub(crate) struct DecryptedResponse {
    pub xml: String,
    pub document: crate::xml::dom::Document,
    pub assertions: Vec<std::ops::Range<usize>>,
}

#[cfg(crypto)]
pub(crate) fn decrypt_assertions(
    xml: &str,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
) -> Result<DecryptedResponse, SamlError> {
    use crate::crypto::{enc::decrypt_assertions_with_limits, keys::load_decryption_keys};

    let (content, assertions) = decrypt_assertions_with_limits(
        xml,
        &load_decryption_keys(opts.decryption_keys)?,
        opts.into(),
        opts.xml_limits,
    )?;
    let document = crate::schema::document(&content, opts.xml_limits, opts.schema_validator)?;
    crate::xml::validate_protocol_profile(&content, parser_type, opts.xml_limits)?;
    Ok(DecryptedResponse {
        xml: content,
        document,
        assertions,
    })
}
