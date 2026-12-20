#[cfg(crypto)]
use crate::constants::ParserType;
use crate::error::SamlError;
use crate::flow::{FlowOptions, MessageAuthentication};
use crate::xml::dom::QualifiedElement;

#[cfg(crypto)]
pub(crate) fn carries_encrypted_elements(saml_content: &str) -> Result<bool, SamlError> {
    let mut source = crate::crypto::verify::SignatureSource::new(saml_content);
    crate::crypto::enc::carries_encrypted_assertion_elements(source.document()?)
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
    original_root: &QualifiedElement,
    assertion: Option<&str>,
    authentication: MessageAuthentication,
    accounted_work: usize,
    opts: &FlowOptions<'_>,
) -> Result<(String, QualifiedElement, Option<std::ops::Range<usize>>), SamlError> {
    use crate::constants::ParserType;
    use crate::crypto::{enc::decrypt_assertion_elements, keys::load_decryption_keys};
    use crate::xml::validate_protocol_profile;

    let keys = load_decryption_keys(opts.decryption_keys)?;
    let content = decrypt_assertion_elements(
        saml_content,
        &keys,
        crate::crypto::enc::AssertionDecryptionOptions {
            authentication,
            accounted_work,
            ..opts.into()
        },
        opts.xml_limits,
        opts.assertion_elements,
    )?;
    let root = crate::schema::document(&content, opts.xml_limits, opts.schema_validator)?;
    validate_protocol_profile(&root, ParserType::SamlResponse)?;
    let assertion = assertion
        .map(|assertion| {
            let position = direct_assertion_position(saml_content, assertion, original_root)?;
            direct_assertion(position, &root)
        })
        .transpose()?;
    Ok((content, root, assertion))
}

#[cfg(crypto)]
fn direct_assertion_position(
    response: &str,
    assertion: &str,
    root: &QualifiedElement,
) -> Result<usize, SamlError> {
    let start = response
        .find(assertion)
        .ok_or(SamlError::SignedReferenceMismatch)?;
    let position = root
        .children_named("Assertion")
        .position(|node| node.start == start);
    position.ok_or(SamlError::SignedReferenceMismatch)
}

#[cfg(crypto)]
fn direct_assertion(
    position: usize,
    root: &QualifiedElement,
) -> Result<std::ops::Range<usize>, SamlError> {
    let node = root
        .children_named("Assertion")
        .nth(position)
        .ok_or(SamlError::SignedReferenceMismatch)?;
    Ok(node.start..node.end)
}

#[cfg(not(crypto))]
pub(crate) fn decrypt_verified_assertion_elements(
    _saml_content: &str,
    _root: &QualifiedElement,
    _assertion: Option<&str>,
    _authentication: MessageAuthentication,
    _accounted_work: usize,
    _opts: &FlowOptions<'_>,
) -> Result<(String, QualifiedElement, Option<std::ops::Range<usize>>), SamlError> {
    Err(SamlError::Unsupported(
        "XML decryption requires a crypto provider feature".into(),
    ))
}

#[cfg(crypto)]
pub(crate) fn should_decrypt_assertions(
    root: &QualifiedElement,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
) -> bool {
    !opts.decryption_keys.is_empty()
        && parser_type == ParserType::SamlResponse
        && (opts.require_encrypted_assertions || root.child_named("EncryptedAssertion").is_some())
}

#[cfg(crypto)]
pub(crate) struct DecryptedResponse {
    pub work: usize,
    pub xml: String,
    pub root: QualifiedElement,
    pub assertions: Vec<std::ops::Range<usize>>,
}

#[cfg(crypto)]
pub(crate) fn decrypt_assertions(
    source: crate::crypto::verify::SignatureSource<'_>,
    parser_type: ParserType,
    authentication: MessageAuthentication,
    opts: &FlowOptions<'_>,
) -> Result<DecryptedResponse, SamlError> {
    use crate::crypto::{enc::decrypt_assertions_with_limits, keys::load_decryption_keys};

    let decrypted = decrypt_assertions_with_limits(
        source,
        &load_decryption_keys(opts.decryption_keys)?,
        crate::crypto::enc::AssertionDecryptionOptions {
            authentication,
            ..opts.into()
        },
        opts.xml_limits,
    )?;
    let root = crate::schema::document(&decrypted.xml, opts.xml_limits, opts.schema_validator)?;
    crate::xml::validate_protocol_profile(&root, parser_type)?;
    Ok(DecryptedResponse {
        xml: decrypted.xml,
        work: decrypted.work,
        root,
        assertions: decrypted.plaintext_ranges,
    })
}
