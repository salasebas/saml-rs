use crate::constants::ParserType;
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::flow::MessageAuthentication;
use crate::xml::protocol_element::SamlElement;

/// Replace the requested subject only when the decrypted request passes
/// the schema, profile and XML limits. Otherwise keep the original
/// EncryptedID for the error response (Core §3.4.1.4).
///
/// # Errors
///
/// Returns an error when the decryption key does not load, or when the
/// request exceeds the decryption work or an XML limit before decryption.
pub(super) fn decrypt_requested_subject(
    xml: &mut String,
    root: &mut SamlElement,
    setting: &EntitySetting,
    authentication: MessageAuthentication,
) -> Result<(), SamlError> {
    if let Some(decrypted) = decrypted_content(xml, setting, authentication)? {
        if let Ok(parsed) = read_decrypted_request(&decrypted, setting) {
            *xml = decrypted;
            *root = parsed;
        }
    }
    Ok(())
}

fn read_decrypted_request(
    saml_content: &str,
    setting: &EntitySetting,
) -> Result<SamlElement, SamlError> {
    let root = crate::schema::document(saml_content, setting.xml_limits, setting.schema_validator)?;
    crate::xml::validate_protocol_profile(&root, ParserType::SamlRequest)?;
    Ok(root)
}

#[cfg(crypto)]
fn decrypted_content(
    xml: &str,
    setting: &EntitySetting,
    authentication: MessageAuthentication,
) -> Result<Option<String>, SamlError> {
    use crate::crypto::enc::decrypt_authn_request_encrypted_id;

    if setting.decryption_keys.is_empty() {
        return Ok(None);
    }
    decrypt_authn_request_encrypted_id(
        xml,
        &setting.decryption_keys,
        crate::crypto::enc::AssertionDecryptionOptions {
            authentication,
            ..setting.into()
        },
        setting.xml_limits,
    )
}

#[cfg(not(crypto))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "The provider implementation can fail and shares this interface"
)]
fn decrypted_content(
    _xml: &str,
    _setting: &EntitySetting,
    _authentication: MessageAuthentication,
) -> Result<Option<String>, SamlError> {
    Ok(None)
}
