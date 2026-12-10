//! `<EncryptedID>` in the requested `<Subject>` of a received `<AuthnRequest>`.

use crate::entity::EntitySetting;
use crate::flow::FlowResult;

/// `flow` with the `<EncryptedID>` of its requested `<Subject>` replaced by
/// the `<NameID>` it carries, decrypted with the identity provider's
/// decryption key.
///
/// Without a decryption key, for an unauthenticated request whose
/// `EncryptedData` is not AES-GCM, and when the `<EncryptedID>` does not
/// decrypt to one `<NameID>` with a value, which passes the schema validator,
/// the protocol profile, the XML limits, and extraction, `flow` is returned
/// unchanged. Its `<EncryptedID>` then stays unread, and the identity
/// provider answers with an error `<Response>` (Core §3.4.1.4).
///
/// # Errors
///
/// Returns an error when the decryption key does not load.
pub(super) fn decrypt_requested_subject(
    flow: FlowResult,
    setting: &EntitySetting,
    message_authenticated: bool,
) -> Result<FlowResult, crate::error::SamlError> {
    Ok(decrypted(&flow, setting, message_authenticated)?.unwrap_or(flow))
}

#[cfg(crypto)]
fn decrypted(
    flow: &FlowResult,
    setting: &EntitySetting,
    message_authenticated: bool,
) -> Result<Option<FlowResult>, crate::error::SamlError> {
    use crate::crypto::enc::{
        decrypt_authn_request_encrypted_id, AssertionDecryptionOptions, RequestAuthentication,
    };

    let Some(key_pem) = setting.enc_private_key.as_deref() else {
        return Ok(None);
    };
    let authentication = if message_authenticated {
        RequestAuthentication::Authenticated
    } else {
        RequestAuthentication::Unauthenticated
    };
    let Some(saml_content) = decrypt_authn_request_encrypted_id(
        &flow.saml_content,
        key_pem,
        setting.enc_private_key_pass.as_deref(),
        &setting.additional_decryption_keys,
        AssertionDecryptionOptions {
            allow_rsa15_key_transport_decryption: setting.allow_rsa15_key_transport_decryption,
            allow_cbc_decryption: setting.allow_cbc_decryption,
            max_decryption_work: setting.max_decryption_work,
        },
        setting.xml_limits,
        authentication,
    )?
    else {
        return Ok(None);
    };
    Ok(read_decrypted_request(saml_content, flow, setting).ok())
}

/// The request in `saml_content`, which is `flow` with its decrypted
/// `<NameID>`.
#[cfg(crypto)]
fn read_decrypted_request(
    saml_content: String,
    flow: &FlowResult,
    setting: &EntitySetting,
) -> Result<FlowResult, crate::error::SamlError> {
    use crate::constants::ParserType;

    crate::context::is_valid_xml_with_limits(&saml_content, setting.xml_limits)?;
    crate::xml::validate_protocol_profile(
        &saml_content,
        ParserType::SamlRequest,
        setting.xml_limits,
    )?;
    let extract = crate::xml::extract_with_limits(
        &saml_content,
        &crate::xml::fields::login_request_fields(),
        setting.xml_limits,
    )?;
    Ok(FlowResult {
        saml_content,
        extract,
        sig_alg: flow.sig_alg.clone(),
    })
}

#[cfg(not(crypto))]
fn decrypted(
    _flow: &FlowResult,
    _setting: &EntitySetting,
    _message_authenticated: bool,
) -> Result<Option<FlowResult>, crate::error::SamlError> {
    Ok(None)
}
