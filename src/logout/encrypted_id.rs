use crate::config::IdentifierEncryptionPolicy;
use crate::constants::namespace;
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::metadata::Metadata;
use crate::model::LogoutRequest;
use crate::xml::protocol_element::SamlElement;

pub(super) fn encrypt_name_id_for_peer(
    xml: String,
    policy: IdentifierEncryptionPolicy,
    init_setting: &EntitySetting,
    target_meta: &Metadata,
    target_role: usize,
) -> Result<String, SamlError> {
    match policy {
        IdentifierEncryptionPolicy::PlaintextIdentifiers => Ok(xml),
        IdentifierEncryptionPolicy::EncryptIdentifiers => {
            encrypt(&xml, init_setting, target_meta, target_role)
        }
    }
}

#[cfg(crypto)]
fn encrypt(
    xml: &str,
    setting: &EntitySetting,
    peer: &Metadata,
    role: usize,
) -> Result<String, SamlError> {
    use crate::crypto::enc::{encrypt_logout_request_name_id, EncryptionRecipient};

    encrypt_logout_request_name_id(
        xml,
        &EncryptionRecipient::from_setting(peer.role_encryption_key_certificates(role), setting),
    )
}

#[cfg(not(crypto))]
fn encrypt(
    _xml: &str,
    _setting: &EntitySetting,
    _peer: &Metadata,
    _role: usize,
) -> Result<String, SamlError> {
    Err(SamlError::Unsupported(
        "XML encryption requires a crypto provider feature".into(),
    ))
}

pub(crate) enum LogoutRequestContent {
    Readable(Box<LogoutRequest>),
    #[cfg_attr(not(crypto), allow(dead_code))]
    Malformed(SamlError),
}

pub(crate) fn decrypt_encrypted_id(
    request: LogoutRequest,
    setting: &EntitySetting,
    document: &SamlElement,
) -> Result<LogoutRequestContent, SamlError> {
    let Some(key_pem) = setting.enc_private_key.as_deref() else {
        return Ok(LogoutRequestContent::Readable(Box::new(request)));
    };
    let carries_encrypted_id = document
        .children
        .iter()
        .any(|child| child.is(namespace::ASSERTION, "EncryptedID"));
    if !carries_encrypted_id {
        return Ok(LogoutRequestContent::Readable(Box::new(request)));
    }
    decrypt(request, key_pem, setting)
}

#[cfg(crypto)]
fn decrypt(
    request: LogoutRequest,
    key_pem: &str,
    setting: &EntitySetting,
) -> Result<LogoutRequestContent, SamlError> {
    use crate::crypto::enc::{decrypt_logout_request_encrypted_id, LogoutRequestEncryptedId};
    use crate::flow::FlowResult;

    let keys = crate::crypto::keys::load_decryption_keys(
        key_pem,
        setting.enc_private_key_pass.as_deref(),
        &setting.additional_decryption_keys,
    )?;
    let flow = request.raw_flow();
    let saml_content = match decrypt_logout_request_encrypted_id(
        &flow.saml_content,
        &keys,
        setting.into(),
        setting.xml_limits,
    )? {
        LogoutRequestEncryptedId::Decrypted(saml_content) => saml_content,
        LogoutRequestEncryptedId::Unread => {
            return Ok(LogoutRequestContent::Readable(Box::new(request)))
        }
        LogoutRequestEncryptedId::Malformed(error) => {
            return Ok(LogoutRequestContent::Malformed(error))
        }
    };
    let extract = match read_decrypted_request(&saml_content, setting) {
        Ok(extract) => extract,
        Err(error @ SamlError::LimitExceeded { .. }) => return Err(error),
        Err(error) => return Ok(LogoutRequestContent::Malformed(error)),
    };
    if extract
        .get_str(crate::xml::fields::name_id::VALUE)
        .is_none()
    {
        return Ok(LogoutRequestContent::Readable(Box::new(request)));
    }
    let reason = request.reason().map(str::to_owned);
    LogoutRequest::from_flow(
        FlowResult {
            saml_content,
            extract,
            sig_alg: flow.sig_alg.clone(),
        },
        reason,
    )
    .map(|request| LogoutRequestContent::Readable(Box::new(request)))
}

#[cfg(crypto)]
fn read_decrypted_request(
    saml_content: &str,
    setting: &EntitySetting,
) -> Result<crate::util::Value, SamlError> {
    crate::schema::document(saml_content, setting.xml_limits, setting.schema_validator)?;
    crate::xml::validate_protocol_profile(
        saml_content,
        crate::constants::ParserType::LogoutRequest,
        setting.xml_limits,
    )?;
    crate::xml::extract_with_limits(
        saml_content,
        &crate::xml::fields::logout_request_fields(),
        setting.xml_limits,
    )
}

#[cfg(not(crypto))]
fn decrypt(
    _: LogoutRequest,
    _: &str,
    _: &EntitySetting,
) -> Result<LogoutRequestContent, SamlError> {
    Err(SamlError::Unsupported(
        "XML decryption requires a crypto provider feature".into(),
    ))
}
