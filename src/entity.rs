use core::fmt;
use std::time::SystemTime;

use crate::binding::MAX_DEFLATE_RAW_DECODE_BYTES;
use crate::config::{AssertionElementEncryption, XmlSignatureProfile};
use crate::config::{DigestAlgorithm, HmacSecret, MaskGenerationFunction};
use crate::constants::{
    data_encryption_algorithm, key_encryption_algorithm, signature_algorithm, transform_algorithm,
};
use crate::error::{SamlError, TimeWindowField};
use crate::validator::offset_datetime_from_system_time;
use crate::xml::XmlLimits;

#[derive(Clone)]
pub(crate) enum PrivateKey {
    #[cfg(crypto)]
    Prepared(bergshamra::keys::Key),
    Pem(crate::PrivateKeyPem, Option<crate::Passphrase>),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(crypto)]
            Self::Prepared(_) => f.write_str("Prepared(<redacted>)"),
            Self::Pem(key, pass) => f.debug_tuple("Pem").field(key).field(pass).finish(),
        }
    }
}

impl PrivateKey {
    pub(crate) fn pem(credential: &crate::X509Credential) -> Self {
        Self::Pem(credential.key().clone(), credential.passphrase().cloned())
    }
}

#[non_exhaustive]
#[derive(Clone)]
pub(crate) struct EntitySetting {
    pub entity_id: Option<String>,
    pub request_signature_algorithm: String,
    pub(crate) login_signing_role: Option<usize>,
    #[cfg(crypto)]
    pub peer_encryption_methods: crate::PeerEncryptionMethods,
    #[cfg(crypto)]
    pub reference_digest: Option<DigestAlgorithm>,
    pub data_encryption_algorithm: String,
    pub key_encryption_algorithm: String,
    pub(crate) rsa_oaep_parameters: Option<(DigestAlgorithm, MaskGenerationFunction)>,
    pub allow_create: bool,
    pub is_assertion_encrypted: bool,
    pub(crate) assertion_element_encryption: AssertionElementEncryption,
    pub allow_rsa15_key_transport_decryption: bool,
    pub allow_cbc_decryption: bool,
    pub max_decryption_work: usize,
    pub want_assertions_signed: bool,
    pub(crate) require_audience_restriction: bool,
    pub want_message_signed: bool,
    pub(crate) sign_authn_request_when_idp_wants: bool,
    pub(crate) xml_signatures: XmlSignatureProfile,
    pub(crate) want_encrypted_cbc_response_signed: bool,
    pub name_id_format: Vec<String>,
    #[cfg(crypto)]
    pub private_key: Option<PrivateKey>,
    #[cfg(crypto)]
    pub external_signer: Option<crate::crypto::sign::ExternalSigner>,
    pub signing_cert: Option<String>,
    pub hmac_secret: Option<HmacSecret>,
    pub encrypt_cert: Option<String>,
    pub decryption_keys: Vec<PrivateKey>,
    pub redirect_inflate_max_bytes: usize,
    pub xml_limits: XmlLimits,
    pub schema_validator: Option<crate::SchemaValidator>,
    pub tag_prefix_protocol: String,
    pub tag_prefix_assertion: String,
    pub signature_prefix: String,
    pub transformation_algorithms: Vec<String>,
}

fn redacted_option<T>(value: Option<&T>) -> Option<&'static str> {
    value.map(|_| "<redacted>")
}

impl fmt::Debug for EntitySetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("EntitySetting");
        #[cfg(crypto)]
        debug.field("private_key", &redacted_option(self.private_key.as_ref()));
        debug
            .field("entity_id", &self.entity_id)
            .field(
                "request_signature_algorithm",
                &self.request_signature_algorithm,
            )
            .field("data_encryption_algorithm", &self.data_encryption_algorithm)
            .field("key_encryption_algorithm", &self.key_encryption_algorithm)
            .field("rsa_oaep_parameters", &self.rsa_oaep_parameters)
            .field("allow_create", &self.allow_create)
            .field("is_assertion_encrypted", &self.is_assertion_encrypted)
            .field(
                "assertion_element_encryption",
                &self.assertion_element_encryption,
            )
            .field(
                "allow_rsa15_key_transport_decryption",
                &self.allow_rsa15_key_transport_decryption,
            )
            .field("allow_cbc_decryption", &self.allow_cbc_decryption)
            .field("max_decryption_work", &self.max_decryption_work)
            .field("want_assertions_signed", &self.want_assertions_signed)
            .field(
                "require_audience_restriction",
                &self.require_audience_restriction,
            )
            .field("want_message_signed", &self.want_message_signed)
            .field(
                "sign_authn_request_when_idp_wants",
                &self.sign_authn_request_when_idp_wants,
            )
            .field("xml_signatures", &self.xml_signatures)
            .field(
                "want_encrypted_cbc_response_signed",
                &self.want_encrypted_cbc_response_signed,
            )
            .field("name_id_format", &self.name_id_format)
            .field("signing_cert", &redacted_option(self.signing_cert.as_ref()))
            .field("hmac_secret", &redacted_option(self.hmac_secret.as_ref()))
            .field("encrypt_cert", &redacted_option(self.encrypt_cert.as_ref()))
            .field("decryption_keys", &self.decryption_keys)
            .field(
                "redirect_inflate_max_bytes",
                &self.redirect_inflate_max_bytes,
            )
            .field("xml_limits", &self.xml_limits)
            .field("schema_validator", &self.schema_validator)
            .field("tag_prefix_protocol", &self.tag_prefix_protocol)
            .field("tag_prefix_assertion", &self.tag_prefix_assertion)
            .field("signature_prefix", &self.signature_prefix)
            .field("transformation_algorithms", &self.transformation_algorithms)
            .finish()
    }
}

impl EntitySetting {
    pub(crate) fn check_login_signing_role(&self, endpoint_role: usize) -> Result<(), SamlError> {
        if self
            .login_signing_role
            .is_some_and(|role| role != endpoint_role)
        {
            return Err(SamlError::Invalid(
                "login endpoint belongs to a different role than the selected signing role".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn default_name_id_format(&self) -> Option<&str> {
        self.name_id_format.first().map(String::as_str)
    }
}

impl Default for EntitySetting {
    fn default() -> Self {
        Self {
            entity_id: None,
            request_signature_algorithm: signature_algorithm::RSA_SHA256.to_string(),
            login_signing_role: None,
            #[cfg(crypto)]
            peer_encryption_methods: crate::PeerEncryptionMethods::default(),
            #[cfg(crypto)]
            reference_digest: None,
            data_encryption_algorithm: data_encryption_algorithm::AES_256_CBC.to_string(),
            key_encryption_algorithm: key_encryption_algorithm::RSA_OAEP_MGF1P.to_string(),
            rsa_oaep_parameters: None,
            allow_create: false,
            is_assertion_encrypted: false,
            assertion_element_encryption: AssertionElementEncryption::default(),
            allow_rsa15_key_transport_decryption: false,
            allow_cbc_decryption: true,
            max_decryption_work: crate::constants::DEFAULT_MAX_DECRYPTION_WORK,
            want_assertions_signed: false,
            require_audience_restriction: true,
            want_message_signed: false,
            sign_authn_request_when_idp_wants: false,
            xml_signatures: XmlSignatureProfile::AllowWeakAlgorithms,
            want_encrypted_cbc_response_signed: false,
            name_id_format: Vec::new(),
            #[cfg(crypto)]
            private_key: None,
            #[cfg(crypto)]
            external_signer: None,
            signing_cert: None,
            hmac_secret: None,
            encrypt_cert: None,
            decryption_keys: Vec::new(),
            redirect_inflate_max_bytes: MAX_DEFLATE_RAW_DECODE_BYTES,
            xml_limits: XmlLimits::default(),
            schema_validator: None,
            tag_prefix_protocol: "samlp".to_string(),
            tag_prefix_assertion: "saml".to_string(),
            signature_prefix: "ds".to_string(),
            transformation_algorithms: vec![
                transform_algorithm::ENVELOPED_SIGNATURE.to_string(),
                transform_algorithm::EXC_C14N.to_string(),
            ],
        }
    }
}

pub(crate) fn generate_id() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut identifier = String::from("_");
    for byte in random_20_bytes() {
        identifier.push(char::from(HEX[usize::from(byte >> 4)]));
        identifier.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    identifier
}

#[expect(
    clippy::disallowed_methods,
    reason = "the only source of random bytes for generated IDs and artifact handles"
)]
pub(crate) fn random_20_bytes() -> [u8; 20] {
    let first = uuid::Uuid::new_v4().into_bytes();
    let second = uuid::Uuid::new_v4().into_bytes();
    let mut random = [0u8; 20];
    random[..6].copy_from_slice(&first[..6]);
    random[6..13].copy_from_slice(&first[9..]);
    random[13..19].copy_from_slice(&second[..6]);
    random[19] = second[9];
    random
}

#[derive(Debug, Clone, Default)]
pub(crate) struct User {
    pub name_id: String,
}

impl User {
    pub(crate) fn new(name_id: impl Into<String>) -> Self {
        Self {
            name_id: name_id.into(),
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the only read of the system clock; each default clock calls it"
)]
pub(crate) fn system_time() -> SystemTime {
    SystemTime::now()
}

pub(crate) fn issue_instant_at(now: SystemTime) -> Result<String, SamlError> {
    issue_time(now).map(format_saml_utc_date_time)
}

pub(crate) fn issue_time(now: SystemTime) -> Result<time::OffsetDateTime, SamlError> {
    offset_datetime_from_system_time(now)
        .ok()
        .filter(|instant| (1..=9999).contains(&instant.year()))
        .ok_or_else(|| {
            SamlError::Invalid("the provider clock is outside the supported SAML time range".into())
        })
}

#[derive(Debug, Clone)]
pub(crate) struct IdpIssuanceWindow {
    pub(crate) issued_at: time::OffsetDateTime,
    pub(crate) issue_instant: String,
    pub(crate) expiration: String,
}

pub(crate) fn idp_issuance_window(
    now: SystemTime,
    lifetime: time::Duration,
) -> Result<IdpIssuanceWindow, SamlError> {
    let issue_instant = issue_time(now)?;
    let expiration = issue_instant
        .checked_add(lifetime)
        .ok_or(SamlError::TimeWindowInvalid {
            field: TimeWindowField::IdpIssuanceExpiration,
        })?;
    let preserve_subseconds = lifetime.subsec_nanoseconds() != 0;
    Ok(IdpIssuanceWindow {
        issued_at: issue_instant,
        issue_instant: format_idp_issuance_instant(issue_instant, preserve_subseconds),
        expiration: format_idp_issuance_instant(expiration, preserve_subseconds),
    })
}

pub(crate) fn format_idp_issuance_instant(
    t: time::OffsetDateTime,
    preserve_subseconds: bool,
) -> String {
    if preserve_subseconds && t.nanosecond() != 0 {
        let fraction = format!("{:09}", t.nanosecond());
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{}Z",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second(),
            fraction.trim_end_matches('0'),
        )
    } else {
        format_saml_utc_date_time(t)
    }
}

// `OffsetDateTime` represents seconds in the range 0..=59, so this outbound
// formatter cannot emit the leap-second value prohibited by SAML Core §1.3.3.
pub(crate) fn format_saml_utc_date_time(t: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
    )
}

#[derive(Debug, Clone)]
pub(crate) struct BindingContext {
    pub id: String,
    pub context: String,
    pub relay_state: Option<String>,
    pub entity_endpoint: String,
    pub binding: crate::constants::Binding,
    pub request_type: &'static str,
    pub signature: Option<String>,
    pub sig_alg: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{format_saml_utc_date_time, idp_issuance_window};

    #[test]
    fn fractional_issuance_omits_padding_without_rounding() -> Result<(), Box<dyn std::error::Error>>
    {
        let now = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(123);
        let window = idp_issuance_window(now, time::Duration::milliseconds(877))?;
        assert_eq!(window.issue_instant, "1970-01-01T00:00:00.123Z");
        assert_eq!(window.expiration, "1970-01-01T00:00:01Z");

        let shortest = idp_issuance_window(now, time::Duration::nanoseconds(1))?;
        assert_eq!(shortest.expiration, "1970-01-01T00:00:00.123000001Z");
        Ok(())
    }

    #[test]
    fn outbound_saml_instants_do_not_generate_leap_seconds(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let last_second = time::OffsetDateTime::from_unix_timestamp(1_483_228_799)?;

        assert_eq!(
            format_saml_utc_date_time(last_second),
            "2016-12-31T23:59:59Z"
        );
        Ok(())
    }
}
