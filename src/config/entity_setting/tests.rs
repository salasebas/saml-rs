use crate::browser::{AcsEndpoint, SsoEndpoint};
use crate::config::{EntityId, IdpConfig, SpConfig};
use crate::config::{NameIdFormat, SpValidationPolicy};
use crate::constants::{
    data_encryption_algorithm, key_encryption_algorithm, name_id_format, signature_algorithm,
    transform_algorithm,
};
use crate::error::SamlError;

const PRIVKEY: &str = include_str!("../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

#[test]
fn sp_config_converts_selected_settings() -> Result<(), Box<dyn std::error::Error>> {
    use crate::config::{
        AlgorithmPolicy, AssertionSignaturePolicy, CertificatePem, Credentials,
        DataEncryptionAlgorithm, KeyEncryptionAlgorithm, PrivateKeyPem, ResponseSignaturePolicy,
        SignatureAlgorithm, TransformAlgorithm, X509Credential, XmlPolicy,
    };
    use crate::xml::XmlLimits;

    const ENC_CERT: &str = include_str!("../../../tests/fixtures/key/idp/cert.cer");
    const ENC_KEY: &str =
        include_str!("../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");

    let limits = XmlLimits {
        max_bytes: 32_768,
        max_depth: 64,
        max_elements: 512,
        max_attributes_per_element: 16,
        max_attribute_value_bytes: 2048,
        max_element_text_bytes: 4096,
    };
    let setting = SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .name_id_format(NameIdFormat::EmailAddress)
    .credentials(
        Credentials::default()
            .with_signing_credential(X509Credential::new(
                CertificatePem::new(CERT),
                PrivateKeyPem::new(PRIVKEY),
            ))
            .with_decryption_credential(X509Credential::new(
                CertificatePem::new(ENC_CERT),
                PrivateKeyPem::new(ENC_KEY),
            )),
    )
    .validation(SpValidationPolicy {
        assertion_signatures: AssertionSignaturePolicy::RequireSigned,
        response_signatures: ResponseSignaturePolicy::RequireSigned,
        ..SpValidationPolicy::default()
    })
    .xml(XmlPolicy {
        limits,
        ..XmlPolicy::default()
    })
    .algorithms(AlgorithmPolicy {
        signature: SignatureAlgorithm::RsaSha512,
        data_encryption: DataEncryptionAlgorithm::Aes128Cbc,
        key_encryption: KeyEncryptionAlgorithm::Rsa15,
        signed_reference_transforms: vec![
            TransformAlgorithm::EnvelopedSignature,
            TransformAlgorithm::CanonicalXml,
        ],
        ..AlgorithmPolicy::default()
    })
    .build()?
    .engine
    .setting;

    assert_eq!(
        setting.entity_id.as_deref(),
        Some("https://sp.example.com/metadata")
    );
    let Some(crate::entity::PrivateKey::Prepared(key)) = setting.private_key else {
        return Err("expected a prepared RSA key".into());
    };
    let certificate = crate::crypto::keys::load_certificate(CERT)?;
    assert!(key.has_private_key());
    assert_eq!(
        key.to_spki_der().ok_or("missing public key")?,
        certificate.to_spki_der().ok_or("missing certificate key")?
    );
    let [crate::entity::PrivateKey::Prepared(decryption)] = setting.decryption_keys.as_slice()
    else {
        return Err("expected a prepared RSA decryption key".into());
    };
    assert!(decryption.has_private_key());
    let encryption_certificate = crate::crypto::keys::load_certificate(ENC_CERT)?;
    assert_eq!(
        decryption.to_spki_der().ok_or("missing decryption key")?,
        encryption_certificate
            .to_spki_der()
            .ok_or("missing encryption certificate key")?
    );
    assert_eq!(setting.signing_cert.as_deref(), Some(CERT));
    assert_eq!(
        setting.name_id_format,
        vec![name_id_format::EMAIL_ADDRESS.to_string()]
    );
    assert!(setting.want_assertions_signed);
    assert!(setting.want_message_signed);
    assert_eq!(setting.xml_limits, limits);
    assert_eq!(
        setting.request_signature_algorithm,
        signature_algorithm::RSA_SHA512
    );
    assert_eq!(
        setting.data_encryption_algorithm,
        data_encryption_algorithm::AES_128
    );
    assert_eq!(
        setting.key_encryption_algorithm,
        key_encryption_algorithm::RSA_1_5
    );
    assert_eq!(
        setting.transformation_algorithms,
        vec![
            transform_algorithm::ENVELOPED_SIGNATURE.to_string(),
            transform_algorithm::C14N.to_string(),
        ]
    );
    Ok(())
}

#[test]
fn idp_config_converts_entity_id_and_name_id_format() -> Result<(), SamlError> {
    let setting = IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::redirect("https://idp.example.com/sso")?,
    )
    .name_id_format(NameIdFormat::Transient)
    .build()?
    .engine
    .setting;

    assert_eq!(
        setting.entity_id.as_deref(),
        Some("https://idp.example.com/metadata")
    );
    assert_eq!(
        setting.name_id_format,
        vec![name_id_format::TRANSIENT.to_string()]
    );
    Ok(())
}

#[test]
fn idp_keeps_validated_ecdsa_signing_key() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{AlgorithmPolicy, CertificatePem, Credentials, PrivateKeyPem, SignatureAlgorithm};

    let config = IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::redirect("https://idp.example.com/sso")?,
    )
    .credentials(Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../tests/fixtures/key/prime256v1/cert.pem"
        )),
        PrivateKeyPem::new(include_str!(
            "../../../tests/fixtures/key/prime256v1/privkey.pkcs8.pem"
        )),
    ))
    .algorithms(AlgorithmPolicy {
        signature: SignatureAlgorithm::EcdsaSha256,
        ..AlgorithmPolicy::default()
    })
    .build()?;
    let Some(crate::entity::PrivateKey::Prepared(key)) = config.engine.setting.private_key else {
        return Err("expected a prepared P-256 signing key".into());
    };
    assert!(key.has_private_key());
    assert_eq!(
        key.data.algorithm(),
        kryptering::KeyAlgorithm::Ec(kryptering::EcCurve::P256)
    );
    Ok(())
}
