use super::*;
use saml_rs::{AlgorithmPolicy, DataEncryptionAlgorithm, SsoAssertion, X509Credential};
use std::time::SystemTime;

fn encrypted_exchange(
    algorithm: DataEncryptionAlgorithm,
) -> Result<SsoExchange, Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        sp_with_validation_and_xml(SpValidationPolicy {
            assertion_signatures: AssertionSignaturePolicy::RequireSigned,
            ..recommended_sso_accept_validation()
        })?
        .build()?,
    );
    let idp = IdentityProvider::new(
        idp_with_validation_and_xml(recommended_sso_accept_idp_validation())?
            .algorithms(AlgorithmPolicy {
                data_encryption: algorithm,
                ..AlgorithmPolicy::default()
            })
            .build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(post_fields(&started.outbound)?),
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::post(),
    )?;
    Ok(SsoExchange {
        sp,
        idp,
        sp_descriptor,
        idp_descriptor,
        pending: started.pending,
        received,
        response_fields: assertion_only_fields(post_fields(&response)?)?,
    })
}

#[test]
fn typed_encrypted_cbc_response_is_signed_by_default() -> Result<(), Box<dyn std::error::Error>> {
    for algorithm in [
        DataEncryptionAlgorithm::Aes256Cbc,
        DataEncryptionAlgorithm::Custom("http://www.w3.org/2001/04/xmlenc#aes192-cbc".into()),
    ] {
        let exchange = encrypted_exchange(algorithm)?;
        let response = exchange.idp.respond_sso(
            &exchange.sp_descriptor,
            &exchange.received,
            SsoAssertion::new(principal(), SystemTime::now()),
            RespondSso::post(),
        )?;
        let fields = post_fields(&response)?;
        let xml = response_xml_from_fields(&fields)?;
        assert!(parse_document(&xml, saml_rs::XmlLimits::default())?
            .root
            .children
            .iter()
            .any(|child| child.local_name == "Signature"));
        let session = exchange.sp.finish_sso(
            &exchange.idp_descriptor,
            &exchange.pending,
            Inbound::post(fields),
            post_validation(&mut Default::default()),
        )?;
        assert_eq!(
            session.name_id().ok_or("missing NameID")?.value(),
            "alice@example.com"
        );
    }
    Ok(())
}

#[test]
fn recommended_sso_accept_rejects_unsigned_cbc_response_unless_relaxed(
) -> Result<(), Box<dyn std::error::Error>> {
    let accepting = ServiceProvider::new(
        sp_with_validation_and_xml(recommended_sso_accept_validation())?.build()?,
    );
    let relaxed = ServiceProvider::new(
        sp_with_validation_and_xml(SpValidationPolicy {
            response_signatures: ResponseSignaturePolicy::AllowUnsignedEncryptedCbc,
            ..recommended_sso_accept_validation()
        })?
        .build()?,
    );
    for algorithm in [
        DataEncryptionAlgorithm::Aes128Cbc,
        DataEncryptionAlgorithm::Custom("http://www.w3.org/2001/04/xmlenc#aes192-cbc".into()),
        DataEncryptionAlgorithm::Aes256Cbc,
    ] {
        let exchange = encrypted_exchange(algorithm)?;
        let fields = exchange.response_fields;
        let xml = response_xml_from_fields(&fields)?;
        for variant in [
            xml.clone(),
            xml.replacen("<xenc:EncryptionMethod ", "<xenc:EncryptionMethod xmlns:Algorithm=\"urn:shadow\" ", 1),
            xml.replacen("<xenc:EncryptionMethod ", "<xenc:EncryptionMethod xmlns:other=\"urn:attributes\" other:Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\" ", 1),
            xml.replacen("<xenc:EncryptionMethod ", "<foreign:EncryptionMethod xmlns:foreign=\"urn:foreign\" Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/><xenc:EncryptionMethod ", 1),
        ] {
            let result = accepting.finish_sso(
                &exchange.idp_descriptor,
                &exchange.pending,
                Inbound::post(response_fields_with_xml(fields.clone(), &variant)?),
                validation(),
            );
            assert!(matches!(result, Err(SamlError::SignatureMissing)), "unsigned CBC accepted or wrong error");
            let session = relaxed.finish_sso(
                &exchange.idp_descriptor,
                &exchange.pending,
                Inbound::post(response_fields_with_xml(fields.clone(), &variant)?),
                post_validation(&mut Default::default()),
            )?;
            assert_eq!(session.name_id().ok_or("missing NameID")?.value(), "alice@example.com");
        }
    }
    Ok(())
}

#[test]
fn recommended_sso_accept_rejects_missing_and_unknown_data_methods(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = encrypted_exchange(DataEncryptionAlgorithm::Aes256Gcm)?;
    let xml = response_xml_from_fields(&exchange.response_fields)?;
    let algorithm = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
    for (variant, expected) in [
        (
            xml.replacen(algorithm, "urn:unknown", 1),
            SamlError::Unsupported(
                "unsupported encrypted assertion data algorithm: urn:unknown".into(),
            ),
        ),
        (
            xml.replacen(&format!("Algorithm=\"{algorithm}\""), "", 1),
            SamlError::crypto("missing EncryptionMethod Algorithm"),
        ),
        (
            xml.replacen(
                &format!("<xenc:EncryptionMethod Algorithm=\"{algorithm}\"/>"),
                "",
                1,
            ),
            SamlError::crypto("missing EncryptionMethod Algorithm"),
        ),
    ] {
        let result = exchange.sp.finish_sso(
            &exchange.idp_descriptor,
            &exchange.pending,
            Inbound::post(response_fields_with_xml(
                exchange.response_fields.clone(),
                &variant,
            )?),
            validation(),
        );
        assert_eq!(
            result.err().map(|error| error.to_string()),
            Some(expected.to_string())
        );
    }
    Ok(())
}

#[test]
fn unsigned_gcm_acceptance_bounds_key_work_including_rollover(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = encrypted_exchange(DataEncryptionAlgorithm::Aes256Gcm)?;
    let xml = response_xml_from_fields(&exchange.response_fields)?;
    let document = uppsala::parse(&xml)?;
    let key = document
        .descendants(document.root())
        .into_iter()
        .find(|node| {
            document.element(*node).is_some_and(|element| {
                element.matches_name_ns("http://www.w3.org/2001/04/xmlenc#", "EncryptedKey")
            })
        })
        .ok_or("missing key")?;
    let range = document.node_range(key).ok_or("missing key range")?;
    let candidate = &xml[range];
    let config = sp_with_validation_and_xml(recommended_sso_accept_validation())?.credentials(
        signing_credentials()
            .with_decryption_credential(X509Credential::new(
                CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
                PrivateKeyPem::new(include_str!(
                    "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
                )),
            ))
            .with_decryption_credential(X509Credential::new(
                CertificatePem::new(CERT),
                PrivateKeyPem::new(PRIVKEY),
            )),
    );
    for (maximum, count, accepted) in [
        (16, 1, true),
        (16, 7, true),
        (16, 8, false),
        (32, 15, true),
        (32, 16, false),
        (3, 1, false),
        (0, 1, false),
    ] {
        let configured = config
            .clone()
            .xml(XmlPolicy {
                encryption: XmlEncryptionPolicy {
                    max_decryption_work: maximum,
                    ..encrypted_xml_policy().encryption
                },
                ..encrypted_xml_policy()
            })
            .build()?;
        let rollover = ServiceProvider::new(configured);
        let crowded = xml.replacen(candidate, &candidate.repeat(count), 1);
        for variant in [crowded.clone(), resign_response(&crowded)?] {
            let result = rollover.finish_sso(
                &exchange.idp_descriptor,
                &exchange.pending,
                Inbound::post(response_fields_with_xml(
                    exchange.response_fields.clone(),
                    &variant,
                )?),
                post_validation(&mut Default::default()),
            );
            if accepted {
                assert_eq!(
                    result?.name_id().ok_or("missing NameID")?.value(),
                    "alice@example.com"
                );
            } else {
                assert!(
                    matches!(
                        result,
                        Err(SamlError::LimitExceeded {
                            limit: saml_rs::ResourceLimit::DecryptionWork,
                            ..
                        })
                    ),
                    "excess rollover work was not refused"
                );
            }
        }
    }
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn passphrase_protected_keys_sign_requests_and_decrypt_assertions(
) -> Result<(), Box<dyn std::error::Error>> {
    const KEY: &str = include_str!("../../../tests/fixtures/key/sp/privkey.encrypted.pkcs8.pem");
    const KEY_CERT: &str =
        include_str!("../../../tests/fixtures/key/sp/cert.encrypted.pkcs8.reissued.cer");
    const PASSPHRASE: &str = "VHOSp5RUiBcrsjrcAuXFwU1NKCkGA8px";
    use saml_rs::{Credentials, Passphrase};
    let credentials = Credentials::default()
        .with_signing_credential(
            X509Credential::new(CertificatePem::new(KEY_CERT), PrivateKeyPem::new(KEY))
                .with_passphrase(Passphrase::new(PASSPHRASE)),
        )
        .with_decryption_credential(
            X509Credential::new(CertificatePem::new(KEY_CERT), PrivateKeyPem::new(KEY))
                .with_passphrase(Passphrase::new(PASSPHRASE)),
        );
    let sp = ServiceProvider::new(
        sp_with_validation_and_xml(signing_sp_validation())?
            .credentials(credentials)
            .build()?,
    );
    let idp = IdentityProvider::new(
        idp_with_validation_and_xml(signed_authn_request_idp_validation())?.build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;

    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(post_fields(&started.outbound)?),
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let fields = post_fields(&response)?;
    assert!(response_xml_from_fields(&fields)?.contains("EncryptedAssertion"));
    let session = sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(fields),
        post_validation(&mut Default::default()),
    )?;

    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn schema_validator_rejects_the_decrypted_response() -> Result<(), Box<dyn std::error::Error>> {
    fn reject_plain_assertion(xml: &str) -> Result<(), String> {
        let document = roxmltree::Document::parse(xml).map_err(|error| error.to_string())?;
        if document
            .descendants()
            .any(|node| node.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion")))
        {
            return Err("schema rejected decrypted assertion".into());
        }
        Ok(())
    }

    let exchange = encrypted_exchange(DataEncryptionAlgorithm::Aes256Gcm)?;
    let rejecting = ServiceProvider::new(
        sp_with_validation_and_xml(recommended_sso_accept_validation())?
            .xml(XmlPolicy {
                schema_validator: Some(reject_plain_assertion),
                ..encrypted_xml_policy()
            })
            .build()?,
    );
    let result = rejecting.finish_sso(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields.clone()),
        post_validation(&mut Default::default()),
    );
    assert!(
        matches!(result, Err(SamlError::Invalid(ref reason)) if reason == "schema rejected decrypted assertion"),
        "expected rejection after decryption, got {result:?}"
    );
    exchange.sp.finish_sso(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        post_validation(&mut Default::default()),
    )?;
    Ok(())
}

const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11: &str = "http://www.w3.org/2009/xmlenc11#";
const EC_KEY: &str = include_str!("../../../tests/fixtures/key/secp384r1/privkey.pkcs8.pem");
const EC_CERT: &str = include_str!("../../../tests/fixtures/key/secp384r1/cert.pem");

struct KeyAgreementExchange {
    sp: ServiceProvider,
    exchange: SsoExchange,
    xml: String,
    assertion: String,
    encrypted_data: std::ops::Range<usize>,
}

impl KeyAgreementExchange {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let exchange = encrypted_exchange(DataEncryptionAlgorithm::Aes256Gcm)?;
        let xml = response_xml_from_fields(&exchange.response_fields)?;
        let (_, assertion) = saml_rs::crypto::enc::decrypt_assertion_with_limits(
            &xml,
            &read_private_key(PRIVKEY, None)?,
            saml_rs::crypto::enc::AssertionDecryptionOptions::default(),
            saml_rs::XmlLimits::default(),
        )?;
        let document = bergshamra::xml::uppsala::parse(&xml)?;
        let encrypted_data = document
            .descendants(document.root())
            .into_iter()
            .find(|node| {
                document
                    .element(*node)
                    .is_some_and(|element| element.matches_name_ns(XENC, "EncryptedData"))
            })
            .and_then(|node| document.node_range(node))
            .ok_or("missing EncryptedData")?;
        let sp = ServiceProvider::new(
            sp_with_validation_and_xml(recommended_sso_accept_validation())?
                .credentials(
                    signing_credentials().with_decryption_credential(X509Credential::new(
                        CertificatePem::new(EC_CERT),
                        PrivateKeyPem::new(EC_KEY),
                    )),
                )
                .build()?,
        );
        Ok(Self {
            sp,
            exchange,
            xml,
            assertion,
            encrypted_data,
        })
    }

    fn encrypted(&self, key_derivation: &str) -> Result<String, Box<dyn std::error::Error>> {
        let template = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{XENC}" xmlns:xenc11="{XENC11}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Type="{XENC}Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{XENC}kw-aes256"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="{XENC11}ECDH-ES">{key_derivation}<xenc:OriginatorKeyInfo><ds:KeyName>originator</ds:KeyName><ds:KeyValue/></xenc:OriginatorKeyInfo><xenc:RecipientKeyInfo><ds:KeyName>recipient</ds:KeyName></xenc:RecipientKeyInfo></xenc:AgreementMethod></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"#
        );
        let mut manager = bergshamra::KeysManager::new();
        manager.add_key(read_private_key(EC_KEY, None)?.with_name("originator"));
        manager.add_key(saml_rs::crypto::keys::load_certificate(EC_CERT)?.with_name("recipient"));
        let mut response = self.xml.clone();
        response.replace_range(
            self.encrypted_data.clone(),
            &bergshamra::encrypt(
                &bergshamra::EncContext::new(manager),
                &template,
                self.assertion.as_bytes(),
            )?,
        );
        Ok(response)
    }

    fn finish(
        &self,
        response: &str,
    ) -> Result<Result<saml_rs::SsoSession, SamlError>, Box<dyn std::error::Error>> {
        let fields = response_fields_with_xml(self.exchange.response_fields.clone(), response)?;
        Ok(self.sp.finish_sso(
            &self.exchange.idp_descriptor,
            &self.exchange.pending,
            Inbound::post(fields),
            post_validation(&mut Default::default()),
        ))
    }
}

fn concat_kdf(parameters: &str) -> String {
    format!(
        r#"<xenc11:KeyDerivationMethod Algorithm="{XENC11}ConcatKDF"><xenc11:ConcatKDFParams {parameters}><ds:DigestMethod Algorithm="{XENC}sha256"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>"#
    )
}

#[test]
fn ec_key_agreement_decrypts_with_concat_kdf_and_refuses_pbkdf2(
) -> Result<(), Box<dyn std::error::Error>> {
    let agreement = KeyAgreementExchange::new()?;
    for parameters in [
        r#"AlgorithmID="00" PartyUInfo="00" PartyVInfo="00""#,
        r#"AlgorithmID=" 0x00aF " PartyUInfo="" PartyVInfo="03D""#,
    ] {
        let response = agreement.encrypted(&concat_kdf(parameters))?;
        assert_eq!(
            agreement
                .finish(&response)??
                .name_id()
                .ok_or("missing NameID")?
                .value(),
            "alice@example.com",
            "{parameters}"
        );
    }

    let pbkdf2 = format!(
        r#"<xenc11:KeyDerivationMethod Algorithm="{XENC11}pbkdf2"><xenc11:PBKDF2-params><xenc11:Salt><xenc11:Specified>AQIDBAUGBwgJCgsMDQ4PEA==</xenc11:Specified></xenc11:Salt><xenc11:IterationCount>1000</xenc11:IterationCount><xenc11:KeyLength>32</xenc11:KeyLength><xenc11:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/></xenc11:PBKDF2-params></xenc11:KeyDerivationMethod>"#
    );
    let result = agreement.finish(&agreement.encrypted(&pbkdf2)?)?;
    assert!(
        matches!(result, Err(SamlError::Crypto { .. })),
        "PBKDF2 key derivation was not refused: {result:?}"
    );
    Ok(())
}

#[test]
fn a_concat_kdf_parameter_that_is_not_hexadecimal_is_refused_before_decryption(
) -> Result<(), Box<dyn std::error::Error>> {
    let agreement = KeyAgreementExchange::new()?;
    let response = agreement.encrypted(&concat_kdf(
        r#"AlgorithmID="00" PartyUInfo="00" PartyVInfo="00""#,
    ))?;
    for name in ["AlgorithmID", "PartyUInfo", "PartyVInfo"] {
        let unprefixed =
            ["a\u{e9}a", "a&#xe9;a", "0x\u{e9}", "0g"].map(|value| format!(r#"{name}="{value}""#));
        // bergshamra reads a parameter by its local name.
        let prefixed = format!("xenc11:{name}=\"a\u{e9}a\"");
        for parameter in unprefixed.into_iter().chain([prefixed]) {
            let altered = response.replacen(&format!(r#"{name}="00""#), &parameter, 1);
            assert_ne!(altered, response, "{parameter}");
            let result = agreement.finish(&altered)?;
            assert!(
                matches!(&result, Err(SamlError::Unsupported(message)) if message.contains("ConcatKDF")),
                "{parameter}: {result:?}"
            );
        }
    }
    Ok(())
}
