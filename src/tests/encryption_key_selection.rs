//! FIPS rejects the SHA-1 RSA-OAEP key transport these tests use.
#![cfg(any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"))]

use super::encrypted_assertion_elements::{
    alice, attributes, credentials, descriptors, each_encrypted_element, exchange_between, idp,
    response_xml, signing_credentials, sp, sp_requesting_encrypted_id, sp_validation,
    sp_with_credentials, xml, CERT, IDP_ENTITY_ID, IDP_SSO_POST, SP_ENTITY_ID, UNKNOWN_CERT,
};
use super::post_validation::post_validation;
use std::time::SystemTime;

use saml_rs::constants::CertUse;
use saml_rs::metadata::SpMetadata;
use saml_rs::util::normalize_cert_string;
use saml_rs::{
    AlgorithmPolicy, AssertionEncryptionPolicy, AttributeEncryptionPolicy, DigestAlgorithm,
    EntityId, IdentifierEncryptionPolicy, IdentityProvider, IdpConfig, Inbound,
    KeyEncryptionAlgorithm, MaskGenerationFunction, MetadataTrustPolicy, ReplayPolicy, RespondSso,
    SamlError, SamlValidationContext, SpDescriptor, SsoAssertion, SsoEndpoint, StartSso,
    XmlEncryptionPolicy,
};

const EC_CERT: &str = include_str!("../../tests/fixtures/key/prime256v1/cert.pem");
const CHAIN_CA_CERT: &str = include_str!("../../tests/fixtures/key/sp-chain/ca.pem");
const CHAIN_LEAF_CERT: &str = include_str!("../../tests/fixtures/key/sp-chain/cert.pem");
const UNREADABLE_CERT: &str = "AAAA";
const RSA_1024_CERT: &str = include_str!("../../tests/fixtures/key/rsa1024/cert.pem");
const RSA_KEY_VALUE: &str = "<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>";

fn x509_data(certificates: &[&str]) -> String {
    let certificates: String = certificates
        .iter()
        .map(|certificate| {
            format!(
                "<ds:X509Certificate>{}</ds:X509Certificate>",
                normalize_cert_string(certificate)
            )
        })
        .collect();
    format!("<ds:X509Data>{certificates}</ds:X509Data>")
}

fn with_encryption_keys_first(metadata: &str, key_infos: &[String]) -> Result<String, String> {
    let first_encryption_key = metadata
        .find("use=\"encryption\"")
        .and_then(|attribute| metadata[..attribute].rfind('<'))
        .ok_or("metadata publishes no encryption key")?;
    let key_descriptors: String = key_infos
        .iter()
        .map(|key_info| {
            format!(
                "<KeyDescriptor use=\"encryption\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{key_info}</ds:KeyInfo></KeyDescriptor>"
            )
        })
        .collect();
    let mut metadata = metadata.to_string();
    metadata.insert_str(first_encryption_key, &key_descriptors);
    Ok(metadata)
}

fn sp_descriptor(metadata: &str) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        metadata,
        MetadataTrustPolicy::Unverified,
    )
}

fn assert_encrypted(encryption: XmlEncryptionPolicy, xml: &str) {
    let mut hidden = Vec::new();
    if encryption.assertions == AssertionEncryptionPolicy::EncryptAssertions {
        hidden.extend([
            ("EncryptedAssertion", "alice-persistent-id"),
            ("EncryptedAssertion", "alice@example.com"),
        ]);
    }
    if encryption.identifiers == IdentifierEncryptionPolicy::EncryptIdentifiers {
        hidden.push(("EncryptedID", "alice-persistent-id"));
    }
    if encryption.attributes == AttributeEncryptionPolicy::EncryptAttributes {
        hidden.push(("EncryptedAttribute", "alice@example.com"));
    }
    assert!(!hidden.is_empty(), "{encryption:?} encrypts nothing");
    for (wrapper, plaintext) in hidden {
        assert!(xml.contains(wrapper), "{encryption:?}: no {wrapper}");
        assert!(
            !xml.contains(plaintext),
            "{encryption:?}: {plaintext} is visible"
        );
    }
}

fn assert_each_encrypted_key_names(xml: &str, certificate: &str) {
    let named = format!(
        "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
        normalize_cert_string(certificate)
    );
    let encrypted_keys: Vec<&str> = xml
        .split("<xenc:EncryptedKey>")
        .skip(1)
        .filter_map(|rest| rest.split("</xenc:EncryptedKey>").next())
        .collect();
    assert!(!encrypted_keys.is_empty(), "no EncryptedKey: {xml}");
    for encrypted_key in encrypted_keys {
        assert!(encrypted_key.contains(&named), "{encrypted_key}");
    }
}

fn exchange_with_encryption_keys_first(
    idp: &IdentityProvider,
    encryption: XmlEncryptionPolicy,
    key_infos: &[String],
    own_key: &str,
    encrypted_for: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp(XmlEncryptionPolicy::default())?;
    let (_, idp_descriptor) = descriptors(&sp, idp)?;
    let published = sp.metadata_xml().replace(
        &normalize_cert_string(CERT),
        &normalize_cert_string(own_key),
    );
    let metadata = with_encryption_keys_first(&published, key_infos)?;
    assert!(
        SpMetadata::from_xml(&metadata)?
            .as_metadata()
            .x509_certificates(CertUse::Encryption)
            .len()
            > 1
    );
    let exchange = exchange_between(&sp, &sp_descriptor(&metadata)?, idp, &idp_descriptor)?;
    assert_encrypted(encryption, &exchange.xml);
    assert_each_encrypted_key_names(&exchange.xml, encrypted_for);
    let session = exchange.session?;
    assert_eq!(session.name_id(), Some(&alice()));
    assert_eq!(session.attributes(), &attributes());
    Ok(())
}

#[test]
fn identity_provider_encrypts_for_a_later_certificate_its_key_transport_can_use(
) -> Result<(), Box<dyn std::error::Error>> {
    let first_keys = [
        vec![x509_data(&[EC_CERT])],
        vec![x509_data(&[UNREADABLE_CERT])],
    ];
    for encryption in each_encrypted_element() {
        for key_infos in &first_keys {
            exchange_with_encryption_keys_first(
                &idp(encryption)?,
                encryption,
                key_infos,
                CERT,
                CERT,
            )?;
        }
    }
    Ok(())
}

#[test]
fn identity_provider_encrypts_for_the_sole_certificate_of_a_later_x509_data(
) -> Result<(), Box<dyn std::error::Error>> {
    let later_keys = [
        format!(
            "<ds:KeyName>sp-encryption</ds:KeyName>{}",
            x509_data(&[CERT])
        ),
        format!("{RSA_KEY_VALUE}{}", x509_data(&[CERT])),
        format!(
            "<ds:X509Data><ds:X509SubjectName>CN=sp</ds:X509SubjectName><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>",
            normalize_cert_string(CERT)
        ),
        x509_data(&[EC_CERT]) + &x509_data(&[CERT]),
    ];
    for encryption in each_encrypted_element() {
        for later_key in &later_keys {
            exchange_with_encryption_keys_first(
                &idp(encryption)?,
                encryption,
                &[x509_data(&[EC_CERT]), later_key.clone()],
                EC_CERT,
                CERT,
            )?;
        }
    }
    Ok(())
}

#[test]
fn identity_provider_encrypts_for_the_entity_certificate_of_a_chain_in_either_order(
) -> Result<(), Box<dyn std::error::Error>> {
    for encryption in each_encrypted_element() {
        for chain in [
            &[CHAIN_CA_CERT, CHAIN_LEAF_CERT][..],
            &[CHAIN_LEAF_CERT, CHAIN_CA_CERT],
            &[CHAIN_CA_CERT, CHAIN_LEAF_CERT, CHAIN_LEAF_CERT],
        ] {
            exchange_with_encryption_keys_first(
                &idp(encryption)?,
                encryption,
                &[x509_data(chain)],
                EC_CERT,
                CHAIN_LEAF_CERT,
            )?;
        }
    }
    Ok(())
}

#[test]
fn identity_provider_skips_an_rsa_key_too_small_for_the_key_transport(
) -> Result<(), Box<dyn std::error::Error>> {
    for encryption in each_encrypted_element() {
        let idp = IdentityProvider::new(
            IdpConfig::builder(
                EntityId::try_new(IDP_ENTITY_ID)?,
                SsoEndpoint::post(IDP_SSO_POST)?,
            )
            .credentials(credentials())
            .xml(xml(encryption))
            .algorithms(AlgorithmPolicy {
                key_encryption: KeyEncryptionAlgorithm::RsaOaep {
                    digest: DigestAlgorithm::Sha512,
                    mgf: MaskGenerationFunction::Mgf1Sha512,
                },
                ..AlgorithmPolicy::default()
            })
            .build()?,
        );
        exchange_with_encryption_keys_first(
            &idp,
            encryption,
            &[x509_data(&[RSA_1024_CERT])],
            CERT,
            CERT,
        )?;
    }
    Ok(())
}

fn crypto_error(
    encryption: XmlEncryptionPolicy,
    metadata: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match idp(encryption)?.initiate_sso(
        &sp_descriptor(metadata)?,
        SsoAssertion::new(alice(), SystemTime::now()).attributes(attributes()),
        RespondSso::post(),
    ) {
        Err(error @ SamlError::Crypto { .. }) => {
            Ok(std::error::Error::source(&error).map(ToString::to_string))
        }
        other => Err(format!("expected a Crypto error, got {other:?}").into()),
    }
}

#[test]
fn requested_encrypted_id_requires_a_usable_key() -> Result<(), Box<dyn std::error::Error>> {
    let requester = sp_requesting_encrypted_id()?;
    let default_idp = idp(XmlEncryptionPolicy::default())?;
    let always = idp(XmlEncryptionPolicy {
        identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
        ..XmlEncryptionPolicy::default()
    })?;
    let keyless = sp_with_credentials(
        XmlEncryptionPolicy::default(),
        sp_validation(),
        signing_credentials(),
    )?;
    let unusable = requester.metadata_xml().replace(
        &normalize_cert_string(CERT),
        &normalize_cert_string(EC_CERT),
    );
    let (_, issuer) = descriptors(&requester, &default_idp)?;
    for metadata in [keyless.metadata_xml(), &unusable] {
        let descriptor = sp_descriptor(metadata)?;
        let started = requester.start_sso(&issuer, StartSso::post())?;
        let received = default_idp.receive_sso(
            &descriptor,
            Inbound::post(started.outbound.post_form()?.fields().to_vec()),
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
        )?;
        let respond = |provider: &IdentityProvider, options| {
            provider.respond_sso(
                &descriptor,
                &received,
                SsoAssertion::new(alice(), SystemTime::now()),
                options,
            )
        };
        for options in [
            RespondSso::post(),
            RespondSso::post().require_encrypted_id(),
        ] {
            assert!(matches!(
                respond(&default_idp, options),
                Err(SamlError::NameIdPolicyRequiresEncryptedId)
            ));
        }
        let issue = |options| {
            default_idp.initiate_sso(
                &descriptor,
                SsoAssertion::new(alice(), SystemTime::now()),
                options,
            )
        };
        for result in [
            respond(&always, RespondSso::post()),
            issue(RespondSso::post().require_encrypted_id()),
            issue(RespondSso::post().require_encrypted_assertion()),
        ] {
            if metadata == keyless.metadata_xml() {
                assert!(
                    matches!(result, Err(SamlError::MissingMetadata(field)) if field == "encryption certificate")
                );
            } else {
                assert!(matches!(result, Err(SamlError::Crypto { .. })));
            }
        }
    }
    Ok(())
}

#[test]
fn identity_provider_reports_the_first_key_error_when_no_key_is_usable(
) -> Result<(), Box<dyn std::error::Error>> {
    let published = sp(XmlEncryptionPolicy::default())?
        .metadata_xml()
        .to_string();
    let sp_cert = normalize_cert_string(CERT);
    let ec_only = published.replace(&sp_cert, &normalize_cert_string(EC_CERT));
    let unreadable_only = published.replace(&sp_cert, UNREADABLE_CERT);
    let unreadable_then_ec =
        with_encryption_keys_first(&ec_only, &[x509_data(&[UNREADABLE_CERT])])?;
    for encryption in each_encrypted_element() {
        let first_error = crypto_error(encryption, &unreadable_only)?;
        assert_ne!(first_error, crypto_error(encryption, &ec_only)?);
        assert_eq!(crypto_error(encryption, &unreadable_then_ec)?, first_error);
    }
    Ok(())
}

#[test]
fn attribute_encryption_needs_no_certificate_when_the_assertion_has_no_attributes(
) -> Result<(), Box<dyn std::error::Error>> {
    let encryption = XmlEncryptionPolicy {
        attributes: AttributeEncryptionPolicy::EncryptAttributes,
        ..XmlEncryptionPolicy::default()
    };
    let sp = sp_with_credentials(
        XmlEncryptionPolicy::default(),
        sp_validation(),
        signing_credentials(),
    )?;
    let idp = idp(encryption)?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    assert!(SpMetadata::from_xml(sp.metadata_xml())?
        .as_metadata()
        .x509_certificates(CertUse::Encryption)
        .is_empty());

    idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(alice(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let with_attributes = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(alice(), SystemTime::now()).attributes(attributes()),
        RespondSso::post(),
    );
    assert!(
        matches!(with_attributes, Err(SamlError::MissingMetadata(_))),
        "{with_attributes:?}"
    );
    Ok(())
}

#[test]
fn identity_provider_does_not_encrypt_for_a_key_of_another_service_provider_role(
) -> Result<(), Box<dyn std::error::Error>> {
    let published = sp(XmlEncryptionPolicy::default())?.metadata_xml().replace(
        &normalize_cert_string(CERT),
        &normalize_cert_string(EC_CERT),
    );
    let other_role = format!(
        "<SPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"encryption\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{}</ds:KeyInfo></KeyDescriptor><AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sp.example.com/other-acs\" index=\"0\"/></SPSSODescriptor>",
        x509_data(&[CERT])
    );
    let role_end = published
        .find("</SPSSODescriptor>")
        .ok_or("metadata has no SP role")?
        + "</SPSSODescriptor>".len();
    let mut metadata = published.clone();
    metadata.insert_str(role_end, &other_role);
    for encryption in each_encrypted_element() {
        assert_eq!(
            crypto_error(encryption, &metadata)?,
            crypto_error(encryption, &published)?
        );
    }
    Ok(())
}

#[test]
fn identity_provider_encrypts_for_a_key_of_the_role_that_receives_the_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let earlier_role = format!(
        "<SPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"encryption\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{}</ds:KeyInfo></KeyDescriptor><AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\" Location=\"https://sp.example.com/artifact-acs\" index=\"7\"/></SPSSODescriptor>",
        x509_data(&[EC_CERT])
    );
    for encryption in each_encrypted_element() {
        let sp = sp(XmlEncryptionPolicy::default())?;
        let idp = idp(encryption)?;
        let (_, idp_descriptor) = descriptors(&sp, &idp)?;
        let mut metadata = sp.metadata_xml().to_string();
        let role_start = metadata
            .find("<SPSSODescriptor")
            .ok_or("metadata has no SP role")?;
        metadata.insert_str(role_start, &earlier_role);
        let exchange = exchange_between(&sp, &sp_descriptor(&metadata)?, &idp, &idp_descriptor)?;
        assert_encrypted(encryption, &exchange.xml);
        assert_each_encrypted_key_names(&exchange.xml, CERT);
        assert_eq!(exchange.session?.name_id(), Some(&alice()));
    }
    Ok(())
}

#[test]
fn identity_provider_encrypts_for_the_first_role_that_publishes_the_receiving_acs(
) -> Result<(), Box<dyn std::error::Error>> {
    for encryption in each_encrypted_element() {
        let sp = sp(XmlEncryptionPolicy::default())?;
        let idp = idp(encryption)?;
        let (_, idp_descriptor) = descriptors(&sp, &idp)?;
        let published = sp.metadata_xml();
        let role_start = published
            .find("<SPSSODescriptor")
            .ok_or("metadata has no SP role")?;
        let role_end = published
            .find("</SPSSODescriptor>")
            .ok_or("metadata has no SP role")?
            + "</SPSSODescriptor>".len();
        let later_role = published[role_start..role_end].replace(
            &normalize_cert_string(CERT),
            &normalize_cert_string(UNKNOWN_CERT),
        );
        let mut metadata = published.to_string();
        metadata.insert_str(role_end, &later_role);
        let exchange = exchange_between(&sp, &sp_descriptor(&metadata)?, &idp, &idp_descriptor)?;
        assert_encrypted(encryption, &exchange.xml);
        assert_each_encrypted_key_names(&exchange.xml, CERT);
        assert_eq!(exchange.session?.name_id(), Some(&alice()));
    }
    Ok(())
}

#[test]
fn encryption_rollover_keeps_the_old_key_until_cached_metadata_expires(
) -> Result<(), Box<dyn std::error::Error>> {
    use super::encrypted_assertion_elements::next_decryption_key;
    use saml_rs::metadata::IdpMetadata;

    let encryption = XmlEncryptionPolicy {
        assertions: AssertionEncryptionPolicy::EncryptAssertions,
        ..Default::default()
    };
    let previous = sp_with_credentials(
        encryption,
        sp_validation(),
        signing_credentials().with_decryption_credential(next_decryption_key()),
    )?;
    let current_key = signing_credentials()
        .signing_credential()
        .ok_or("missing test key")?
        .clone()
        .with_encryption_method("urn:obsolete");
    assert_eq!(current_key.encryption_methods(), ["urn:obsolete"]);
    let overlap = signing_credentials()
        .with_local_decryption_credential(
            next_decryption_key().with_encryption_methods(vec!["urn:retired".into()]),
        )
        .with_decryption_credential(
            current_key
                .with_encryption_methods(vec!["http://www.w3.org/2009/xmlenc11#aes256-gcm".into()])
                .with_encryption_method("http://www.w3.org/2009/xmlenc11#aes128-gcm")
                .with_encryption_method("http://www.w3.org/2009/xmlenc11#rsa-oaep"),
        );
    let current = sp_with_credentials(encryption, sp_validation(), overlap.clone())?;
    let refreshed_peer = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .credentials(overlap)
        .xml(xml(encryption))
        .build()?,
    );
    let cached_peer = idp(encryption)?;
    let (cached, cached_idp) = descriptors(&previous, &cached_peer)?;
    let (fresh, fresh_idp) = descriptors(&current, &refreshed_peer)?;
    for published in [
        SpMetadata::from_xml(current.metadata_xml())?
            .as_metadata()
            .x509_certificates(CertUse::Encryption),
        IdpMetadata::from_xml(refreshed_peer.metadata_xml())?
            .as_metadata()
            .x509_certificates(CertUse::Encryption),
    ] {
        assert_eq!(published, [normalize_cert_string(CERT)]);
    }

    for xml in [current.metadata_xml(), refreshed_peer.metadata_xml()] {
        let metadata = saml_rs::metadata::Metadata::parse(xml)?;
        let keys = metadata.encryption_key_descriptors().collect::<Vec<_>>();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].algorithms,
            [
                "http://www.w3.org/2009/xmlenc11#aes256-gcm",
                "http://www.w3.org/2009/xmlenc11#aes128-gcm",
                "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            ]
        );
        assert_eq!(xml.matches("<EncryptionMethod ").count(), 3);
    }

    let retired = sp(encryption)?;
    for receiver in [&current, &retired] {
        let response = exchange_between(receiver, &fresh, &refreshed_peer, &fresh_idp)?;
        assert!(response.xml.contains("EncryptedAssertion"));
        assert_eq!(response.session?.name_id(), Some(&alice()));
    }
    let response = exchange_between(&current, &cached, &cached_peer, &cached_idp)?;
    assert_eq!(response.session?.name_id(), Some(&alice()));
    let rejected = exchange_between(&retired, &cached, &cached_peer, &cached_idp)?;
    assert!(matches!(rejected.session, Err(SamlError::Crypto { .. })));
    Ok(())
}

#[test]
fn response_encryption_is_local_to_each_service_provider() -> Result<(), Box<dyn std::error::Error>>
{
    let issuer = idp(XmlEncryptionPolicy::default())?;
    let first = sp(XmlEncryptionPolicy::default())?;
    let (first_peer, issuer_peer) = descriptors(&first, &issuer)?;
    let second_id = EntityId::try_new("https://second.example.org")?;
    let policy = XmlEncryptionPolicy {
        assertions: AssertionEncryptionPolicy::EncryptAssertions,
        ..XmlEncryptionPolicy::default()
    };
    let second = saml_rs::ServiceProvider::new(
        saml_rs::SpConfig::builder(
            second_id.clone(),
            saml_rs::AcsEndpoint::simple_sign("https://second.example.org/acs")?,
        )
        .credentials(credentials())
        .validation(sp_validation())
        .xml(xml(policy))
        .build()?,
    );
    let second_peer = SpDescriptor::from_metadata_xml(
        second_id,
        second.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let assertion = || SsoAssertion::new(alice(), SystemTime::now());
    for response in [
        issuer.initiate_sso(
            &first_peer,
            assertion(),
            RespondSso::post().require_encrypted_id(),
        )?,
        issuer
            .service_provider(&first_peer)
            .initiate_login(assertion())
            .require_encrypted_id()
            .post()?,
    ] {
        let body = response_xml(&response)?;
        assert!(body.contains("<saml:EncryptedID>"));
        assert!(!body.contains("EncryptedAssertion"));
        let session = first.accept_unsolicited_sso(
            &issuer_peer,
            Inbound::post(response.post_form()?.fields().to_vec()),
            post_validation(&mut Default::default()),
        )?;
        assert_eq!(session.name_id(), Some(&alice()));
    }

    for response in [
        issuer.initiate_sso(
            &second_peer,
            assertion(),
            RespondSso::simple_sign().require_encrypted_assertion(),
        )?,
        issuer
            .service_provider(&second_peer)
            .initiate_login(assertion())
            .require_encrypted_assertion()
            .simple_sign()?,
    ] {
        let body = response_xml(&response)?;
        assert!(body.contains("EncryptedAssertion"));
        assert!(!body.contains("alice-persistent-id"));
        let session = second.accept_unsolicited_sso(
            &issuer_peer,
            Inbound::simple_sign(response.post_form()?.fields().to_vec()),
            post_validation(&mut Default::default()),
        )?;
        assert_eq!(session.name_id(), Some(&alice()));
    }

    let plain = issuer.initiate_sso(&first_peer, assertion(), RespondSso::post())?;
    assert!(response_xml(&plain)?.contains("alice-persistent-id"));
    Ok(())
}
