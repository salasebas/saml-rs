//! Conformance §3.4: the identity provider processes the encrypted form where
//! it processes the requested `<NameID>` (Core §3.4.1). CBC ciphertext is
//! decrypted only under a verified signature; AES-GCM authenticates itself.
//! That restriction is library policy.
//!
//! FIPS rejects the SHA-1 RSA-OAEP key transport these tests use.
#![cfg(any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"))]

use std::time::SystemTime;

use super::typed_sso::{with_extension_key, with_peer_encrypted_key};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bergshamra::{encrypt, EncContext, KeysManager};
use saml_rs::crypto::{
    keys::{load_certificate, read_private_key},
    sign_saml_xml,
};
use saml_rs::OutboundDelivery;
use saml_rs::{
    AcsEndpoint, CertificatePem, Credentials, EntityId, FormField, IdentityProvider, IdpConfig,
    IdpDescriptor, IdpValidationPolicy, Inbound, MetadataTrustPolicy, NameId, NameIdFormat,
    PrivateKeyPem, ReplayPolicy, RequestedSubject, RequestedSubjectIdentifier, SamlError,
    SamlValidationContext, ServiceProvider, SpConfig, SpDescriptor, SpValidationPolicy,
    SsoEndpoint, StartSso, X509Credential, XmlPolicy,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const EMAIL_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
const RSA_OAEP: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";

const PRIVKEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const NEXT_PRIVKEY: &str =
    include_str!("../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
const NEXT_CERT: &str = include_str!("../../tests/fixtures/key/idp/cert.cer");
const UNKNOWN_CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.cer");

fn sp() -> Result<saml_rs::ServiceProvider, SamlError> {
    Ok(ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS)?.with_default(),
        )
        .credentials(
            Credentials::default().with_signing_credential(X509Credential::new(
                CertificatePem::new(CERT),
                PrivateKeyPem::new(PRIVKEY),
            )),
        )
        .validation(SpValidationPolicy::default())
        .build()?,
    ))
}

fn idp() -> Result<saml_rs::IdentityProvider, SamlError> {
    idp_with_credentials(idp_credentials())
}

fn idp_credentials() -> Credentials {
    Credentials::default()
        .with_signing_credential(X509Credential::new(
            CertificatePem::new(CERT),
            PrivateKeyPem::new(PRIVKEY),
        ))
        .with_decryption_credential(X509Credential::new(
            CertificatePem::new(CERT),
            PrivateKeyPem::new(PRIVKEY),
        ))
}

fn idp_with_credentials(credentials: Credentials) -> Result<saml_rs::IdentityProvider, SamlError> {
    Ok(IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .credentials(credentials)
        .validation(IdpValidationPolicy::default())
        .build()?,
    ))
}

#[derive(Debug, Clone, Copy)]
enum Signing {
    Signed,
    Unsigned,
}

fn encrypted_id(data_alg: &str) -> Result<String, Box<dyn std::error::Error>> {
    encrypted_id_for(CERT, data_alg)
}

fn encrypted_id_for(
    encryption_cert: &str,
    data_alg: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    encrypted_name_id(
        encryption_cert,
        data_alg,
        &format!(
            "<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" Format=\"{EMAIL_FORMAT}\">alice@example.com</saml:NameID>"
        ),
    )
}

pub(super) fn encrypted_name_id(
    encryption_cert: &str,
    data_alg: &str,
    name_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let template = format!(
        "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"{data_alg}\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"{RSA_OAEP}\"/><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"
    );
    let mut manager = KeysManager::new();
    manager.add_key(load_certificate(encryption_cert)?);
    let encrypted_data = encrypt(&EncContext::new(manager), &template, name_id.as_bytes())?;
    Ok(format!(
        "<saml:EncryptedID>{encrypted_data}</saml:EncryptedID>"
    ))
}

fn received_identifier(
    subject: &str,
    signing: Signing,
) -> Result<RequestedSubjectIdentifier, Box<dyn std::error::Error>> {
    received_by(&idp()?, subject, signing)
}

fn received_by(
    idp: &saml_rs::IdentityProvider,
    subject: &str,
    signing: Signing,
) -> Result<RequestedSubjectIdentifier, Box<dyn std::error::Error>> {
    receive_request(
        idp,
        &format!("<saml:Subject>{subject}</saml:Subject>"),
        signing,
    )
}

fn receive_request(
    idp: &IdentityProvider,
    request_children: &str,
    signing: Signing,
) -> Result<RequestedSubjectIdentifier, Box<dyn std::error::Error>> {
    let sp = sp()?;
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let OutboundDelivery::PostForm(form) = started.outbound.delivery() else {
        return Err("expected an HTTP-POST AuthnRequest".into());
    };
    let xml = String::from_utf8(
        STANDARD.decode(form.value("SAMLRequest").ok_or("missing SAMLRequest")?)?,
    )?;
    let position = xml
        .find("<samlp:NameIDPolicy")
        .ok_or("missing NameIDPolicy")?;
    let xml = format!("{}{request_children}{}", &xml[..position], &xml[position..]);
    let xml = match signing {
        Signing::Signed => sign_saml_xml(
            &xml,
            true,
            &read_private_key(PRIVKEY, None)?,
            CERT,
            RSA_SHA256,
            &[],
            None,
        )?,
        Signing::Unsigned => xml,
    };
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(vec![FormField::new(
            "SAMLRequest",
            STANDARD.encode(xml.as_bytes()),
        )]),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    )?;
    Ok(received
        .message()
        .requested_subject()
        .map(RequestedSubject::identifier)
        .cloned()
        .ok_or("missing requested Subject")?)
}

fn alice() -> RequestedSubjectIdentifier {
    RequestedSubjectIdentifier::NameId(
        NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
    )
}

#[test]
fn cbc_with_a_sibling_key_requires_a_verified_request() -> Result<(), Box<dyn std::error::Error>> {
    let subject = with_peer_encrypted_key(&encrypted_id(AES256_CBC)?)?;
    assert_eq!(received_identifier(&subject, Signing::Signed)?, alice());
    assert_eq!(
        received_identifier(&subject, Signing::Unsigned)?,
        RequestedSubjectIdentifier::EncryptedId
    );
    Ok(())
}

#[test]
fn gcm_subject_retrieves_a_key_from_extensions_only_under_a_verified_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let (key, subject) = with_extension_key(&encrypted_id(AES128_GCM)?)?;
    let children =
        format!("<samlp:Extensions>{key}</samlp:Extensions><saml:Subject>{subject}</saml:Subject>");
    let idp = idp()?;
    for (signing, expected) in [
        (Signing::Unsigned, RequestedSubjectIdentifier::EncryptedId),
        (Signing::Signed, alice()),
    ] {
        assert_eq!(
            receive_request(&idp, &children, signing)?,
            expected,
            "{signing:?}"
        );
    }
    Ok(())
}

#[test]
fn signed_request_encrypted_id_is_the_requested_name_id() -> Result<(), Box<dyn std::error::Error>>
{
    for data_alg in [AES256_CBC, AES128_GCM] {
        assert_eq!(
            received_identifier(&encrypted_id(data_alg)?, Signing::Signed)?,
            alice(),
            "{data_alg}"
        );
    }
    Ok(())
}

#[test]
fn unsigned_request_encrypted_id_is_decrypted_only_with_gcm(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        received_identifier(&encrypted_id(AES128_GCM)?, Signing::Unsigned)?,
        alice()
    );
    assert_eq!(
        received_identifier(&encrypted_id(AES256_CBC)?, Signing::Unsigned)?,
        RequestedSubjectIdentifier::EncryptedId
    );
    Ok(())
}

#[test]
fn encrypted_id_made_for_either_published_certificate_is_the_requested_name_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let idp = idp_with_credentials(idp_credentials().with_decryption_credential(
        X509Credential::new(
            CertificatePem::new(NEXT_CERT),
            PrivateKeyPem::new(NEXT_PRIVKEY),
        ),
    ))?;
    for encryption_cert in [CERT, NEXT_CERT] {
        let encrypted = encrypted_id_for(encryption_cert, AES128_GCM)?;
        assert_eq!(received_by(&idp, &encrypted, Signing::Signed)?, alice());
    }
    let encrypted = encrypted_id_for(UNKNOWN_CERT, AES128_GCM)?;
    assert_eq!(
        received_by(&idp, &encrypted, Signing::Signed)?,
        RequestedSubjectIdentifier::EncryptedId
    );
    Ok(())
}

#[test]
fn encrypted_id_that_does_not_decrypt_stays_unread() -> Result<(), Box<dyn std::error::Error>> {
    let encrypted = encrypted_id(AES128_GCM)?;
    let start = encrypted
        .rfind("<xenc:CipherValue>")
        .ok_or("missing CipherValue")?
        + "<xenc:CipherValue>".len();
    let tampered = format!("{}AAAA{}", &encrypted[..start], &encrypted[start + 4..]);
    assert_eq!(
        received_identifier(&tampered, Signing::Signed)?,
        RequestedSubjectIdentifier::EncryptedId
    );
    Ok(())
}

#[test]
fn a_decrypted_name_id_that_breaks_the_profile_or_the_schema_check_stays_unread(
) -> Result<(), Box<dyn std::error::Error>> {
    fn reject_decrypted(xml: &str) -> Result<(), String> {
        if xml.contains("alice@example.com") {
            return Err("schema rejected the decrypted request".into());
        }
        Ok(())
    }
    let schema_rejecting = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .credentials(idp_credentials())
        .xml(XmlPolicy {
            schema_validator: Some(reject_decrypted),
            ..XmlPolicy::default()
        })
        .build()?,
    );
    let foreign_qualifier = encrypted_name_id(
        CERT,
        AES256_CBC,
        "<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:x=\"urn:example:foreign\" x:NameQualifier=\"https://idp.example.com\">alice@example.com</saml:NameID>",
    )?;
    for (idp, encrypted) in [
        (idp()?, foreign_qualifier),
        (schema_rejecting, encrypted_id(AES256_CBC)?),
    ] {
        assert_eq!(
            received_by(&idp, &encrypted, Signing::Signed)?,
            RequestedSubjectIdentifier::EncryptedId
        );
    }
    Ok(())
}

#[test]
fn an_unsigned_request_cannot_make_the_provider_expand_entities(
) -> Result<(), Box<dyn std::error::Error>> {
    let name_id = "<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">alice&e40;</saml:NameID>";
    let encrypted = encrypted_name_id(
        CERT,
        AES128_GCM,
        &super::with_nested_entities("saml:NameID", name_id),
    )?;
    let identifier = super::within_a_minute(move || {
        received_identifier(&encrypted, Signing::Unsigned).map_err(|error| error.to_string())
    })??;
    assert_eq!(identifier, RequestedSubjectIdentifier::EncryptedId);
    Ok(())
}
