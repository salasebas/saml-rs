//! Key derivation for an `EncryptedKey` reached through ECDH-ES key agreement.
//!
//! XML Encryption 1.1 §5.6.2.1 requires ConcatKDF for ECDH-ES. PBKDF2 (§5.4.2)
//! takes its iteration count and key length from the message, so a sender
//! chooses its cost before the message is authenticated.
#![cfg(crypto)]

mod common;

use std::ops::Range;
use std::time::SystemTime;

use bergshamra::xml::uppsala;
use saml_rs::binding::base64_encode;
use saml_rs::constants::namespace::{ASSERTION, PROTOCOL};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::construct_saml_signature;
use saml_rs::crypto::keys::{load_certificate, load_private_key};
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, BrowserInput, Credentials, EntityId, FormField,
    IdpConfig, IdpDescriptor, MetadataTrustPolicy, PrivateKeyPem, ReplayPolicy, Saml, SamlError,
    SamlValidationContext, SpConfig, SpValidationPolicy, SsoEndpoint, SsoResponse, SsoSession,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11: &str = "http://www.w3.org/2009/xmlenc11#";
const IDP_CERT: &str = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const IDP_KEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const EC_KEY: &str = include_str!("fixtures/key/secp384r1/privkey.pkcs8.pem");
const EC_CERT: &str = include_str!("fixtures/key/secp384r1/cert.pem");

fn response_with_signed_assertion() -> TestResult<String> {
    let xml = format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_response" Version="2.0" IssueInstant="2026-07-15T12:00:00Z" Destination="{ACS}"><a:Issuer>{IDP}</a:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><a:Assertion ID="_assertion" Version="2.0" IssueInstant="2026-07-15T12:00:00Z"><a:Issuer>{IDP}</a:Issuer><a:Subject><a:NameID>alice@example.com</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2026-07-15T12:10:00Z"/></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="2026-07-15T11:59:00Z" NotOnOrAfter="2026-07-15T12:30:00Z"><a:AudienceRestriction><a:Audience>{SP}</a:Audience></a:AudienceRestriction></a:Conditions><a:AuthnStatement AuthnInstant="2026-07-15T11:58:00Z" SessionIndex="_session"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement></a:Assertion></p:Response>"#
    );
    Ok(construct_saml_signature(
        &xml,
        false,
        &load_private_key(IDP_KEY, None)?,
        IDP_CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

fn assertion_range(xml: &str) -> TestResult<Range<usize>> {
    let document = uppsala::parse(xml)?;
    let assertion = document
        .descendants(document.root())
        .into_iter()
        .find(|node| {
            document
                .element(*node)
                .is_some_and(|element| element.matches_name_ns(ASSERTION, "Assertion"))
        })
        .ok_or("missing Assertion")?;
    Ok(document
        .node_range(assertion)
        .ok_or("missing source range")?)
}

/// `response` with its assertion encrypted to the EC fixture key through
/// ECDH-ES and `key_derivation`.
fn response_encrypted_through_key_agreement(
    response: &str,
    key_derivation: &str,
) -> TestResult<String> {
    let template = format!(
        r#"<xenc:EncryptedData xmlns:xenc="{XENC}" xmlns:xenc11="{XENC11}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Type="{XENC}Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{XENC}kw-aes256"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="{XENC11}ECDH-ES">{key_derivation}<xenc:OriginatorKeyInfo><ds:KeyName>originator</ds:KeyName><ds:KeyValue/></xenc:OriginatorKeyInfo><xenc:RecipientKeyInfo><ds:KeyName>recipient</ds:KeyName></xenc:RecipientKeyInfo></xenc:AgreementMethod></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"#
    );
    let mut manager = bergshamra::KeysManager::new();
    manager.add_key(load_private_key(EC_KEY, None)?.with_name("originator"));
    manager.add_key(load_certificate(EC_CERT)?.with_name("recipient"));
    let range = assertion_range(response)?;
    let encrypted = bergshamra::encrypt(
        &bergshamra::EncContext::new(manager),
        &template,
        response[range.clone()].as_bytes(),
    )?;
    let mut encrypted_response = response.to_string();
    encrypted_response.replace_range(
        range,
        &format!("<a:EncryptedAssertion>{encrypted}</a:EncryptedAssertion>"),
    );
    Ok(encrypted_response)
}

fn accept(xml: &str) -> TestResult<Result<SsoSession, SamlError>> {
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?.mark_default())
            .credentials(Credentials {
                decryption_key: Some(PrivateKeyPem::new(EC_KEY)),
                ..Credentials::default()
            })
            .validation(SpValidationPolicy {
                assertions: AssertionSignaturePolicy::RequireSigned,
                ..SpValidationPolicy::recommended()
            })
            .build()?,
    )?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP)?)
            .sso_endpoint(SsoEndpoint::post(SSO)?)
            .credentials(common::signing_credentials())
            .build()?,
    )?;
    let peer = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let now = SystemTime::from(OffsetDateTime::parse("2026-07-15T12:01:00Z", &Rfc3339)?);
    Ok(sp.accept_unsolicited_sso(
        &peer,
        BrowserInput::<SsoResponse>::post(vec![FormField::new(
            "SAMLResponse",
            base64_encode(xml.as_bytes()),
        )]),
        SamlValidationContext::new(now, ReplayPolicy::DisabledForCompatibility),
    ))
}

#[test]
fn ecdh_es_key_agreement_decrypts_with_concat_kdf_and_refuses_pbkdf2() -> TestResult {
    let concat_kdf = format!(
        r#"<xenc11:KeyDerivationMethod Algorithm="{XENC11}ConcatKDF"><xenc11:ConcatKDFParams AlgorithmID="00" PartyUInfo="00" PartyVInfo="00"><ds:DigestMethod Algorithm="{XENC}sha256"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>"#
    );
    let pbkdf2 = format!(
        r#"<xenc11:KeyDerivationMethod Algorithm="{XENC11}pbkdf2"><xenc11:PBKDF2-params><xenc11:Salt><xenc11:Specified>AQIDBAUGBwgJCgsMDQ4PEA==</xenc11:Specified></xenc11:Salt><xenc11:IterationCount>1000</xenc11:IterationCount><xenc11:KeyLength>32</xenc11:KeyLength><xenc11:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/></xenc11:PBKDF2-params></xenc11:KeyDerivationMethod>"#
    );
    let response = response_with_signed_assertion()?;

    let session = accept(&response_encrypted_through_key_agreement(
        &response,
        &concat_kdf,
    )?)??;
    assert_eq!(session.name_id().value(), "alice@example.com");

    let result = accept(&response_encrypted_through_key_agreement(
        &response, &pbkdf2,
    )?)?;
    assert!(
        matches!(result, Err(SamlError::Crypto(_))),
        "PBKDF2 key derivation was not refused: {:?}",
        result.map(|session| session.name_id().value().to_string())
    );
    Ok(())
}
