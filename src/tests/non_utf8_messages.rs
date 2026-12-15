//! Signed browser binding messages encoded in UTF-16 or ISO-8859-1.
//!
//! An XML signature covers canonical XML, which is UTF-8 whatever the
//! encoding of the document (Canonical XML 1.0 §2.1), so a signature made over
//! the UTF-8 form of a message verifies over its UTF-16 or ISO-8859-1 form.
#![cfg(crypto)]

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::namespace::{ASSERTION, PROTOCOL};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{keys::read_private_key, sign_octet_string, sign_saml_xml};
use saml_rs::{
    AcsEndpoint, AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, EntityId, FormField,
    IdentityProvider, IdpConfig, IdpDescriptor, IdpValidationPolicy, InMemoryReplayCache, Inbound,
    MetadataTrustPolicy, ReplayPolicy, SamlError, SamlValidationContext, ServiceProvider, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoEndpoint, SsoResponse, SsoResponseBinding, SsoSession,
    StartSso,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::common::signing_credentials;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const ISSUE_INSTANT: &str = "2026-07-15T12:00:00Z";
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const UTF16_DECLARATION: &str = r#"<?xml version="1.0" encoding="UTF-16"?>"#;
const LATIN1_DECLARATION: &str = r#"<?xml version="1.0" encoding="ISO-8859-1"?>"#;

#[derive(Debug, Clone, Copy)]
enum ByteOrder {
    Big,
    Little,
}

fn utf16(order: ByteOrder, xml: &str) -> Vec<u8> {
    std::iter::once(0xFEFF)
        .chain(xml.encode_utf16())
        .flat_map(|unit| match order {
            ByteOrder::Big => unit.to_be_bytes(),
            ByteOrder::Little => unit.to_le_bytes(),
        })
        .collect()
}

fn latin1_with_character_references(xml: &str) -> Vec<u8> {
    xml.chars()
        .flat_map(|character| match u8::try_from(character) {
            Ok(byte) => vec![byte],
            Err(_) => format!("&#x{:X};", u32::from(character)).into_bytes(),
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum Encoding {
    Utf16(ByteOrder),
    Latin1,
}

fn declared_in(encoding: Encoding, xml: &str) -> Vec<u8> {
    match encoding {
        Encoding::Utf16(order) => utf16(order, &format!("{UTF16_DECLARATION}{xml}")),
        Encoding::Latin1 => latin1_with_character_references(&format!("{LATIN1_DECLARATION}{xml}")),
    }
}

fn instant(value: &str) -> TestResult<SystemTime> {
    Ok(OffsetDateTime::parse(value, &Rfc3339).map(SystemTime::from)?)
}

fn response_xml(display_name: &str) -> String {
    format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_response" Version="2.0" IssueInstant="{ISSUE_INSTANT}" Destination="{ACS}"><a:Issuer>{IDP}</a:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><a:Assertion ID="_assertion" Version="2.0" IssueInstant="{ISSUE_INSTANT}"><a:Issuer>{IDP}</a:Issuer><a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">zoë@example.com</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2026-07-15T12:10:00Z"/></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="2026-07-15T11:55:00Z" NotOnOrAfter="2026-07-15T12:10:00Z"><a:AudienceRestriction><a:Audience>{SP}</a:Audience></a:AudienceRestriction></a:Conditions><a:AuthnStatement AuthnInstant="2026-07-15T11:58:00Z" SessionIndex="_session"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement><a:AttributeStatement><a:Attribute Name="displayName"><a:AttributeValue>{display_name}</a:AttributeValue></a:Attribute></a:AttributeStatement></a:Assertion></p:Response>"#
    )
}

fn saml_response(bytes: &[u8]) -> FormField {
    FormField::new("SAMLResponse", STANDARD.encode(bytes))
}

fn accept(input: Inbound<SsoResponse>, now: SystemTime) -> Result<SsoSession, SamlError> {
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::post(ACS)?)
            .acs_endpoint(AcsEndpoint::simple_sign(ACS)?)
            .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(EntityId::try_new(IDP)?, SsoEndpoint::post(SSO)?)
            .credentials(signing_credentials())
            .build()?,
    );
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let mut cache = InMemoryReplayCache::with_clock(move || now);
    sp.accept_unsolicited_sso(
        &peer,
        input,
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )
}

fn read_session(session: &SsoSession) -> String {
    format!(
        "response={:?} assertion={:?} name_id={:?} attributes={:?} statements={:?}",
        session.response_id(),
        session.assertion_id(),
        session.name_id(),
        session.attributes(),
        session.authn_statements(),
    )
}

#[test]
fn a_signed_response_not_in_utf8_verifies_over_the_characters_the_service_provider_reads(
) -> TestResult {
    let now = instant("2026-07-15T12:01:00Z")?;
    let key = read_private_key(KEY, None)?;
    let mut failures = Vec::new();
    for sign_message in [true, false] {
        let signed = sign_saml_xml(
            &response_xml("Zoë \u{1D11E}"),
            sign_message,
            &key,
            CERT,
            RSA_SHA256,
            &[],
            None,
        )?;
        let expected = read_session(&accept(
            Inbound::post(vec![saml_response(signed.as_bytes())]),
            now,
        )?);
        let altered = signed.replacen("Zoë \u{1D11E}", "Zoe \u{1D11E}", 1);
        for encoding in [
            Encoding::Utf16(ByteOrder::Big),
            Encoding::Utf16(ByteOrder::Little),
            Encoding::Latin1,
        ] {
            let document = declared_in(encoding, &signed);
            let deliveries = [
                ("HTTP-POST", Inbound::post(vec![saml_response(&document)])),
                (
                    "HTTP-POST-SimpleSign with SigAlg and no Signature",
                    Inbound::simple_sign(vec![
                        saml_response(&document),
                        FormField::new("SigAlg", RSA_SHA256),
                    ]),
                ),
            ];
            for (delivery, input) in deliveries {
                match accept(input, now) {
                    Ok(session) if read_session(&session) == expected => {}
                    Ok(session) => failures.push(format!(
                        "message signed {sign_message}, {encoding:?}, {delivery}: read {}",
                        read_session(&session)
                    )),
                    Err(error) => failures.push(format!(
                        "message signed {sign_message}, {encoding:?}, {delivery}: refused with {error}"
                    )),
                }
            }
            match accept(
                Inbound::post(vec![saml_response(&declared_in(encoding, &altered))]),
                now,
            ) {
                Err(SamlError::SignatureVerification { .. }) => {}
                other => failures.push(format!(
                    "message signed {sign_message}, {encoding:?}, altered value: {:?}",
                    other.map(|session| read_session(&session))
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// The HTTP-POST-SimpleSign signature covers the bytes of the message, and
/// saml-rs checks it over the characters that it reads from them.
#[test]
fn a_simplesign_signature_is_supported_only_on_a_request_whose_bytes_are_its_utf8_text(
) -> TestResult {
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::simple_sign(ACS)?)
            .credentials(signing_credentials())
            .validation(SpValidationPolicy {
                authn_request_signing: AuthnRequestSigningPolicy::Sign,
                ..SpValidationPolicy::default()
            })
            .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(EntityId::try_new(IDP)?, SsoEndpoint::simple_sign(SSO)?)
            .validation(IdpValidationPolicy {
                authn_request_signatures: AuthnRequestValidationPolicy::RequireSigned,
                ..IdpValidationPolicy::default()
            })
            .build()?,
    );
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let started = sp.start_sso(
        &idp_descriptor,
        StartSso::simple_sign().response_binding(SsoResponseBinding::SimpleSign),
    )?;
    let form = started.outbound.post_form()?;
    let fields = form.fields();
    let value = |name: &str| {
        fields
            .iter()
            .find(|field| field.name() == name)
            .map(FormField::value)
            .ok_or(format!("missing {name}"))
    };
    let xml = String::from_utf8(STANDARD.decode(value("SAMLRequest")?)?)?;
    let sig_alg = value("SigAlg")?;
    let document = format!("{UTF16_DECLARATION}{xml}");
    let key = read_private_key(KEY, None)?;
    let receive = |payload: Vec<u8>, octet: &str| -> TestResult<Result<String, SamlError>> {
        let signature = sign_octet_string(octet, &key, sig_alg)?;
        Ok(idp
            .receive_sso(
                &sp_descriptor,
                Inbound::simple_sign(vec![
                    FormField::new("SAMLRequest", STANDARD.encode(payload)),
                    FormField::new("SigAlg", sig_alg),
                    FormField::new("Signature", signature),
                ]),
                SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
            )
            .map(|received| received.message().id().as_str().to_owned()))
    };
    let utf8 = format!(r#"<?xml version="1.0" encoding="UTF-8"?>{xml}"#);
    assert_eq!(
        receive(
            utf8.clone().into_bytes(),
            &format!("SAMLRequest={utf8}&SigAlg={sig_alg}")
        )??,
        started.pending.request_id().as_str()
    );
    let ascii = format!("{LATIN1_DECLARATION}{xml}");
    assert_eq!(
        receive(
            ascii.clone().into_bytes(),
            &format!("SAMLRequest={ascii}&SigAlg={sig_alg}")
        )??,
        started.pending.request_id().as_str()
    );
    let accented = format!("{LATIN1_DECLARATION}<!--Portál-->{xml}");
    let characters = format!("SAMLRequest=\u{FEFF}{document}&SigAlg={sig_alg}");
    let unsupported = [
        (
            "ISO-8859-1 outside US-ASCII",
            latin1_with_character_references(&accented),
            format!("SAMLRequest={accented}&SigAlg={sig_alg}"),
        ),
        (
            "UTF-16 big-endian",
            utf16(ByteOrder::Big, &document),
            characters.clone(),
        ),
        (
            "UTF-16 little-endian",
            utf16(ByteOrder::Little, &document),
            characters,
        ),
    ];
    for (encoding, payload, octet) in unsupported {
        let result = receive(payload, &octet)?;
        assert!(
            matches!(result, Err(SamlError::Unsupported(_))),
            "{encoding}: {result:?}"
        );
    }
    Ok(())
}
