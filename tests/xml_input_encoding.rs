//! The character encoding of a browser binding payload.
//!
//! The payload is the bytes that base64 and, for HTTP-Redirect, DEFLATE carry,
//! with no transport information about their encoding. XML 1.0 §4.3.3 then
//! reads an entity in the encoding that its declaration names, and as UTF-8
//! without a declaration or byte order mark. It makes it a fatal error for an
//! entity to name another encoding than the one it is in, to contain bytes
//! that are not valid in that encoding, or to be in an encoding the processor
//! cannot read.

#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use std::io::Write;
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use saml_rs::{
    AcsEndpoint, AuthnRequest, EntityId, FormField, IdentityProvider, IdpConfig, Inbound,
    MetadataTrustPolicy, Received, ReplayPolicy, SamlError, SamlValidationContext, ServiceProvider,
    SpConfig, SpDescriptor, SsoEndpoint,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

#[derive(Debug, Clone, Copy)]
enum Binding {
    Post,
    Redirect,
}

fn authn_request(declaration: &str) -> String {
    format!(
        r#"{declaration}<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_login" Version="2.0" IssueInstant="2026-07-15T12:00:00Z"><saml:Issuer>{SP}</saml:Issuer></samlp:AuthnRequest>"#
    )
}

fn deflate(bytes: &[u8]) -> TestResult<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn receive(
    bytes: &[u8],
    binding: Binding,
) -> TestResult<Result<Received<AuthnRequest>, SamlError>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::post(ACS)?)
            .validation(policies_without_crypto::sp_validation_without_crypto())
            .build()?,
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdentityProvider::new(
        IdpConfig::builder(EntityId::try_new(IDP)?, SsoEndpoint::post(SSO)?).build()?,
    );
    let input = match binding {
        Binding::Post => Inbound::post(vec![FormField::new("SAMLRequest", STANDARD.encode(bytes))]),
        Binding::Redirect => Inbound::redirect(format!(
            "SAMLRequest={}",
            url::form_urlencoded::byte_serialize(STANDARD.encode(deflate(bytes)?).as_bytes())
                .collect::<String>()
        )),
    };
    let now = OffsetDateTime::parse("2026-07-15T12:01:00Z", &Rfc3339).map(SystemTime::from)?;
    Ok(idp.receive_sso(
        &peer,
        input,
        SamlValidationContext::new(now, ReplayPolicy::NoCache),
    ))
}

fn utf8(prefix: &[u8], declaration: &str) -> Vec<u8> {
    [prefix, authn_request(declaration).as_bytes()].concat()
}

#[test]
fn a_payload_without_a_utf16_byte_order_mark_is_read_in_utf8_iso_8859_1_or_us_ascii() -> TestResult
{
    let accepted = [
        utf8(b"", ""),
        utf8(b"", r#"<?xml version="1.0"?>"#),
        utf8(b"", r#"<?xml version="1.0" encoding="UTF-8"?>"#),
        utf8(
            b"",
            r#"<?xml version='1.0' encoding='utf-8' standalone='no'?>"#,
        ),
        utf8(UTF8_BOM, r#"<?xml version="1.0" encoding="UTF-8"?>"#),
        utf8(UTF8_BOM, ""),
        utf8(b"", r#"<?xml version="1.0" encoding="iso-8859-1"?>"#),
        utf8(b"", r#"<?xml version="1.0" encoding="us-ascii"?>"#),
    ];
    let refused = [
        utf8(b"", r#"<?xml version="1.0" encoding="windows-1252"?>"#),
        utf8(b"", r#"<?xml version="1.0" encoding="latin1"?>"#),
        utf8(b"", r#"<?xml version="1.0" encoding="UTF-16"?>"#),
        utf8(UTF8_BOM, r#"<?xml version="1.0" encoding="ISO-8859-1"?>"#),
        named_authn_request(r#"<?xml version="1.0" encoding="US-ASCII"?>"#, "Portál").into_bytes(),
    ];
    let mut failures = Vec::new();
    for binding in [Binding::Post, Binding::Redirect] {
        for bytes in &accepted {
            if let Err(error) = receive(bytes, binding)? {
                failures.push(format!(
                    "{binding:?} {:?}: refused with {error}",
                    String::from_utf8_lossy(bytes)
                ));
            }
        }
        for bytes in &refused {
            match receive(bytes, binding)? {
                Err(SamlError::Xml { .. }) => {}
                other => failures.push(format!(
                    "{binding:?} {:?}: {:?}",
                    String::from_utf8_lossy(bytes),
                    other.map(|received| received.message().id().as_str().to_owned())
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// ISO-8859-1 maps each byte to the character with the same number, so a
/// payload that declares it reads each byte above 0x7F as one character,
/// including the bytes from 0x80 to 0x9F that windows-1252 maps elsewhere.
#[test]
fn an_iso_8859_1_payload_reads_each_byte_as_the_character_with_its_number() -> TestResult {
    let provider_name = "Portál \u{80}ÿ";
    let latin1 = named_authn_request(
        r#"<?xml version="1.0" encoding="ISO-8859-1"?>"#,
        provider_name,
    )
    .chars()
    .map(u8::try_from)
    .collect::<Result<Vec<u8>, _>>()?;
    let mut failures = Vec::new();
    for binding in [Binding::Post, Binding::Redirect] {
        match receive(&latin1, binding)? {
            Ok(received) if received.message().provider_name() == Some(provider_name) => {}
            Ok(received) => failures.push(format!("{binding:?}: read {}", read(&received))),
            Err(error) => failures.push(format!("{binding:?}: refused with {error}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum ByteOrder {
    Big,
    Little,
}

fn named_authn_request(declaration: &str, provider_name: &str) -> String {
    format!(
        r#"{declaration}<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_login" Version="2.0" IssueInstant="2026-07-15T12:00:00Z" ProviderName="{provider_name}"><saml:Issuer>{SP}</saml:Issuer></samlp:AuthnRequest>"#
    )
}

fn utf16_code_units(order: ByteOrder, code_units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    code_units
        .into_iter()
        .flat_map(|unit| match order {
            ByteOrder::Big => unit.to_be_bytes(),
            ByteOrder::Little => unit.to_le_bytes(),
        })
        .collect()
}

fn utf16(order: ByteOrder, xml: &str) -> Vec<u8> {
    utf16_code_units(order, std::iter::once(0xFEFF).chain(xml.encode_utf16()))
}

fn read(received: &Received<AuthnRequest>) -> String {
    let request = received.message();
    format!(
        "id={:?} issuer={:?} provider_name={:?}",
        request.id(),
        request.issuer(),
        request.provider_name()
    )
}

#[test]
fn a_payload_that_starts_with_a_utf16_byte_order_mark_is_read_as_utf16() -> TestResult {
    let provider_name = "Portál \u{1D11E}";
    let expected = read(&receive(
        named_authn_request("", provider_name).as_bytes(),
        Binding::Post,
    )??);
    let mut failures = Vec::new();
    for order in [ByteOrder::Big, ByteOrder::Little] {
        let accepted = [
            utf16(order, &named_authn_request("", provider_name)),
            utf16(
                order,
                &named_authn_request(r#"<?xml version="1.0" encoding="UTF-16"?>"#, provider_name),
            ),
            utf16(
                order,
                &named_authn_request(r#"<?xml version="1.0" encoding="utf-16"?>"#, provider_name),
            ),
        ];
        let without_mark =
            utf16_code_units(order, named_authn_request("", provider_name).encode_utf16());
        let odd_length = [
            utf16(order, &named_authn_request("", provider_name)),
            vec![0],
        ]
        .concat();
        let unpaired_surrogate = utf16_code_units(
            order,
            std::iter::once(0xFEFF).chain(
                named_authn_request("", "Portal §")
                    .encode_utf16()
                    .map(|unit| if unit == 0x00A7 { 0xD800 } else { unit }),
            ),
        );
        let refused = [
            utf16(
                order,
                &named_authn_request(r#"<?xml version="1.0" encoding="UTF-8"?>"#, provider_name),
            ),
            utf16(
                order,
                &named_authn_request(
                    r#"<?xml version="1.0" encoding="ISO-10646-UCS-2"?>"#,
                    provider_name,
                ),
            ),
            without_mark,
            odd_length,
            unpaired_surrogate,
        ];
        for binding in [Binding::Post, Binding::Redirect] {
            for (case, bytes) in accepted.iter().enumerate() {
                match receive(bytes, binding)? {
                    Ok(received) if read(&received) == expected => {}
                    Ok(received) => failures.push(format!(
                        "{order:?} {binding:?} accepted case {case}: read {}",
                        read(&received)
                    )),
                    Err(error) => failures.push(format!(
                        "{order:?} {binding:?} accepted case {case}: refused with {error}"
                    )),
                }
            }
            for (case, bytes) in refused.iter().enumerate() {
                match receive(bytes, binding)? {
                    Err(SamlError::Xml { .. }) => {}
                    Err(error) => failures.push(format!(
                        "{order:?} {binding:?} refused case {case}: refused with {error:?}"
                    )),
                    Ok(received) => failures.push(format!(
                        "{order:?} {binding:?} refused case {case}: read {}",
                        read(&received)
                    )),
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

fn declared_authn_request(declarations: &str, provider_name: &str) -> String {
    named_authn_request("", provider_name).replacen(
        "<samlp:AuthnRequest ",
        &format!("<samlp:AuthnRequest {declarations} "),
        1,
    )
}

/// A UTF-16 payload is read as the characters it decodes to, so XML 1.0
/// §3.3.3 and the documented reader limits apply to it as to the same text in
/// UTF-8: a tab written as itself in an attribute value is read as a space and
/// one written as a character reference is kept, and the namespace names declared
/// on an element and its ancestors total at most
/// `XmlLimits::max_attribute_value_bytes` of decoded text.
#[test]
fn a_utf16_payload_is_read_under_the_rules_and_limits_of_its_decoded_text() -> TestResult {
    let limits = saml_rs::XmlLimits::default();
    let half = limits.max_attribute_value_bytes / 2;
    let names = |prefix: &str| format!(r#"xmlns:{prefix}="urn:example:{}""#, "n".repeat(half));
    let cases = [
        (
            "tab written as itself",
            named_authn_request("", "Portal\tA"),
            "read as a space",
        ),
        (
            "tab written as a reference",
            named_authn_request("", "Portal&#9;A"),
            "read",
        ),
        (
            "namespace names over the in-scope bound",
            declared_authn_request(&format!("{} {}", names("a"), names("b")), "Portal"),
            "over the bound",
        ),
    ];
    let mut failures = Vec::new();
    for binding in [Binding::Post, Binding::Redirect] {
        for (case, xml, expected) in &cases {
            let as_utf8 = receive(xml.as_bytes(), binding)?;
            let outcome = match (*expected, &as_utf8) {
                ("read as a space", Ok(received))
                    if received.message().provider_name() == Some("Portal A") =>
                {
                    Ok(())
                }
                ("read", Ok(received))
                    if received.message().provider_name() == Some("Portal\tA") =>
                {
                    Ok(())
                }
                (
                    "over the bound",
                    Err(SamlError::LimitExceeded {
                        limit: saml_rs::error::ResourceLimit::XmlNamespaceNameBytesInScope,
                        maximum,
                        ..
                    }),
                ) if *maximum == limits.max_attribute_value_bytes => Ok(()),
                _ => Err(format!(
                    "{binding:?} {case} in UTF-8: {:?}",
                    as_utf8.as_ref().map(read)
                )),
            };
            if let Err(failure) = outcome {
                failures.push(failure);
                continue;
            }
            for order in [ByteOrder::Big, ByteOrder::Little] {
                let as_utf16 = receive(&utf16(order, xml), binding)?;
                let same = match (&as_utf8, &as_utf16) {
                    (Ok(utf8), Ok(utf16)) => read(utf8) == read(utf16),
                    (Err(utf8), Err(utf16)) => format!("{utf8:?}") == format!("{utf16:?}"),
                    _ => false,
                };
                if !same {
                    failures.push(format!(
                        "{binding:?} {case}: UTF-8 {:?}, UTF-16 {order:?} {:?}",
                        as_utf8.as_ref().map(read),
                        as_utf16.as_ref().map(read)
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}
