//! Namespace names written with character references.
//!
//! Namespaces in XML 1.0 §2.3 compares the normalized value of a namespace
//! declaration, so `urn:oasis:names:tc:SAML:2.0:&#x70;rotocol` names the SAML
//! protocol namespace. Exclusive XML Canonicalization writes that normalized
//! value, so a signature made over the plain spelling still verifies after a
//! declaration is respelled.
#![cfg(crypto)]

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::namespace::{ASSERTION, PROTOCOL};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::error::ResourceLimit;
use saml_rs::{
    AcsEndpoint, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    InMemoryReplayCache, Inbound, LogoutRequest, MetadataTrustPolicy, Received, ReplayPolicy,
    SamlError, SamlValidationContext, ServiceProvider, SloEndpoint, SoapChannel, SoapResponse,
    SpConfig, SpDescriptor, SsoEndpoint, SsoSession, XmlLimits, XmlPolicy,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::common::signing_credentials;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const SP_SLO: &str = "https://sp.example.com/slo";
const IDP_SLO: &str = "https://idp.example.com/slo";
const IDP_SLO_SOAP: &str = "https://idp.example.com/slo/soap";
const ISSUE_INSTANT: &str = "2026-07-15T12:00:00Z";
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");

const PROTOCOL_WITH_REFERENCE: &str = "urn:oasis:names:tc:SAML:2.0:&#x70;rotocol";
const ASSERTION_WITH_REFERENCE: &str = "urn:oasis:names:tc:SAML:2.0:asserti&#111;n";

#[derive(Debug, Clone, Copy)]
enum SignedElement {
    Message,
    Assertion,
}

fn instant(value: &str) -> TestResult<SystemTime> {
    Ok(OffsetDateTime::parse(value, &Rfc3339).map(SystemTime::from)?)
}

fn sign(xml: &str, signed: SignedElement) -> TestResult<String> {
    let key = read_private_key(KEY, None)?;
    let sign_message = matches!(signed, SignedElement::Message);
    Ok(sign_saml_xml(
        xml,
        sign_message,
        &key,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

/// The signed message with its `p` declaration, its `a` declaration, or both
/// spelled with a character reference.
fn respellings(xml: &str) -> TestResult<Vec<(&'static str, String)>> {
    let protocol = format!(r#"xmlns:p="{PROTOCOL}""#);
    let assertion = format!(r#"xmlns:a="{ASSERTION}""#);
    if xml.matches(&protocol).count() != 1 || xml.matches(&assertion).count() != 1 {
        return Err("expected one protocol and one assertion declaration".into());
    }
    let protocol_respelled = format!(r#"xmlns:p="{PROTOCOL_WITH_REFERENCE}""#);
    let assertion_respelled = format!(r#"xmlns:a="{ASSERTION_WITH_REFERENCE}""#);
    Ok(vec![
        ("protocol", xml.replacen(&protocol, &protocol_respelled, 1)),
        (
            "assertion",
            xml.replacen(&assertion, &assertion_respelled, 1),
        ),
        (
            "protocol and assertion",
            xml.replacen(&protocol, &protocol_respelled, 1).replacen(
                &assertion,
                &assertion_respelled,
                1,
            ),
        ),
    ])
}

fn response_xml(extra_condition: &str) -> String {
    format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_response" Version="2.0" IssueInstant="{ISSUE_INSTANT}" Destination="{ACS}"><a:Issuer>{IDP}</a:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><a:Assertion ID="_assertion" Version="2.0" IssueInstant="{ISSUE_INSTANT}"><a:Issuer>{IDP}</a:Issuer><a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.com</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2026-07-15T12:10:00Z"/></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="2026-07-15T11:55:00Z" NotOnOrAfter="2026-07-15T12:10:00Z"><a:AudienceRestriction><a:Audience>{SP}</a:Audience></a:AudienceRestriction>{extra_condition}</a:Conditions><a:AuthnStatement AuthnInstant="2026-07-15T11:58:00Z" SessionIndex="_session"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement><a:AttributeStatement><a:Attribute Name="displayName"><a:AttributeValue>Alice</a:AttributeValue></a:Attribute></a:AttributeStatement></a:Assertion></p:Response>"#
    )
}

fn accept(xml: &str, now: SystemTime) -> TestResult<SsoSession> {
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::post(ACS)?).build()?,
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
    Ok(sp.accept_unsolicited_sso(
        &peer,
        Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?)
}

fn read_session(session: &SsoSession) -> String {
    format!(
        "response={:?} assertion={:?} name_id={:?} attributes={:?} statements={:?} \
         not_before={:?} not_on_or_after={:?}",
        session.response_id(),
        session.assertion_id(),
        session.name_id(),
        session.attributes(),
        session.authn_statements(),
        session.not_before(),
        session.not_on_or_after(),
    )
}

#[test]
fn service_provider_reads_a_response_whose_namespace_names_use_character_references() -> TestResult
{
    let now = instant("2026-07-15T12:01:00Z")?;
    let mut failures = Vec::new();
    for signed in [SignedElement::Message, SignedElement::Assertion] {
        let xml = sign(&response_xml(""), signed)?;
        let expected = read_session(&accept(&xml, now)?);
        for (respelled, candidate) in respellings(&xml)? {
            match accept(&candidate, now) {
                Ok(session) if read_session(&session) == expected => {}
                Ok(session) => failures.push(format!(
                    "{signed:?} signed, {respelled} respelled: read {}",
                    read_session(&session)
                )),
                Err(error) => failures.push(format!(
                    "{signed:?} signed, {respelled} respelled: refused with {error}"
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn service_provider_checks_the_conditions_of_a_response_whose_namespace_names_use_character_references(
) -> TestResult {
    let now = instant("2026-07-15T12:01:00Z")?;
    let unknown = r#"<a:Condition xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:ext="urn:example:extension" xsi:type="ext:Custom"/>"#;
    let xml = sign(&response_xml(unknown), SignedElement::Message)?;
    let mut candidates = vec![("no", xml.clone())];
    candidates.extend(respellings(&xml)?);
    let mut failures = Vec::new();
    for (respelled, candidate) in candidates {
        match accept(&candidate, now) {
            Err(error)
                if matches!(
                    error.downcast_ref::<SamlError>(),
                    Some(SamlError::UnrecognizedCondition { element, attribute: None })
                        if element == "Condition"
                ) => {}
            Err(error) => failures.push(format!("{respelled} respelled: refused with {error}")),
            Ok(_) => failures.push(format!("{respelled} respelled: accepted")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

fn identity_provider() -> TestResult<(IdentityProvider, SpDescriptor)> {
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::post(ACS)?)
            .slo_endpoint(SloEndpoint::post(SP_SLO)?)
            .credentials(signing_credentials())
            .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(EntityId::try_new(IDP)?, SsoEndpoint::post(SSO)?)
            .slo_endpoint(SloEndpoint::post(IDP_SLO)?)
            .slo_endpoint(SloEndpoint::soap(IDP_SLO_SOAP)?)
            .build()?,
    );
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((idp, sp_descriptor))
}

fn logout_request_xml(destination: &str) -> String {
    format!(
        r#"<p:LogoutRequest xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_logout" Version="2.0" IssueInstant="{ISSUE_INSTANT}" Destination="{destination}" NotOnOrAfter="2026-07-15T12:05:00Z"><a:Issuer>{SP}</a:Issuer><a:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.com</a:NameID><p:SessionIndex>_session</p:SessionIndex></p:LogoutRequest>"#
    )
}

fn read_logout_request(request: &LogoutRequest) -> String {
    format!(
        "id={:?} issue_instant={:?} not_on_or_after={:?} destination={:?} \
         name_id={:?} session_indexes={:?}",
        request.id(),
        request.issue_instant(),
        request.not_on_or_after(),
        request.destination(),
        request.name_id(),
        request.session_indexes(),
    )
}

#[test]
fn identity_provider_reads_a_logout_request_whose_namespace_names_use_character_references(
) -> TestResult {
    let (idp, sp_descriptor) = identity_provider()?;
    let now = instant("2026-07-15T12:01:00Z")?;
    let mut failures = Vec::new();
    for destination in [IDP_SLO, IDP_SLO_SOAP] {
        let receive = |xml: &str| -> TestResult<Result<Received<LogoutRequest>, SamlError>> {
            let input = if destination == IDP_SLO_SOAP {
                Inbound::soap(
                    SoapResponse::try_new(xml)?.envelope().to_string(),
                    SoapChannel::unattested(),
                )
            } else {
                Inbound::post(vec![FormField::new("SAMLRequest", STANDARD.encode(xml))])
            };
            Ok(idp.receive_slo(
                &sp_descriptor,
                input,
                SamlValidationContext::new(now, ReplayPolicy::NoCache),
            ))
        };
        let signed = sign(&logout_request_xml(destination), SignedElement::Message)?;
        let expected = read_logout_request(receive(&signed)??.message());
        for (respelled, candidate) in respellings(&signed)? {
            match receive(&candidate)? {
                Ok(received) if read_logout_request(received.message()) == expected => {}
                Ok(received) => failures.push(format!(
                    "{destination}, {respelled} respelled: read {}",
                    read_logout_request(received.message())
                )),
                Err(error) => failures.push(format!(
                    "{destination}, {respelled} respelled: refused with {error}"
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

const EXTENSION_FILLERS: usize = 20;

/// A namespace name of 1,000 bytes, written as itself or with a character
/// reference.
fn extension_namespace(with_reference: bool) -> String {
    let rest = "n".repeat(1_000 - "urn:example:n".len());
    let first = if with_reference { "&#110;" } else { "n" };
    format!("urn:example:{first}{rest}")
}

/// The message-signed response with an `Extensions` element that holds
/// `EXTENSION_FILLERS` elements in the extension namespace.
fn response_with_extensions(extension_with_reference: bool) -> TestResult<String> {
    let extensions = format!(
        r#"<p:Extensions xmlns:e="{}">{}</p:Extensions>"#,
        extension_namespace(false),
        "<e:x/>".repeat(EXTENSION_FILLERS),
    );
    let xml = response_xml("").replacen(
        &format!("<a:Issuer>{IDP}</a:Issuer>"),
        &format!("<a:Issuer>{IDP}</a:Issuer>{extensions}"),
        1,
    );
    let signed = sign(&xml, SignedElement::Message)?;
    Ok(if extension_with_reference {
        signed.replacen(&extension_namespace(false), &extension_namespace(true), 1)
    } else {
        signed
    })
}

fn accept_within(xml: &str, now: SystemTime, max_bytes: usize) -> TestResult<SsoSession> {
    let limits = XmlLimits {
        max_bytes,
        ..XmlLimits::default()
    };
    let sp = ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::post(ACS)?)
            .xml(XmlPolicy {
                limits,
                ..XmlPolicy::default()
            })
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
    Ok(sp.accept_unsolicited_sso(
        &peer,
        Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?)
}

/// `XmlLimits::max_bytes` documents that a namespace name written with a
/// reference counts again for each element name in its namespace. A
/// respelled SAML namespace is read as the SAML namespace (Namespaces in XML
/// 1.0 §2.3) and counts the same way: the extension names leave less of the
/// budget than the four protocol element names or the assertion element names
/// take, so respelling either one as well goes over it.
#[test]
fn a_saml_namespace_name_written_with_a_reference_is_read_and_counted_for_each_use() -> TestResult {
    let now = instant("2026-07-15T12:01:00Z")?;
    let max_bytes = EXTENSION_FILLERS * 1_000 + 100;
    let mut failures = Vec::new();
    for extension_with_reference in [false, true] {
        let xml = response_with_extensions(extension_with_reference)?;
        if xml.len() >= max_bytes {
            return Err(format!("the response takes {} bytes", xml.len()).into());
        }
        let expected = read_session(&accept_within(&xml, now, max_bytes)?);
        for (respelled, candidate) in respellings(&xml)? {
            let both_counted = extension_with_reference;
            match (both_counted, accept_within(&candidate, now, max_bytes)) {
                (false, Ok(session)) if read_session(&session) == expected => {}
                (true, Err(error))
                    if matches!(
                        error.downcast_ref::<SamlError>(),
                        Some(SamlError::LimitExceeded {
                            limit: ResourceLimit::XmlDecodedNamespaceNameBytes,
                            maximum,
                        }) if *maximum == max_bytes
                    ) => {}
                (_, outcome) => failures.push(format!(
                    "extension respelled: {extension_with_reference}, {respelled} respelled: {:?}",
                    outcome.map(|session| read_session(&session))
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn a_signed_whitespace_reference_in_a_namespace_name_is_not_read_as_a_space() -> TestResult {
    let now = instant("2026-07-15T12:01:00Z")?;

    for (reference, literal) in [("&#9;", "\t"), ("&#10;", "\n"), ("&#13;", "\r")] {
        let extensions =
            format!(r#"<p:Extensions xmlns:e="urn:example:a{reference}b"><e:x/></p:Extensions>"#);
        let xml = response_xml("").replacen(
            &format!("<a:Issuer>{IDP}</a:Issuer>"),
            &format!("<a:Issuer>{IDP}</a:Issuer>{extensions}"),
            1,
        );
        let signed = sign(&xml, SignedElement::Message)?;
        accept(&signed, now)?;

        let respelled = signed.replacen(
            &format!("urn:example:a{reference}b"),
            &format!("urn:example:a{literal}b"),
            1,
        );

        assert!(
            matches!(
                accept(&respelled, now),
                Err(ref error) if matches!(
                    error.downcast_ref::<SamlError>(),
                    Some(SamlError::SignatureVerification { .. })
                )
            ),
            "{reference}: {:?}",
            accept(&respelled, now).map(|session| read_session(&session))
        );
    }
    Ok(())
}
