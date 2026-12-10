//! Namespace declarations added to signed messages after they were signed.
//!
//! Namespaces in XML 1.0 §3 makes a name `xmlns` or `xmlns:<prefix>` a
//! namespace declaration, not an attribute. Exclusive XML Canonicalization §3
//! leaves a declaration that no name uses out of the signed bytes, so the
//! signature still verifies after one is added. Each test adds declarations
//! whose prefix is the name of a SAML attribute and expects the values read
//! from the untouched message.
#![cfg(crypto)]

mod common;

use common::signing_credentials;

use std::time::SystemTime;

use saml_rs::binding::base64_encode;
use saml_rs::constants::namespace::{ASSERTION, PROTOCOL};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{construct_saml_signature, keys::load_private_key};
use saml_rs::error::TimeWindowField;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, AuthnRequest, BrowserInput, EntityId, FormField, Idp,
    IdpConfig, IdpDescriptor, IdpValidationPolicy, LogoutRequest, MetadataTrustPolicy, Received,
    ReplayPolicy, Saml, SamlError, SamlValidationContext, SloEndpoint, SpConfig, SpDescriptor,
    SpValidationPolicy, SsoEndpoint, SsoResponse, SsoSession,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const SP_SLO: &str = "https://sp.example.com/slo";
const IDP_SLO: &str = "https://idp.example.com/slo";
const IDP_SLO_SOAP: &str = "https://idp.example.com/slo/soap";
const ISSUE_INSTANT: &str = "2026-07-15T12:00:00Z";
const FAR_FUTURE: &str = "2099-01-01T00:00:00Z";
const CERT: &str = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const KEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");

#[derive(Debug, Clone, Copy)]
enum SignedElement {
    Message,
    Assertion,
}

fn instant(value: &str) -> TestResult<SystemTime> {
    Ok(OffsetDateTime::parse(value, &Rfc3339).map(SystemTime::from)?)
}

fn response_xml(conditions_not_before: &str, conditions_not_on_or_after: &str) -> String {
    format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_response" Version="2.0" IssueInstant="{ISSUE_INSTANT}" Destination="{ACS}"><a:Issuer>{IDP}</a:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><a:Assertion ID="_assertion" Version="2.0" IssueInstant="{ISSUE_INSTANT}"><a:Issuer>{IDP}</a:Issuer><a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" NameQualifier="{IDP}" SPNameQualifier="{SP}">alice@example.com</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2026-07-15T12:10:00Z"/></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="{conditions_not_before}" NotOnOrAfter="{conditions_not_on_or_after}"><a:AudienceRestriction><a:Audience>{SP}</a:Audience></a:AudienceRestriction></a:Conditions><a:AuthnStatement AuthnInstant="2026-07-15T11:58:00Z" SessionIndex="_session" SessionNotOnOrAfter="2026-07-15T20:00:00Z"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement><a:AttributeStatement><a:Attribute Name="displayName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic" FriendlyName="Display name"><a:AttributeValue>Alice</a:AttributeValue></a:Attribute></a:AttributeStatement></a:Assertion></p:Response>"#
    )
}

fn sign(xml: &str, signed: SignedElement) -> TestResult<String> {
    let key = load_private_key(KEY, None)?;
    let sign_message = matches!(signed, SignedElement::Message);
    Ok(construct_saml_signature(
        xml,
        sign_message,
        &key,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

/// Write `declaration` as the first attribute of the start tag `<{element}`.
fn declare(xml: &str, element: &str, declaration: &str) -> TestResult<String> {
    let start_tag = format!("<{element} ");
    if xml.matches(&start_tag).count() != 1 {
        return Err(format!("expected one {element} start tag").into());
    }
    Ok(xml.replacen(&start_tag, &format!("{start_tag}{declaration} "), 1))
}

fn accept(xml: &str, signed: SignedElement, now: SystemTime) -> Result<SsoSession, SamlError> {
    let validation = match signed {
        SignedElement::Message => SpValidationPolicy::recommended(),
        SignedElement::Assertion => SpValidationPolicy {
            assertions: AssertionSignaturePolicy::RequireSigned,
            ..SpValidationPolicy::recommended()
        },
    };
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?.mark_default())
            .validation(validation)
            .build()?,
    )?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP)?)
            .sso_endpoint(SsoEndpoint::post(SSO)?)
            .credentials(signing_credentials())
            .build()?,
    )?;
    let peer = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    sp.accept_unsolicited_sso(
        &peer,
        BrowserInput::<SsoResponse>::post(vec![FormField::new(
            "SAMLResponse",
            base64_encode(xml.as_bytes()),
        )]),
        SamlValidationContext::new(now, ReplayPolicy::DisabledForCompatibility),
    )
}

fn read_values(session: &SsoSession) -> String {
    format!(
        "response={:?} assertion={:?} in_response_to={:?} name_id={:?} \
         attributes={:?} statements={:?} not_before={:?} not_on_or_after={:?}",
        session.response_id(),
        session.assertion_id(),
        session.in_response_to(),
        session.name_id(),
        session.attributes(),
        session.authn_sessions(),
        session.not_before(),
        session.not_on_or_after(),
    )
}

const SSO_DECLARATIONS: &[(&str, &str)] = &[
    ("a:Assertion", r#"xmlns:ID="_other""#),
    (
        "a:Assertion",
        r#"xmlns:IssueInstant="2026-07-15T11:00:00Z""#,
    ),
    (
        "a:NameID",
        r#"xmlns:Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent""#,
    ),
    (
        "a:NameID",
        r#"xmlns:NameQualifier="https://other.example.com""#,
    ),
    (
        "a:NameID",
        r#"xmlns:SPNameQualifier="https://other.example.com""#,
    ),
    ("a:NameID", r#"xmlns:SPProvidedID="other""#),
    (
        "a:SubjectConfirmation",
        r#"xmlns:Method="urn:example:other""#,
    ),
    (
        "a:SubjectConfirmationData",
        r#"xmlns:Recipient="https://other.example.com/acs""#,
    ),
    (
        "a:SubjectConfirmationData",
        r#"xmlns:NotOnOrAfter="2099-01-01T00:00:00Z""#,
    ),
    ("a:Conditions", r#"xmlns:NotBefore="2026-07-15T00:00:00Z""#),
    (
        "a:Conditions",
        r#"xmlns:NotOnOrAfter="2099-01-01T00:00:00Z""#,
    ),
    (
        "a:AuthnStatement",
        r#"xmlns:AuthnInstant="2026-07-15T11:00:00Z""#,
    ),
    ("a:AuthnStatement", r#"xmlns:SessionIndex="_other""#),
    (
        "a:AuthnStatement",
        r#"xmlns:SessionNotOnOrAfter="2099-01-01T00:00:00Z""#,
    ),
    ("a:Attribute", r#"xmlns:Name="role""#),
    ("a:Attribute", r#"xmlns:NameFormat="urn:example:other""#),
];

const SIGNED_RESPONSE_DECLARATIONS: &[(&str, &str)] = &[
    ("p:Response", r#"xmlns:ID="_other""#),
    ("p:Response", r#"xmlns:InResponseTo="_request""#),
    (
        "p:Response",
        r#"xmlns:Destination="https://other.example.com/acs""#,
    ),
];

#[test]
fn declarations_added_to_a_signed_response_change_no_value_the_service_provider_reads() -> TestResult
{
    let now = instant("2026-07-15T12:01:00Z")?;
    let mut failures = Vec::new();
    for signed in [SignedElement::Message, SignedElement::Assertion] {
        let xml = sign(
            &response_xml("2026-07-15T11:59:00Z", "2026-07-15T12:30:00Z"),
            signed,
        )?;
        let expected = read_values(&accept(&xml, signed, now)?);
        let response_declarations = match signed {
            SignedElement::Message => SIGNED_RESPONSE_DECLARATIONS,
            SignedElement::Assertion => &[],
        };
        for (element, declaration) in SSO_DECLARATIONS.iter().chain(response_declarations) {
            let tampered = declare(&xml, element, declaration)?;
            match accept(&tampered, signed, now) {
                Ok(session) if read_values(&session) == expected => {}
                Ok(session) => failures.push(format!(
                    "{signed:?} {element} {declaration}: read {}",
                    read_values(&session)
                )),
                Err(error) => failures.push(format!(
                    "{signed:?} {element} {declaration}: refused with {error:?}"
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[test]
fn a_declaration_does_not_extend_an_expired_assertion() -> TestResult {
    let now = instant("2026-07-15T12:01:00Z")?;
    let expired = sign(
        &response_xml("2026-07-15T11:00:00Z", "2026-07-15T11:30:00Z"),
        SignedElement::Assertion,
    )?;
    let tampered = declare(
        &expired,
        "a:Conditions",
        &format!(r#"xmlns:NotOnOrAfter="{FAR_FUTURE}""#),
    )?;

    for xml in [&expired, &tampered] {
        let result = accept(xml, SignedElement::Assertion, now);
        assert!(
            matches!(
                result,
                Err(SamlError::TimeWindowInvalid {
                    field: TimeWindowField::Conditions
                })
            ),
            "{result:?}"
        );
    }
    Ok(())
}

fn providers() -> TestResult<(Saml<Idp>, SpDescriptor)> {
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?.mark_default())
            .slo_endpoint(SloEndpoint::post(SP_SLO)?)
            .credentials(signing_credentials())
            .build()?,
    )?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP)?)
            .sso_endpoint(SsoEndpoint::post(SSO)?)
            .slo_endpoint(SloEndpoint::post(IDP_SLO)?)
            .slo_endpoint(SloEndpoint::soap(IDP_SLO_SOAP)?)
            .validation(IdpValidationPolicy::recommended())
            .build()?,
    )?;
    let sp_descriptor = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    Ok((idp, sp_descriptor))
}

fn authn_request_xml() -> String {
    format!(
        r#"<p:AuthnRequest xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_login" Version="2.0" IssueInstant="{ISSUE_INSTANT}" Destination="{SSO}" AssertionConsumerServiceURL="{ACS}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" ForceAuthn="false" IsPassive="false" ProviderName="Portal"><a:Issuer>{SP}</a:Issuer><p:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" SPNameQualifier="{SP}" AllowCreate="false"/><p:RequestedAuthnContext Comparison="exact"><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></p:RequestedAuthnContext></p:AuthnRequest>"#
    )
}

fn read_authn_request(request: &AuthnRequest) -> String {
    format!(
        "id={:?} issue_instant={:?} destination={:?} acs_url={:?} binding={:?} \
         acs_index={:?} policy={:?} force={:?} passive={:?} provider={:?} context={:?}",
        request.id(),
        request.issue_instant(),
        request.destination(),
        request.acs_url(),
        request.protocol_binding(),
        request.acs_index(),
        request.name_id_policy(),
        request.force_authn(),
        request.is_passive(),
        request.provider_name(),
        request.requested_authn_context(),
    )
}

const AUTHN_REQUEST_DECLARATIONS: &[(&str, &str)] = &[
    ("p:AuthnRequest", r#"xmlns:ID="_other""#),
    (
        "p:AuthnRequest",
        r#"xmlns:IssueInstant="2026-07-15T11:00:00Z""#,
    ),
    (
        "p:AuthnRequest",
        r#"xmlns:Destination="https://other.example.com/sso""#,
    ),
    (
        "p:AuthnRequest",
        r#"xmlns:AssertionConsumerServiceURL="https://other.example.com/acs""#,
    ),
    (
        "p:AuthnRequest",
        r#"xmlns:ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact""#,
    ),
    ("p:AuthnRequest", r#"xmlns:ForceAuthn="true""#),
    ("p:AuthnRequest", r#"xmlns:IsPassive="true""#),
    ("p:AuthnRequest", r#"xmlns:ProviderName="Other""#),
    (
        "p:NameIDPolicy",
        r#"xmlns:Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent""#,
    ),
    (
        "p:NameIDPolicy",
        r#"xmlns:SPNameQualifier="https://other.example.com""#,
    ),
    ("p:NameIDPolicy", r#"xmlns:AllowCreate="true""#),
    ("p:RequestedAuthnContext", r#"xmlns:Comparison="minimum""#),
];

#[test]
fn declarations_added_to_a_signed_authn_request_change_no_value_the_identity_provider_reads(
) -> TestResult {
    let (idp, sp_descriptor) = providers()?;
    let now = instant("2026-07-15T12:01:00Z")?;
    let receive = |xml: &str| {
        idp.receive_sso(
            &sp_descriptor,
            BrowserInput::<AuthnRequest>::post(vec![FormField::new(
                "SAMLRequest",
                base64_encode(xml.as_bytes()),
            )]),
            SamlValidationContext::new(now, ReplayPolicy::DisabledForCompatibility),
        )
    };
    let signed = sign(&authn_request_xml(), SignedElement::Message)?;
    let expected = read_authn_request(receive(&signed)?.message());
    let mut failures = Vec::new();
    for (element, declaration) in AUTHN_REQUEST_DECLARATIONS {
        match receive(&declare(&signed, element, declaration)?) {
            Ok(received) if read_authn_request(received.message()) == expected => {}
            Ok(received) => failures.push(format!(
                "{element} {declaration}: read {}",
                read_authn_request(received.message())
            )),
            Err(error) => failures.push(format!("{element} {declaration}: refused with {error:?}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

fn logout_request_xml(destination: &str) -> String {
    format!(
        r#"<p:LogoutRequest xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" ID="_logout" Version="2.0" IssueInstant="{ISSUE_INSTANT}" Destination="{destination}" NotOnOrAfter="2026-07-15T12:05:00Z"><a:Issuer>{SP}</a:Issuer><a:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" NameQualifier="{IDP}" SPNameQualifier="{SP}">alice@example.com</a:NameID><p:SessionIndex>_session</p:SessionIndex></p:LogoutRequest>"#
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

const LOGOUT_REQUEST_DECLARATIONS: &[(&str, &str)] = &[
    ("p:LogoutRequest", r#"xmlns:ID="_other""#),
    (
        "p:LogoutRequest",
        r#"xmlns:IssueInstant="2026-07-15T11:00:00Z""#,
    ),
    (
        "p:LogoutRequest",
        r#"xmlns:NotOnOrAfter="2099-01-01T00:00:00Z""#,
    ),
    (
        "p:LogoutRequest",
        r#"xmlns:Destination="https://other.example.com/slo""#,
    ),
    (
        "a:NameID",
        r#"xmlns:Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent""#,
    ),
    (
        "a:NameID",
        r#"xmlns:NameQualifier="https://other.example.com""#,
    ),
    (
        "a:NameID",
        r#"xmlns:SPNameQualifier="https://other.example.com""#,
    ),
];

fn soap_envelope(message: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>{message}</soap:Body></soap:Envelope>"#
    )
}

#[test]
fn declarations_added_to_a_signed_logout_request_change_no_value_the_identity_provider_reads(
) -> TestResult {
    let (idp, sp_descriptor) = providers()?;
    let now = instant("2026-07-15T12:01:00Z")?;
    let mut failures = Vec::new();
    for destination in [IDP_SLO, IDP_SLO_SOAP] {
        let signed = sign(&logout_request_xml(destination), SignedElement::Message)?;
        let receive = |xml: &str| -> Result<Received<LogoutRequest>, SamlError> {
            let input = if destination == IDP_SLO_SOAP {
                BrowserInput::<LogoutRequest>::soap(soap_envelope(xml))
            } else {
                BrowserInput::<LogoutRequest>::post(vec![FormField::new(
                    "SAMLRequest",
                    base64_encode(xml.as_bytes()),
                )])
            };
            idp.receive_slo(
                &sp_descriptor,
                input,
                SamlValidationContext::new(now, ReplayPolicy::DisabledForCompatibility),
            )
        };
        let expected = read_logout_request(receive(&signed)?.message());
        for (element, declaration) in LOGOUT_REQUEST_DECLARATIONS {
            match receive(&declare(&signed, element, declaration)?) {
                Ok(received) if read_logout_request(received.message()) == expected => {}
                Ok(received) => failures.push(format!(
                    "{destination} {element} {declaration}: read {}",
                    read_logout_request(received.message())
                )),
                Err(error) => failures.push(format!(
                    "{destination} {element} {declaration}: refused with {error:?}"
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Namespaces in XML 1.0 §6.2 puts an attribute without a prefix in no
/// namespace, where the SAML schemas declare their attributes. A prefixed
/// attribute of the same local name is a different attribute, and the
/// canonical form sorts it after the unprefixed one, so writing it first
/// keeps the signature valid.
#[test]
fn a_signed_prefixed_attribute_supplies_no_value_whatever_its_position() -> TestResult {
    let now = instant("2026-07-15T12:01:00Z")?;
    let plain = response_xml("2026-07-15T11:59:00Z", "2026-07-15T12:30:00Z").replacen(
        "<p:Response ",
        r#"<p:Response xmlns:x="urn:x" "#,
        1,
    );
    let pairs = [(
        format!(r#"NameQualifier="{IDP}""#),
        r#"x:NameQualifier="https://other.example.com""#,
    )];
    let mut prefixed = plain.clone();
    let mut swapped_pairs = Vec::new();
    for (unqualified, qualified) in &pairs {
        if prefixed.matches(unqualified.as_str()).count() != 1 {
            return Err(format!("expected one {unqualified}").into());
        }
        prefixed = prefixed.replacen(unqualified, &format!("{unqualified} {qualified}"), 1);
        swapped_pairs.push((
            format!("{unqualified} {qualified}"),
            format!("{qualified} {unqualified}"),
        ));
    }
    for signed in [SignedElement::Message, SignedElement::Assertion] {
        let expected = read_values(&accept(&sign(&plain, signed)?, signed, now)?);
        let xml = sign(&prefixed, signed)?;
        let mut swapped = xml.clone();
        for (written, reordered) in &swapped_pairs {
            if swapped.matches(written.as_str()).count() != 1 {
                return Err(format!("{signed:?}: expected one {written}").into());
            }
            swapped = swapped.replacen(written, reordered, 1);
        }
        for xml in [&xml, &swapped] {
            assert_eq!(
                read_values(&accept(xml, signed, now)?),
                expected,
                "{signed:?}"
            );
        }
    }
    Ok(())
}
