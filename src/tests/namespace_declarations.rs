//! Namespaces in XML §3 distinguishes namespace declarations from attributes.
//! Exclusive C14N §3 omits unused declarations, so adding one preserves the signature.
#![cfg(crypto)]

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::namespace::{ASSERTION, PROTOCOL};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::error::TimeWindowField;
use saml_rs::{
    AcsEndpoint, AuthnRequest, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    InMemoryReplayCache, Inbound, LogoutRequest, MetadataTrustPolicy, Received, ReplayPolicy,
    SamlError, SamlValidationContext, ServiceProvider, SloEndpoint, SoapChannel, SoapResponse,
    SpConfig, SpDescriptor, SsoEndpoint, SsoSession,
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
const FAR_FUTURE: &str = "2099-01-01T00:00:00Z";

#[derive(Debug, Clone, Copy)]
enum SignedElement {
    Response,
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
    let key = read_private_key(KEY, None)?;
    let sign_message = matches!(signed, SignedElement::Response);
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

/// Write `declaration` as the first attribute of the start tag `<{element}`.
fn declare(xml: &str, element: &str, declaration: &str) -> TestResult<String> {
    let start_tag = format!("<{element} ");
    if xml.matches(&start_tag).count() != 1 {
        return Err(format!("expected one {element} start tag").into());
    }
    Ok(xml.replacen(&start_tag, &format!("{start_tag}{declaration} "), 1))
}

fn accept(xml: &str, now: SystemTime) -> Result<SsoSession, Box<dyn std::error::Error>> {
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

fn read_values(session: &SsoSession) -> String {
    format!(
        "response={:?} assertion={:?} in_response_to={:?} name_id={:?} \
         attributes={:?} statements={:?} not_before={:?} \
         not_on_or_after={:?} session_not_on_or_after={:?}",
        session.response_id(),
        session.assertion_id(),
        session.in_response_to(),
        session.name_id(),
        session.attributes(),
        session.authn_statements(),
        session.not_before(),
        session.not_on_or_after(),
        session.session_not_on_or_after(),
    )
}

const SSO_DECLARATIONS: &[(&str, &str)] = &[
    ("p:Response", r#"xmlns:ID="_other""#),
    ("p:Response", r#"xmlns:InResponseTo="_request""#),
    (
        "p:Response",
        r#"xmlns:Destination="https://other.example.com/acs""#,
    ),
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
    ("a:Attribute", r#"xmlns:FriendlyName="Role""#),
];

#[test]
fn declarations_added_to_a_signed_response_change_no_value_the_service_provider_reads() -> TestResult
{
    let now = instant("2026-07-15T12:01:00Z")?;
    let mut failures = Vec::new();
    for signed in [SignedElement::Response, SignedElement::Assertion] {
        let xml = sign(
            &response_xml("2026-07-15T11:59:00Z", "2026-07-15T12:30:00Z"),
            signed,
        )?;
        let expected = read_values(&accept(&xml, now)?);
        for (element, declaration) in SSO_DECLARATIONS {
            let tampered = declare(&xml, element, declaration)?;
            match accept(&tampered, now) {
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
        match accept(xml, now) {
            Ok(session) => {
                return Err(format!("accepted until {:?}", session.not_on_or_after()).into())
            }
            Err(error) => assert!(
                matches!(
                    error.downcast_ref::<SamlError>(),
                    Some(SamlError::TimeWindowInvalid {
                        field: TimeWindowField::Conditions
                    })
                ),
                "{error:?}"
            ),
        }
    }
    Ok(())
}

const SP_SLO: &str = "https://sp.example.com/slo";
const IDP_SLO: &str = "https://idp.example.com/slo";
const IDP_SLO_SOAP: &str = "https://idp.example.com/slo/soap";

fn providers() -> TestResult<(IdentityProvider, SpDescriptor)> {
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
        request.passive(),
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
            Inbound::post(vec![FormField::new("SAMLRequest", STANDARD.encode(xml))]),
            SamlValidationContext::new(now, ReplayPolicy::NoCache),
        )
    };
    let signed = sign(&authn_request_xml(), SignedElement::Response)?;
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
         name_id={:?} session_indexes={:?} reason={:?}",
        request.id(),
        request.issue_instant(),
        request.not_on_or_after(),
        request.destination(),
        request.name_id(),
        request.session_indexes(),
        request.reason(),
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
    ("p:LogoutRequest", r#"xmlns:Reason="urn:example:other""#),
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

#[test]
fn declarations_added_to_a_signed_logout_request_change_no_value_the_identity_provider_reads(
) -> TestResult {
    let (idp, sp_descriptor) = providers()?;
    let now = instant("2026-07-15T12:01:00Z")?;
    let post = |xml: &str| Inbound::post(vec![FormField::new("SAMLRequest", STANDARD.encode(xml))]);
    let soap = |xml: &str| -> TestResult<Inbound<LogoutRequest>> {
        Ok(Inbound::soap(
            SoapResponse::try_new(xml)?.envelope().to_string(),
            SoapChannel::unattested(),
        ))
    };
    let mut failures = Vec::new();
    for destination in [IDP_SLO, IDP_SLO_SOAP] {
        let signed = sign(&logout_request_xml(destination), SignedElement::Response)?;
        let receive = |xml: &str| -> TestResult<Result<Received<LogoutRequest>, SamlError>> {
            let input = if destination == IDP_SLO_SOAP {
                soap(xml)?
            } else {
                post(xml)
            };
            Ok(idp.receive_slo(
                &sp_descriptor,
                input,
                SamlValidationContext::new(now, ReplayPolicy::NoCache),
            ))
        };
        let expected = read_logout_request(receive(&signed)??.message());
        for (element, declaration) in LOGOUT_REQUEST_DECLARATIONS {
            match receive(&declare(&signed, element, declaration)?)? {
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

#[test]
fn scoping_errors_do_not_turn_into_unrestricted_proxying() -> TestResult {
    let (idp, sp) = providers()?;
    let now = instant("2026-07-15T12:01:00Z")?;
    for (fragment, expected) in [
        (
            r#"<p:Scoping ProxyCount=" -00 " xmlns:ProxyCount="urn:other"/>"#,
            Ok(Some(0)),
        ),
        (r#"<p:Scoping ProxyCount="+2"/>"#, Ok(Some(2))),
        (r#"<p:Scoping xmlns:ProxyCount="urn:other"/>"#, Ok(None)),
        (r#"<p:Scoping ProxyCount="4294967296"/>"#, Err(())),
        (r#"<p:Scoping ProxyCount="-1"/>"#, Err(())),
        (r#"<p:Scoping p:ProxyCount="0"/>"#, Err(())),
        (r#"<p:Scoping/><p:Scoping ProxyCount="0"/>"#, Err(())),
        (r#"<p:Scoping><p:IDPList/></p:Scoping>"#, Err(())),
    ] {
        let xml = authn_request_xml()
            .replace("</p:AuthnRequest>", &format!("{fragment}</p:AuthnRequest>"));
        let signed = sign(&xml, SignedElement::Response)?;
        let received = idp.receive_sso(
            &sp,
            Inbound::post(vec![FormField::new("SAMLRequest", STANDARD.encode(signed))]),
            SamlValidationContext::new(now, ReplayPolicy::NoCache),
        )?;
        let actual = match received.message().scoping() {
            Ok(Some(scope)) => Ok(scope.proxy_count),
            Ok(None) => return Err("missing Scoping".into()),
            Err(SamlError::Invalid(_)) => Err(()),
            Err(error) => return Err(error.into()),
        };
        assert_eq!(actual, expected, "{fragment}");
    }
    Ok(())
}
