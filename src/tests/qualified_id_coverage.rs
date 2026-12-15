//! A signed element that carries an `ID` in a namespace beside its
//! unqualified `ID`.
//!
//! Namespaces in XML 1.0 §6.2 puts an unprefixed attribute in no namespace,
//! so `x:ID` is not the SAML `ID`. The XML signature library resolves a
//! reference by the first attribute whose local name is `ID`, whatever its
//! namespace, so it can resolve a reference through `x:ID` or fail to resolve
//! one through `ID`.
#![cfg(crypto)]

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bergshamra::{DsigContext, KeysManager};
use saml_rs::constants::namespace::{ASSERTION, DSIG, PROTOCOL};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::constants::transform_algorithm::{ENVELOPED_SIGNATURE, EXC_C14N};
use saml_rs::crypto::keys::read_private_key;
use saml_rs::{
    AcsEndpoint, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    InMemoryReplayCache, Inbound, MetadataTrustPolicy, ReplayPolicy, SamlError,
    SamlValidationContext, ServiceProvider, SpConfig, SsoEndpoint, SsoSession,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::common::signing_credentials;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";
const ACS: &str = "https://sp.example.com/acs";
const SSO: &str = "https://idp.example.com/sso";
const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const QUALIFIED_ID: &str = "_qualified";

#[derive(Debug, Clone, Copy)]
enum SignedElement {
    Response,
    Assertion,
}

impl SignedElement {
    fn id(self) -> &'static str {
        match self {
            Self::Response => "_response",
            Self::Assertion => "_assertion",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum IdOrder {
    UnqualifiedFirst,
    QualifiedFirst,
}

/// The `ID` attributes of the signed element: the unqualified `ID` alone, or
/// beside an `x:ID` in the given order.
fn id_attributes(signed: SignedElement, order: Option<IdOrder>) -> String {
    let unqualified = format!(r#"ID="{}""#, signed.id());
    let qualified = format!(r#"x:ID="{QUALIFIED_ID}""#);
    match order {
        None => unqualified,
        Some(IdOrder::UnqualifiedFirst) => {
            format!(r#"xmlns:x="urn:example:x" {unqualified} {qualified}"#)
        }
        Some(IdOrder::QualifiedFirst) => {
            format!(r#"xmlns:x="urn:example:x" {qualified} {unqualified}"#)
        }
    }
}

fn response_xml(
    response_ids: &str,
    assertion_ids: &str,
    response_signature: &str,
    assertion_signature: &str,
) -> String {
    format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" {response_ids} Version="2.0" IssueInstant="2026-07-15T12:00:00Z" Destination="{ACS}"><a:Issuer>{IDP}</a:Issuer>{response_signature}<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><a:Assertion {assertion_ids} Version="2.0" IssueInstant="2026-07-15T12:00:00Z"><a:Issuer>{IDP}</a:Issuer>{assertion_signature}<a:Subject><a:NameID>alice@example.com</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2026-07-15T12:10:00Z"/></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="2026-07-15T11:55:00Z" NotOnOrAfter="2026-07-15T12:10:00Z"><a:AudienceRestriction><a:Audience>{SP}</a:Audience></a:AudienceRestriction></a:Conditions><a:AuthnStatement AuthnInstant="2026-07-15T11:58:00Z"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement></a:Assertion></p:Response>"#
    )
}

fn signature_template(reference: &str) -> String {
    format!(
        r##"<ds:Signature xmlns:ds="{DSIG}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXC_C14N}"/><ds:SignatureMethod Algorithm="{RSA_SHA256}"/><ds:Reference URI="#{reference}"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/><ds:Transform Algorithm="{EXC_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    )
}

/// Sign `signed` with a reference to `reference`, with its `ID` attributes in
/// `order`.
fn signed_response(
    signed: SignedElement,
    order: Option<IdOrder>,
    reference: &str,
) -> TestResult<String> {
    let ids = id_attributes(signed, order);
    let signature = signature_template(reference);
    let xml = match signed {
        SignedElement::Response => response_xml(&ids, r#"ID="_assertion""#, &signature, ""),
        SignedElement::Assertion => response_xml(r#"ID="_response""#, &ids, "", &signature),
    };
    let mut keys = KeysManager::new();
    keys.add_key(read_private_key(KEY, None)?);
    Ok(bergshamra::sign(&DsigContext::new(keys), &xml)?)
}

/// Swap the order of the two `ID` attributes of the signed element. Canonical
/// XML sorts attributes, so the signature still verifies.
fn swap_id_order(xml: &str, signed: SignedElement) -> TestResult<String> {
    let [first, second] = [IdOrder::UnqualifiedFirst, IdOrder::QualifiedFirst]
        .map(|order| id_attributes(signed, Some(order)));
    if xml.matches(&first).count() == 1 {
        Ok(xml.replacen(&first, &second, 1))
    } else if xml.matches(&second).count() == 1 {
        Ok(xml.replacen(&second, &first, 1))
    } else {
        Err("expected the ID attributes once".into())
    }
}

fn accept(xml: &str) -> Result<SsoSession, SamlError> {
    let now = SystemTime::from(
        OffsetDateTime::parse("2026-07-15T12:01:00Z", &Rfc3339)
            .map_err(|_| SamlError::xml("instant"))?,
    );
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
    sp.accept_unsolicited_sso(
        &peer,
        Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )
}

/// The protocol profile reads `ID` only in no namespace, and refuses a
/// `Response` or `Assertion` that writes it in a namespace before the
/// signature decides what it covers. Each order of the two attributes, and a
/// reference through either of them, is refused the same way.
#[test]
fn an_id_in_a_namespace_does_not_identify_a_signed_response_or_assertion() -> TestResult {
    let mut failures = Vec::new();
    for signed in [SignedElement::Response, SignedElement::Assertion] {
        let control = signed_response(signed, None, signed.id())?;
        if let Err(error) = accept(&control) {
            failures.push(format!("{signed:?} without x:ID: {error:?}"));
        }

        let through_id = signed_response(signed, Some(IdOrder::UnqualifiedFirst), signed.id())?;
        let through_qualified_id =
            signed_response(signed, Some(IdOrder::QualifiedFirst), QUALIFIED_ID)?;
        let expected = format!("attribute ID on {signed:?} must be unqualified");
        for (case, xml) in [
            ("signed through ID", through_id.clone()),
            ("signed through x:ID", through_qualified_id.clone()),
            (
                "signed through x:ID, then ID written first",
                swap_id_order(&through_qualified_id, signed)?,
            ),
            (
                "signed through ID, then x:ID written first",
                swap_id_order(&through_id, signed)?,
            ),
        ] {
            match accept(&xml) {
                Err(SamlError::ProtocolProfile(message)) if message == expected => {}
                other => failures.push(format!("{signed:?} {case}: {other:?}")),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}
