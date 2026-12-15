//! A signature written with exclusive canonicalization covers the namespace
//! declarations that `xsi:type` values resolve their prefixes with
//! (Exclusive XML Canonicalization 1.0 §1.3, §3).
#![cfg(crypto)]

mod common;

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::signing_credentials;
use saml_rs::error::SignatureVerificationReason;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, Attribute, AttributeValue, Attributes,
    AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, EntityId, ExtensionElement, FormField,
    IdentityProvider, IdpConfig, IdpDescriptor, IdpValidationPolicy, InMemoryReplayCache, Inbound,
    MetadataTrustPolicy, NameId, NameIdFormat, ReplayPolicy, RespondSso, SamlError,
    SamlValidationContext, ServiceProvider, SpConfig, SpDescriptor, SpValidationPolicy,
    SsoAssertion, SsoEndpoint, StartSso, XmlSignatureProfile,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const XML_SCHEMA_DECLARATION: &str = "xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"";
const REBOUND_XML_SCHEMA_DECLARATION: &str = "xmlns:xs=\"urn:example:rebound\"";

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

fn sp(validation: SpValidationPolicy) -> Result<ServiceProvider, SamlError> {
    Ok(ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs")?.with_default(),
        )
        .credentials(signing_credentials())
        .validation(validation)
        .build()?,
    ))
}

fn idp(validation: IdpValidationPolicy) -> Result<IdentityProvider, SamlError> {
    Ok(IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .credentials(signing_credentials())
        .validation(validation)
        .build()?,
    ))
}

fn descriptors(
    sp: &ServiceProvider,
    idp: &IdentityProvider,
) -> Result<(SpDescriptor, IdpDescriptor), SamlError> {
    Ok((
        SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?,
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?,
    ))
}

fn decoded(fields: &[FormField], name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let field = fields
        .iter()
        .find(|field| field.name() == name)
        .ok_or("missing form field")?;
    Ok(String::from_utf8(STANDARD.decode(field.value())?)?)
}

fn encoded(name: &str, xml: &str) -> Vec<FormField> {
    vec![FormField::new(name, STANDARD.encode(xml.as_bytes()))]
}

fn rebound(
    xml: &str,
    declaration: &str,
    rebound: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if !xml.contains(declaration) {
        return Err(format!("{declaration} is not in {xml}").into());
    }
    Ok(xml.replace(declaration, rebound))
}

/// Each way to change the `PrefixList` that the signer wrote: name another
/// prefix, or drop the `InclusiveNamespaces` element.
fn changed_prefix_lists(
    xml: &str,
    prefix_list: &str,
) -> Result<[String; 2], Box<dyn std::error::Error>> {
    let attribute = format!(r#"PrefixList="{prefix_list}""#);
    let element = format!(
        r#"<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" {attribute}/>"#
    );
    if !xml.contains(&element) {
        return Err(format!("{element} is not in {xml}").into());
    }
    Ok([
        xml.replace(&attribute, r#"PrefixList="xsi""#),
        xml.replace(&element, ""),
    ])
}

fn assert_reference_digest_refused<T: std::fmt::Debug>(result: Result<T, SamlError>) {
    assert!(
        matches!(
            result,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::ReferenceDigest,
                ..
            })
        ),
        "{result:?}"
    );
}

#[test]
fn a_changed_xml_schema_prefix_breaks_the_signature_over_typed_attribute_values(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut assertion_signatures = SpValidationPolicy::default();
    assertion_signatures.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
    let mut strict = SpValidationPolicy::default();
    strict.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
    for sp_validation in [SpValidationPolicy::default(), assertion_signatures, strict] {
        let sp = sp(sp_validation)?;
        let idp = idp(IdpValidationPolicy::default())?;
        let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
        let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
        let received = idp.receive_sso(
            &sp_descriptor,
            Inbound::post(started.outbound.post_form()?.fields().to_vec()),
            validation(),
        )?;
        let assertion = SsoAssertion::new(
            NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
            SystemTime::now(),
        )
        .attributes(Attributes::new([Attribute::new(
            "mail",
            [AttributeValue::new("alice@example.com")],
        )]));
        let sent = idp.respond_sso(&sp_descriptor, &received, assertion, RespondSso::post())?;
        let response = decoded(sent.post_form()?.fields(), "SAMLResponse")?;

        let session = sp.finish_sso(
            &idp_descriptor,
            &started.pending,
            Inbound::post(encoded("SAMLResponse", &response)),
            SamlValidationContext::new(
                SystemTime::now(),
                ReplayPolicy::RequireCache(&mut InMemoryReplayCache::new()),
            ),
        )?;
        assert_eq!(
            session.attributes().first_value("mail"),
            Some(&AttributeValue::new("alice@example.com"))
        );

        let tampered = rebound(
            &response,
            XML_SCHEMA_DECLARATION,
            REBOUND_XML_SCHEMA_DECLARATION,
        )?;
        let [other_prefix, no_prefix_list] = changed_prefix_lists(&response, "xs")?;
        for tampered in [tampered, other_prefix, no_prefix_list] {
            assert_reference_digest_refused(sp.finish_sso(
                &idp_descriptor,
                &started.pending,
                Inbound::post(encoded("SAMLResponse", &tampered)),
                SamlValidationContext::new(
                    SystemTime::now(),
                    ReplayPolicy::RequireCache(&mut InMemoryReplayCache::new()),
                ),
            ));
        }
    }
    Ok(())
}

#[test]
fn a_changed_prefix_of_an_extension_xsi_type_breaks_the_authn_request_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut signing = SpValidationPolicy::default();
    signing.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    let sp = sp(signing)?;
    let mut require_signed = IdpValidationPolicy::default();
    require_signed.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let mut strict = require_signed.clone();
    strict.xml_signatures = XmlSignatureProfile::StrictRsaSha2;

    let cases = [
        (
            r#"<ext:Hint xmlns:ext="urn:example:ext" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:t="urn:example:types" xsi:type="t:Kind"/>"#,
            r#"xmlns:t="urn:example:types""#,
            r#"xmlns:t="urn:example:rebound""#,
            "t",
        ),
        (
            r#"<ext:Hint xmlns:ext="urn:example:ext" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="urn:example:types" xsi:type="Kind"/>"#,
            r#"xmlns="urn:example:types""#,
            r#"xmlns="urn:example:rebound""#,
            "#default",
        ),
    ];
    for (idp_validation, (extension, declaration, changed, prefix_list)) in [require_signed, strict]
        .into_iter()
        .flat_map(|validation| cases.map(|case| (validation.clone(), case)))
    {
        let idp = idp(idp_validation)?;
        let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
        let started = sp.start_sso(
            &idp_descriptor,
            StartSso::post().extension(ExtensionElement::from_xml(extension)?),
        )?;
        let request = decoded(started.outbound.post_form()?.fields(), "SAMLRequest")?;
        idp.receive_sso(
            &sp_descriptor,
            Inbound::post(encoded("SAMLRequest", &request)),
            validation(),
        )?;

        let tampered = rebound(&request, declaration, changed)?;
        let [other_prefix, no_prefix_list] = changed_prefix_lists(&request, prefix_list)?;
        for tampered in [tampered, other_prefix, no_prefix_list] {
            assert_reference_digest_refused(idp.receive_sso(
                &sp_descriptor,
                Inbound::post(encoded("SAMLRequest", &tampered)),
                validation(),
            ));
        }
    }
    Ok(())
}
