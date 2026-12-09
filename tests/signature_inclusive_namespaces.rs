//! A signature written with exclusive canonicalization covers the namespace
//! declarations that `xsi:type` values resolve their prefixes with
//! (Exclusive XML Canonicalization 1.0 §1.3, §3).
#![cfg(crypto)]

mod common;

use std::time::SystemTime;

use common::signing_credentials;
use saml_rs::binding::{base64_decode, base64_encode};
use saml_rs::error::SignatureVerificationReason;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, Attribute, AttributeValue, Attributes, AuthnRequest,
    BrowserInput, EntityId, FormField, IdpConfig, IdpDescriptor, MetadataTrustPolicy, NameId,
    NameIdFormat, ReplayPolicy, RespondSso, Saml, SamlError, SamlValidationContext, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoEndpoint, SsoResponse, StartSso, Subject,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const XML_SCHEMA_DECLARATION: &str = "xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"";
const REBOUND_XML_SCHEMA_DECLARATION: &str = "xmlns:xs=\"urn:example:rebound\"";

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility)
}

#[test]
fn a_changed_xml_schema_prefix_breaks_the_signature_over_typed_attribute_values() -> TestResult {
    let assertion_signatures = SpValidationPolicy {
        assertions: AssertionSignaturePolicy::RequireSigned,
        ..SpValidationPolicy::recommended()
    };
    for sp_validation in [SpValidationPolicy::recommended(), assertion_signatures] {
        let sp = Saml::sp(
            SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?)
                .acs_endpoint(AcsEndpoint::post("https://sp.example.com/acs")?.mark_default())
                .credentials(signing_credentials())
                .validation(sp_validation)
                .build()?,
        )?;
        let idp = Saml::idp(
            IdpConfig::builder(EntityId::try_new(IDP_ENTITY_ID)?)
                .sso_endpoint(SsoEndpoint::post("https://idp.example.com/sso")?)
                .credentials(signing_credentials())
                .build()?,
        )?;
        let sp_descriptor = SpDescriptor::from_metadata_xml_for(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::UnsignedForCompatibility,
        )?;
        let idp_descriptor = IdpDescriptor::from_metadata_xml_for(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::UnsignedForCompatibility,
        )?;
        let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
        let received = idp.receive_sso(
            &sp_descriptor,
            BrowserInput::<AuthnRequest>::post(started.outbound.post_form()?.fields().to_vec()),
            validation(),
        )?;
        let subject = Subject::new(
            NameId::new("alice@example.com", Some(NameIdFormat::EmailAddress)),
            Vec::new(),
        );
        let attributes = Attributes::new(vec![Attribute::new(
            "mail",
            None,
            vec![AttributeValue::new("alice@example.com")],
        )]);
        let sent = idp.respond_sso(
            &sp_descriptor,
            &received,
            subject,
            RespondSso::post().attributes(attributes),
        )?;
        let fields = sent.post_form()?.fields().to_vec();
        let encoded = fields
            .iter()
            .find(|field| field.name() == "SAMLResponse")
            .ok_or("missing SAMLResponse")?;
        let response = String::from_utf8(base64_decode(encoded.value())?)?;
        let finish = |xml: &str| {
            sp.finish_sso(
                &idp_descriptor,
                &started.pending,
                BrowserInput::<SsoResponse>::post(vec![FormField::new(
                    "SAMLResponse",
                    base64_encode(xml.as_bytes()),
                )]),
                validation(),
            )
        };

        let session = finish(&response)?;
        let mail = session.attributes().get("mail").ok_or("missing mail")?;
        assert_eq!(
            mail.values()
                .iter()
                .map(AttributeValue::as_str)
                .collect::<Vec<_>>(),
            ["alice@example.com"]
        );

        if !response.contains(XML_SCHEMA_DECLARATION) {
            return Err(format!("{XML_SCHEMA_DECLARATION} is not in {response}").into());
        }
        let tampered = response.replace(XML_SCHEMA_DECLARATION, REBOUND_XML_SCHEMA_DECLARATION);
        let result = finish(&tampered);
        assert!(
            matches!(
                result,
                Err(SamlError::SignatureVerification {
                    reason: SignatureVerificationReason::XmlSignature
                })
            ),
            "{:?}",
            result.map(|session| session.name_id().value().to_string())
        );
    }
    Ok(())
}
