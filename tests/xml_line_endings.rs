//! XML 1.0 end-of-line handling of signed text through the typed Web Browser
//! SSO flow.
//!
//! XML 1.0 Fifth Edition §2.11 passes a single line feed to the application
//! for a literal carriage return and line feed pair and for a lone carriage
//! return. The `&#xD;` character reference stays a carriage return.
#![cfg(crypto)]

mod common;

use common::signing_credentials;

use std::time::SystemTime;

use saml_rs::binding::{base64_decode, base64_encode};
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{construct_saml_signature, keys::load_private_key};
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, Attribute, AttributeValue, Attributes,
    AudienceValidationPolicy, AuthnRequest, BrowserInput, EntityId, FormField, IdpConfig,
    IdpDescriptor, IdpValidationPolicy, MetadataTrustPolicy, NameId, PendingAuthnRequest,
    ReplayPolicy, RespondSso, Saml, SamlError, SamlValidationContext, SpConfig, SpDescriptor,
    SpValidationPolicy, SsoEndpoint, SsoResponse, SsoSession, StartSso, Subject,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const NAME_ID: &str = "alice\nx";
const ROLE: &str = "user\nadmin";
const ROLE_NAME: &str = "user role";

const PRIVKEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer");

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility)
}

struct SignedExchange {
    sp: Saml<saml_rs::Sp>,
    idp_descriptor: IdpDescriptor,
    pending: PendingAuthnRequest,
    fields: Vec<FormField>,
    xml: String,
}

impl SignedExchange {
    fn new() -> TestResult<Self> {
        let sp = Saml::sp(
            SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?)
                .acs_endpoint(AcsEndpoint::post(SP_ACS)?.mark_default())
                .credentials(signing_credentials())
                .validation(SpValidationPolicy {
                    assertions: AssertionSignaturePolicy::RequireSigned,
                    audience: AudienceValidationPolicy::Validate,
                    ..SpValidationPolicy::recommended()
                })
                .build()?,
        )?;
        let idp = Saml::idp(
            IdpConfig::builder(EntityId::try_new(IDP_ENTITY_ID)?)
                .sso_endpoint(SsoEndpoint::post(IDP_SSO_POST)?)
                .credentials(signing_credentials())
                .validation(IdpValidationPolicy::recommended())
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
        let role = Attribute::new(ROLE_NAME, None, vec![AttributeValue::new(ROLE)]);
        let response = idp.respond_sso(
            &sp_descriptor,
            &received,
            Subject::new(NameId::new(NAME_ID, None), Vec::new()),
            RespondSso::post().attributes(Attributes::new(vec![role])),
        )?;
        let fields = response.post_form()?.fields().to_vec();
        let encoded = fields
            .iter()
            .find(|field| field.name() == "SAMLResponse")
            .map(FormField::value)
            .ok_or("missing SAMLResponse")?;
        let xml = String::from_utf8(base64_decode(encoded)?)?;
        if xml.matches('\n').count() != 2 || xml.contains('\r') {
            return Err("expected the two signed line feeds and no carriage return".into());
        }
        if xml.matches(NAME_ID).count() != 1 || xml.matches(ROLE_NAME).count() != 1 {
            return Err("expected one signed NameID and one signed attribute Name".into());
        }

        Ok(Self {
            sp,
            idp_descriptor,
            pending: started.pending,
            fields,
            xml,
        })
    }

    fn finish(&self, xml: &str) -> Result<SsoSession, SamlError> {
        let fields = self
            .fields
            .iter()
            .map(|field| match field.name() {
                "SAMLResponse" => FormField::new("SAMLResponse", base64_encode(xml.as_bytes())),
                _ => field.clone(),
            })
            .collect();
        self.sp.finish_sso(
            &self.idp_descriptor,
            &self.pending,
            BrowserInput::<SsoResponse>::post(fields),
            validation(),
        )
    }

    fn respelled(&self, signed: &str, respelling: &str) -> Result<SsoSession, SamlError> {
        self.finish(&self.xml.replace(signed, respelling))
    }

    fn resigned(&self, signed: &str, respelling: &str) -> TestResult<String> {
        let start = self.xml.find("<ds:Signature").ok_or("missing signature")?;
        let end = self
            .xml
            .find("</ds:Signature>")
            .ok_or("unterminated signature")?
            + "</ds:Signature>".len();
        let unsigned = format!("{}{}", &self.xml[..start], &self.xml[end..]);
        let key = load_private_key(PRIVKEY, None)?;
        Ok(construct_saml_signature(
            &unsigned.replace(signed, respelling),
            false,
            &key,
            CERT,
            RSA_SHA256,
            &[],
            None,
        )?)
    }
}

fn respell_once(xml: &str, signed: &str, respelling: &str) -> TestResult<String> {
    if xml.matches(signed).count() != 1 {
        return Err(format!("expected {signed:?} once in the signed XML").into());
    }
    Ok(xml.replace(signed, respelling))
}

fn role_values(session: &SsoSession) -> TestResult<Vec<&str>> {
    Ok(session
        .attributes()
        .get(ROLE_NAME)
        .ok_or("missing role attribute")?
        .values()
        .iter()
        .map(AttributeValue::as_str)
        .collect())
}

#[test]
fn signed_text_line_endings_reach_the_model_as_line_feeds() -> TestResult {
    let exchange = SignedExchange::new()?;

    for line_ending in ["\n", "\r\n", "\r"] {
        let session = exchange.respelled("\n", line_ending)?;

        assert_eq!(session.name_id().value(), NAME_ID, "{line_ending:?}");
        assert_eq!(role_values(&session)?, [ROLE], "{line_ending:?}");
    }
    Ok(())
}

#[test]
fn signed_line_feed_changed_to_another_value_fails_verification() -> TestResult {
    let exchange = SignedExchange::new()?;

    for line_ending in ["&#xD;", "&#xD;\n", "\r\r", "\n\n", ""] {
        let result = exchange.respelled("\n", line_ending);

        assert!(
            matches!(result, Err(SamlError::SignatureVerification { .. })),
            "{line_ending:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn signed_carriage_return_reference_reaches_the_model_as_a_carriage_return() -> TestResult {
    let exchange = SignedExchange::new()?;

    for (line_ending, value) in [("&#xD;", "\r"), ("&#xD;\r\n", "\r\n"), ("&#xD;\r", "\r\n")] {
        let session = exchange.finish(&exchange.resigned("\n", line_ending)?)?;

        assert_eq!(
            session.name_id().value(),
            NAME_ID.replace('\n', value),
            "{line_ending:?}"
        );
        assert_eq!(
            role_values(&session)?,
            [ROLE.replace('\n', value)],
            "{line_ending:?}"
        );
    }
    Ok(())
}

#[test]
fn signed_attribute_value_whitespace_reaches_the_model_as_a_space() -> TestResult {
    let exchange = SignedExchange::new()?;

    for whitespace in ["\t", "\n", "\r", "\r\n"] {
        let session = exchange.respelled(ROLE_NAME, &ROLE_NAME.replace(' ', whitespace))?;

        assert_eq!(role_values(&session)?, [ROLE], "{whitespace:?}");
    }
    Ok(())
}

#[test]
fn signed_attribute_whitespace_reference_respelled_as_a_literal_fails_verification() -> TestResult {
    let exchange = SignedExchange::new()?;

    for (reference, literal) in [("&#x9;", "\t"), ("&#xA;", "\n"), ("&#xD;", "\r")] {
        let name = ROLE_NAME.replace(' ', reference);
        let signed = exchange.resigned(ROLE_NAME, &name)?;
        let session = exchange.finish(&signed)?;
        assert!(
            session
                .attributes()
                .get(&ROLE_NAME.replace(' ', literal))
                .is_some(),
            "{reference:?}"
        );

        let result = exchange.finish(&respell_once(
            &signed,
            &name,
            &ROLE_NAME.replace(' ', literal),
        )?);

        assert!(
            matches!(result, Err(SamlError::SignatureVerification { .. })),
            "{reference:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn signed_cdata_line_endings_reach_the_model_as_line_feeds() -> TestResult {
    let exchange = SignedExchange::new()?;

    for line_ending in ["\r\n", "\r"] {
        let cdata = format!("<![CDATA[{}]]>", NAME_ID.replace('\n', line_ending));
        let session = exchange.respelled(NAME_ID, &cdata)?;

        assert_eq!(session.name_id().value(), NAME_ID, "{line_ending:?}");
    }
    Ok(())
}

#[test]
fn signed_carriage_return_reference_respelled_in_cdata_fails_verification() -> TestResult {
    let exchange = SignedExchange::new()?;

    for (reference, value) in [("&#xD;", "\r"), ("&#xD;\n", "\r\n")] {
        let name_id = NAME_ID.replace('\n', reference);
        let signed = exchange.resigned(NAME_ID, &name_id)?;
        let session = exchange.finish(&signed)?;
        assert_eq!(
            session.name_id().value(),
            NAME_ID.replace('\n', value),
            "{reference:?}"
        );

        let cdata = format!("<![CDATA[{value}]]>");
        let result = exchange.finish(&respell_once(
            &signed,
            &name_id,
            &NAME_ID.replace('\n', &cdata),
        )?);

        assert!(
            matches!(result, Err(SamlError::SignatureVerification { .. })),
            "{reference:?}: {result:?}"
        );
    }
    Ok(())
}
