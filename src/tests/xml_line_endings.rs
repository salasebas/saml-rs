#![cfg(crypto)]

use super::common;
use super::post_validation::post_validation;

use common::signing_credentials;

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, Attribute, AttributeValue, Attributes,
    AudienceValidationPolicy, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, Inbound, MetadataTrustPolicy, NameId, NameIdFormat, PendingAuthnRequest,
    ReplayPolicy, RespondSso, SamlError, SamlValidationContext, ServiceProvider, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoAssertion, SsoEndpoint, SsoSession, StartSso,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const NAME_ID: &str = "alice\nx";
const ROLE: &str = "user\nadmin";
const ROLE_LABEL: &str = "User role";

const PRIVKEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

struct SignedExchange {
    sp: saml_rs::ServiceProvider,
    idp_descriptor: IdpDescriptor,
    pending: PendingAuthnRequest,
    fields: Vec<FormField>,
    xml: String,
}

impl SignedExchange {
    fn new() -> TestResult<Self> {
        let role =
            Attribute::new("role", vec![AttributeValue::new(ROLE)]).with_friendly_name(ROLE_LABEL);
        let exchange = Self::issue(NAME_ID, role)?;
        let xml = &exchange.xml;
        if xml.matches('\n').count() != 2 || xml.contains('\r') {
            return Err("expected the two signed line feeds and no carriage return".into());
        }
        if xml.matches(NAME_ID).count() != 1 || xml.matches(ROLE_LABEL).count() != 1 {
            return Err("expected one signed NameID and one signed FriendlyName".into());
        }
        Ok(exchange)
    }

    fn issue(name_id: &str, attribute: Attribute) -> TestResult<Self> {
        let sp = ServiceProvider::new(
            SpConfig::builder(
                EntityId::try_new(SP_ENTITY_ID)?,
                AcsEndpoint::post(SP_ACS)?.with_default(),
            )
            .credentials(signing_credentials())
            .name_id_format(NameIdFormat::Unspecified)
            .validation(SpValidationPolicy {
                assertion_signatures: AssertionSignaturePolicy::RequireSigned,
                audience: AudienceValidationPolicy::RequireRestriction,
                ..SpValidationPolicy::default()
            })
            .build()?,
        );
        let idp = IdentityProvider::new(
            IdpConfig::builder(
                EntityId::try_new(IDP_ENTITY_ID)?,
                SsoEndpoint::post(IDP_SSO_POST)?,
            )
            .credentials(signing_credentials())
            .validation(IdpValidationPolicy::default())
            .build()?,
        );
        let sp_descriptor = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let idp_descriptor = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;

        let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
        let received = idp.receive_sso(
            &sp_descriptor,
            Inbound::post(started.outbound.post_form()?.fields().to_vec()),
            validation(),
        )?;
        let response = idp.respond_sso(
            &sp_descriptor,
            &received,
            SsoAssertion::new(NameId::new(name_id), SystemTime::now())
                .attributes(Attributes::new(vec![attribute])),
            RespondSso::post(),
        )?;
        let fields = response.post_form()?.fields().to_vec();
        let encoded = fields
            .iter()
            .find(|field| field.name() == "SAMLResponse")
            .map(FormField::value)
            .ok_or("missing SAMLResponse")?;
        let xml = String::from_utf8(STANDARD.decode(encoded)?)?;
        let xml = super::response_signature::without_response_signature(&xml)?;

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
                "SAMLResponse" => FormField::new("SAMLResponse", STANDARD.encode(xml.as_bytes())),
                _ => field.clone(),
            })
            .collect();
        self.sp.finish_sso(
            &self.idp_descriptor,
            &self.pending,
            Inbound::post(fields),
            post_validation(&mut Default::default()),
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
        let key = read_private_key(PRIVKEY, None)?;
        Ok(sign_saml_xml(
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

fn role_values(session: &SsoSession) -> TestResult<&[AttributeValue]> {
    Ok(session
        .attributes()
        .by_name("role")
        .next()
        .ok_or("missing role attribute")?
        .values())
}

#[test]
fn signed_text_line_endings_reach_the_model_as_line_feeds() -> TestResult {
    let exchange = SignedExchange::new()?;

    for line_ending in ["\n", "\r\n", "\r"] {
        let session = exchange.respelled("\n", line_ending)?;

        assert_eq!(
            session.name_id().ok_or("missing NameID")?.value(),
            NAME_ID,
            "{line_ending:?}"
        );
        assert_eq!(
            role_values(&session)?,
            [AttributeValue::new(ROLE)],
            "{line_ending:?}"
        );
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
            session.name_id().ok_or("missing NameID")?.value(),
            NAME_ID.replace('\n', value),
            "{line_ending:?}"
        );
        assert_eq!(
            role_values(&session)?,
            [AttributeValue::new(ROLE.replace('\n', value))],
            "{line_ending:?}"
        );
    }
    Ok(())
}

#[test]
fn signed_attribute_value_whitespace_reaches_the_model_as_a_space() -> TestResult {
    let exchange = SignedExchange::new()?;

    for whitespace in ["\t", "\n", "\r", "\r\n"] {
        let session = exchange.respelled(ROLE_LABEL, &ROLE_LABEL.replace(' ', whitespace))?;

        let role = session
            .attributes()
            .by_name("role")
            .next()
            .ok_or("missing role attribute")?;
        assert_eq!(role.friendly_name(), Some(ROLE_LABEL), "{whitespace:?}");
    }
    Ok(())
}

#[test]
fn signed_attribute_whitespace_reference_respelled_as_a_literal_fails_verification() -> TestResult {
    let exchange = SignedExchange::new()?;

    for (reference, literal) in [("&#x9;", "\t"), ("&#xA;", "\n"), ("&#xD;", "\r")] {
        let label = ROLE_LABEL.replace(' ', reference);
        let signed = exchange.resigned(ROLE_LABEL, &label)?;
        let session = exchange.finish(&signed)?;
        let role = session
            .attributes()
            .by_name("role")
            .next()
            .ok_or("missing role attribute")?;
        assert_eq!(
            role.friendly_name(),
            Some(ROLE_LABEL.replace(' ', literal).as_str()),
            "{reference:?}"
        );

        let result = exchange.finish(&respell_once(
            &signed,
            &label,
            &ROLE_LABEL.replace(' ', literal),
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

        assert_eq!(
            session.name_id().ok_or("missing NameID")?.value(),
            NAME_ID,
            "{line_ending:?}"
        );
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
            session.name_id().ok_or("missing NameID")?.value(),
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

fn attribute_names(session: &SsoSession) -> Vec<&str> {
    session.attributes().iter().map(Attribute::name).collect()
}

#[test]
fn a_signed_whitespace_reference_in_an_attribute_name_is_not_read_as_a_space() -> TestResult {
    for (reference, character) in [
        ("&#9;", "\t"),
        ("&#10;", "\n"),
        ("&#13;", "\r"),
        ("&#13;&#10;", "\r\n"),
    ] {
        let name = format!("role{character}admin");
        let exchange = SignedExchange::issue(
            "alice",
            Attribute::new(&name, vec![AttributeValue::new("1")]),
        )?;
        let signed = format!("role{reference}admin");

        assert_eq!(
            attribute_names(&exchange.finish(&exchange.xml)?),
            [name.as_str()],
            "{reference}"
        );
        let respelled = exchange.finish(&respell_once(&exchange.xml, &signed, &name)?);
        assert!(
            matches!(respelled, Err(SamlError::SignatureVerification { .. })),
            "{reference}: {:?}",
            respelled.as_ref().map(attribute_names)
        );
    }
    Ok(())
}
