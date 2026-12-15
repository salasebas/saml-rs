#![cfg(crypto)]

use super::common::signing_credentials;
use super::post_validation::post_validation;

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::crypto::keys::read_private_key;
use saml_rs::error::ReferenceResolutionReason;
use saml_rs::{
    AcsEndpoint, EntityId, FormField, IdentityProvider, IdpConfig, IdpDescriptor,
    IdpValidationPolicy, Inbound, MetadataTrustPolicy, NameId, NameIdFormat, PendingAuthnRequest,
    ReplayPolicy, RespondSso, SamlError, SamlValidationContext, ServiceProvider, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoAssertion, SsoEndpoint, SsoSession, StartSso,
    XmlSignatureProfile,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS_POST: &str = "https://sp.example.com/acs/post";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const OTHER_KEY: &str =
    include_str!("../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const EXC_C14N_WITH_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

const PROFILES: [XmlSignatureProfile; 3] = [
    XmlSignatureProfile::AllowWeakAlgorithms,
    XmlSignatureProfile::ExcludeWeakAlgorithms,
    XmlSignatureProfile::StrictRsaSha2,
];

struct Exchange {
    sp: ServiceProvider,
    idp: IdentityProvider,
    sp_descriptor: SpDescriptor,
    idp_descriptor: IdpDescriptor,
    pending: PendingAuthnRequest,
    request_fields: Vec<FormField>,
    fields: Vec<FormField>,
    unsigned_response: String,
}

impl Exchange {
    fn new(profile: XmlSignatureProfile) -> Result<Self, Box<dyn std::error::Error>> {
        let validation = SpValidationPolicy {
            xml_signatures: profile,
            ..SpValidationPolicy::default()
        };
        let sp = ServiceProvider::new(
            SpConfig::builder(
                EntityId::try_new(SP_ENTITY_ID)?,
                AcsEndpoint::post(SP_ACS_POST)?.with_default(),
            )
            .credentials(signing_credentials())
            .name_id_format(NameIdFormat::Unspecified)
            .validation(validation)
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
        let request_fields = started.outbound.post_form()?.fields().to_vec();
        let received = idp.receive_sso(
            &sp_descriptor,
            Inbound::post(request_fields.clone()),
            post_validation(&mut Default::default()),
        )?;
        let response = idp.respond_sso(
            &sp_descriptor,
            &received,
            SsoAssertion::new(NameId::new("alice@example.com"), SystemTime::now()),
            RespondSso::post(),
        )?;
        let fields = response.post_form()?.fields().to_vec();
        let unsigned_response = strip_signatures(&response_xml(&fields)?)?;
        Ok(Self {
            sp,
            idp,
            sp_descriptor,
            idp_descriptor,
            pending: started.pending,
            request_fields,
            fields,
            unsigned_response,
        })
    }

    fn finish(&self, xml: &str) -> Result<SsoSession, SamlError> {
        self.sp.finish_sso(
            &self.idp_descriptor,
            &self.pending,
            Inbound::post(with_message(&self.fields, "SAMLResponse", xml)),
            post_validation(&mut Default::default()),
        )
    }

    fn element_id(&self, element: &str) -> Result<String, Box<dyn std::error::Error>> {
        let start = self
            .unsigned_response
            .find(element)
            .ok_or("missing element")?;
        let id = &self.unsigned_response[start..];
        let id = &id[id.find(" ID=\"").ok_or("missing ID")? + " ID=\"".len()..];
        Ok(id[..id.find('"').ok_or("unterminated ID")?].to_string())
    }

    fn assertion_id(&self) -> Result<String, Box<dyn std::error::Error>> {
        self.element_id("<saml:Assertion")
    }

    fn response_id(&self) -> Result<String, Box<dyn std::error::Error>> {
        self.element_id("<samlp:Response")
    }

    fn with_signature_in(
        &self,
        element: &str,
        signature: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        after_issuer_of(&self.unsigned_response, element, signature)
    }
}

fn after_issuer_of(
    xml: &str,
    element: &str,
    inserted: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find(element).ok_or("missing element")?;
    let issuer_end = xml[start..]
        .find("</saml:Issuer>")
        .ok_or("missing Issuer")?
        + start
        + "</saml:Issuer>".len();
    let mut altered = xml.to_string();
    altered.insert_str(issuer_end, inserted);
    Ok(altered)
}

fn with_message(fields: &[FormField], name: &str, xml: &str) -> Vec<FormField> {
    fields
        .iter()
        .map(|field| {
            if field.name() == name {
                FormField::new(name, STANDARD.encode(xml.as_bytes()))
            } else {
                field.clone()
            }
        })
        .collect()
}

fn message_xml(fields: &[FormField], name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let encoded = fields
        .iter()
        .find(|field| field.name() == name)
        .map(FormField::value)
        .ok_or("missing message field")?;
    Ok(String::from_utf8(STANDARD.decode(encoded)?)?)
}

fn response_xml(fields: &[FormField]) -> Result<String, Box<dyn std::error::Error>> {
    message_xml(fields, "SAMLResponse")
}

fn strip_signatures(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut rest = xml;
    let mut stripped = String::new();
    while let Some(start) = rest.find("<ds:Signature") {
        stripped.push_str(&rest[..start]);
        let after = &rest[start..];
        let end = after
            .find("</ds:Signature>")
            .ok_or("unterminated XML signature")?;
        rest = &after[end + "</ds:Signature>".len()..];
    }
    stripped.push_str(rest);
    Ok(stripped)
}

fn transform(algorithm: &str) -> String {
    format!(r#"<ds:Transform Algorithm="{algorithm}"/>"#)
}

fn saml_transforms() -> String {
    format!("{}{}", transform(ENVELOPED), transform(EXC_C14N))
}

fn reference(uri: &str, transforms: &str) -> String {
    format!(
        r#"<ds:Reference URI="{uri}"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm="{SHA256}"/><ds:DigestValue></ds:DigestValue></ds:Reference>"#
    )
}

fn signature_with(canonicalization: &str, references: &str, extra: &str) -> String {
    format!(
        r#"<ds:Signature xmlns:ds="{DSIG}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{canonicalization}"/><ds:SignatureMethod Algorithm="{RSA_SHA256}"/>{references}</ds:SignedInfo><ds:SignatureValue></ds:SignatureValue>{extra}</ds:Signature>"#
    )
}

fn signature(uri: &str, transforms: &str) -> String {
    signature_with(EXC_C14N, &reference(uri, transforms), "")
}

fn sign_with(template: &str, key: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut keys = bergshamra::KeysManager::new();
    keys.add_key(read_private_key(key, None)?);
    Ok(bergshamra::sign(
        &bergshamra::DsigContext::new(keys).with_insecure(true),
        template,
    )?)
}

fn sign(template: &str) -> Result<String, Box<dyn std::error::Error>> {
    sign_with(template, KEY)
}

type Refusal = fn(&SamlError) -> bool;

fn algorithm_unsupported(error: &SamlError) -> bool {
    matches!(error, SamlError::AlgorithmUnsupported)
}

fn reference_mismatch(error: &SamlError) -> bool {
    matches!(error, SamlError::SignedReferenceMismatch)
}

fn unsupported_reference_uri(error: &SamlError) -> bool {
    matches!(
        error,
        SamlError::ReferenceResolution {
            reason: ReferenceResolutionReason::UnsupportedReferenceUri
        }
    )
}

#[derive(Default)]
struct Unrefused(Vec<String>);

impl Unrefused {
    fn check(&mut self, result: Result<SsoSession, SamlError>, expected: Refusal, case: &str) {
        match result {
            Err(error) if expected(&error) => {}
            Err(error) => self.0.push(format!("{case}: {error:?}")),
            Ok(session) => self.0.push(format!(
                "{case}: accepted with NameID {:?}",
                session.name_id().map(NameId::value)
            )),
        }
    }

    fn into_result(self) -> Result<(), Box<dyn std::error::Error>> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(self.0.join("\n").into())
        }
    }
}

fn duplicate_first(xml: &str, element: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml
        .find(&format!("<ds:{element}"))
        .ok_or("missing element")?;
    let tag_end = xml[start..].find('>').ok_or("unterminated tag")? + start;
    let end = if xml[..tag_end].ends_with('/') {
        tag_end + 1
    } else {
        let close = format!("</ds:{element}>");
        xml[start..].find(&close).ok_or("unterminated element")? + start + close.len()
    };
    let mut duplicated = xml.to_string();
    duplicated.insert_str(end, &xml[start..end]);
    Ok(duplicated)
}

#[test]
fn a_signature_that_filters_out_the_name_id_does_not_authenticate_the_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut unrefused = Unrefused::default();
    let filter = format!(
        r#"<ds:Transform Algorithm="{XPATH}"><ds:XPath xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">not(ancestor-or-self::saml:NameID)</ds:XPath></ds:Transform>"#
    );
    let transforms = format!("{}{filter}{}", transform(ENVELOPED), transform(EXC_C14N));
    for profile in PROFILES {
        let exchange = Exchange::new(profile)?;
        let signed = sign(&exchange.with_signature_in(
            "<saml:Assertion",
            &signature(&format!("#{}", exchange.assertion_id()?), &transforms),
        )?)?;
        let altered = signed.replacen(
            ">alice@example.com</saml:NameID>",
            ">mallory@example.com</saml:NameID>",
            1,
        );
        assert_ne!(signed, altered);
        unrefused.check(
            exchange.finish(&altered),
            algorithm_unsupported,
            &format!("{profile:?}"),
        );
    }
    unrefused.into_result()
}

#[test]
fn transforms_are_refused_before_the_signature_is_verified(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut unrefused = Unrefused::default();
    let stylesheet = format!(
        r#"<ds:Transform Algorithm="{XSLT}"><xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"><xsl:template match="/"><xsl:apply-templates/></xsl:template></xsl:stylesheet></ds:Transform>"#
    );
    for profile in PROFILES {
        let exchange = Exchange::new(profile)?;
        let untrusted = sign_with(
            &exchange.with_signature_in(
                "<saml:Assertion",
                &signature(
                    &format!("#{}", exchange.assertion_id()?),
                    &saml_transforms(),
                ),
            )?,
            OTHER_KEY,
        )?;
        let forged = untrusted.replacen(
            &transform(EXC_C14N),
            &format!("{stylesheet}{}", transform(EXC_C14N)),
            1,
        );
        unrefused.check(
            exchange.finish(&forged),
            algorithm_unsupported,
            &format!("{profile:?}"),
        );
    }
    unrefused.into_result()
}

#[test]
fn a_verified_signature_authenticates_only_the_element_that_holds_it(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut unrefused = Unrefused::default();
    let exchange = Exchange::new(XmlSignatureProfile::ExcludeWeakAlgorithms)?;
    let assertion = format!("#{}", exchange.assertion_id()?);
    let response = format!("#{}", exchange.response_id()?);
    let both = format!(
        "{}{}",
        reference(&response, &saml_transforms()),
        reference(&assertion, &saml_transforms())
    );
    let cases: [(&str, &str, String, Refusal); 4] = [
        (
            "whole-document URI",
            "<samlp:Response",
            signature("", &saml_transforms()),
            unsupported_reference_uri,
        ),
        (
            "two references",
            "<samlp:Response",
            signature_with(EXC_C14N, &both, ""),
            reference_mismatch,
        ),
        (
            "Response signature over the assertion",
            "<samlp:Response",
            signature(&assertion, &saml_transforms()),
            reference_mismatch,
        ),
        (
            "assertion signature over the Response",
            "<saml:Assertion",
            signature(&response, &saml_transforms()),
            reference_mismatch,
        ),
    ];
    for (case, holder, template, expected) in cases {
        let signed = sign(&exchange.with_signature_in(holder, &template)?)?;
        unrefused.check(exchange.finish(&signed), expected, case);
    }
    unrefused.into_result()
}

#[test]
fn a_signature_with_a_repeated_child_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut unrefused = Unrefused::default();
    let exchange = Exchange::new(XmlSignatureProfile::ExcludeWeakAlgorithms)?;
    let template = exchange.with_signature_in(
        "<saml:Assertion",
        &signature_with(
            EXC_C14N,
            &reference(
                &format!("#{}", exchange.assertion_id()?),
                &saml_transforms(),
            ),
            "<ds:KeyInfo><ds:KeyName>idp</ds:KeyName></ds:KeyInfo>",
        ),
    )?;
    for (element, signed) in [("DigestValue", false), ("SignedInfo", true)] {
        let xml = if signed {
            duplicate_first(&sign(&template)?, element)?
        } else {
            sign(&duplicate_first(&template, element)?)?
        };
        unrefused.check(exchange.finish(&xml), reference_mismatch, element);
    }
    unrefused.into_result()
}

#[test]
fn a_reference_takes_at_most_one_canonicalization_transform(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut unrefused = Unrefused::default();
    let exchange = Exchange::new(XmlSignatureProfile::ExcludeWeakAlgorithms)?;
    let assertion = format!("#{}", exchange.assertion_id()?);
    let transforms = format!(
        "{}{}{}",
        transform(ENVELOPED),
        transform(EXC_C14N),
        transform(EXC_C14N)
    );
    let signed =
        sign(&exchange.with_signature_in("<saml:Assertion", &signature(&assertion, &transforms))?)?;
    unrefused.check(
        exchange.finish(&signed),
        reference_mismatch,
        "two canonicalization transforms",
    );
    unrefused.into_result()
}

#[test]
fn signatures_in_the_saml_profile_shape_are_accepted() -> Result<(), Box<dyn std::error::Error>> {
    for profile in PROFILES {
        let exchange = Exchange::new(profile)?;
        assert_eq!(
            exchange
                .finish(&response_xml(&exchange.fields)?)?
                .name_id()
                .map(NameId::value),
            Some("alice@example.com"),
            "{profile:?}: the identity provider's own response"
        );
        let assertion = format!("#{}", exchange.assertion_id()?);
        let mut forms = vec![
            ("enveloped-signature only", EXC_C14N, transform(ENVELOPED)),
            (
                "exclusive canonicalization with comments",
                EXC_C14N_WITH_COMMENTS,
                format!(
                    "{}{}",
                    transform(ENVELOPED),
                    transform(EXC_C14N_WITH_COMMENTS)
                ),
            ),
        ];
        if profile != XmlSignatureProfile::StrictRsaSha2 {
            forms.push((
                "Canonical XML 1.0",
                C14N,
                format!("{}{}", transform(ENVELOPED), transform(C14N)),
            ));
        }
        for (form, canonicalization, transforms) in forms {
            let signed = sign(&exchange.with_signature_in(
                "<saml:Assertion",
                &signature_with(canonicalization, &reference(&assertion, &transforms), ""),
            )?)?;
            let session = exchange
                .finish(&signed)
                .map_err(|error| format!("{profile:?}, {form}: {error:?}"))?;
            assert_eq!(
                session.name_id().map(NameId::value),
                Some("alice@example.com"),
                "{profile:?}, {form}"
            );
        }
    }
    Ok(())
}

#[test]
fn the_identity_provider_refuses_an_authn_request_signature_that_filters_content(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = Exchange::new(XmlSignatureProfile::ExcludeWeakAlgorithms)?;
    let request = message_xml(&exchange.request_fields, "SAMLRequest")?;
    let request_id = {
        let id = &request[request.find(" ID=\"").ok_or("missing ID")? + " ID=\"".len()..];
        id[..id.find('"').ok_or("unterminated ID")?].to_string()
    };
    let filter = format!(
        r#"<ds:Transform Algorithm="{XPATH}"><ds:XPath xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">not(ancestor-or-self::samlp:NameIDPolicy)</ds:XPath></ds:Transform>"#
    );
    let transforms = format!("{}{filter}{}", transform(ENVELOPED), transform(EXC_C14N));
    let signed = sign(&after_issuer_of(
        &request,
        "<samlp:AuthnRequest",
        &signature(&format!("#{request_id}"), &transforms),
    )?)?;
    let policy_start = signed
        .find("<samlp:NameIDPolicy")
        .ok_or("missing NameIDPolicy")?;
    let policy_end = signed[policy_start..]
        .find("/>")
        .ok_or("unterminated NameIDPolicy")?
        + policy_start
        + 2;
    let mut altered = signed.clone();
    altered.replace_range(
        policy_start..policy_end,
        r#"<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="true"/>"#,
    );
    let result = exchange.idp.receive_sso(
        &exchange.sp_descriptor,
        Inbound::post(with_message(
            &exchange.request_fields,
            "SAMLRequest",
            &altered,
        )),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache),
    );
    match result {
        Err(SamlError::AlgorithmUnsupported) => Ok(()),
        Err(error) => Err(format!("refused with {error:?}").into()),
        Ok(received) => Err(format!(
            "accepted with NameIDPolicy {:?}",
            received.message().name_id_policy()
        )
        .into()),
    }
}
