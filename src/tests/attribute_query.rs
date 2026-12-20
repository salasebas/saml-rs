#![cfg(crypto)]

use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::constants::{
    attribute_name_format::URI,
    namespace::{ASSERTION, DSIG, PROTOCOL},
};
use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
use saml_rs::{
    AttributeAuthority, AttributeQuery, EntityId, NameId, ResourceLimit, SamlError, SoapChannel,
};
use saml_rs::{MetadataTrustPolicy, SoapResponse};
use std::time::SystemTime;

const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const NOW: SystemTime = SystemTime::UNIX_EPOCH;

fn role(usage: &str, cert: &str, count: usize, path: &str) -> String {
    let cert = cert
        .lines()
        .filter(|s| !s.starts_with('-'))
        .collect::<String>();
    let certificates = format!("<X509Certificate>{cert}</X509Certificate>").repeat(count);
    format!(
        r#"<AttributeAuthorityDescriptor protocolSupportEnumeration="{PROTOCOL}">
<KeyDescriptor {usage}><KeyInfo xmlns="{DSIG}"><X509Data>{certificates}</X509Data></KeyInfo></KeyDescriptor>
<AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://aa.example/{path}"/>
</AttributeAuthorityDescriptor>"#
    )
}

fn authority(roles: &str) -> Result<AttributeAuthority, SamlError> {
    let metadata = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://aa.example">{roles}</EntityDescriptor>"#
    );
    AttributeAuthority::from_metadata_xml(
        EntityId::try_new("https://aa.example")?,
        &metadata,
        MetadataTrustPolicy::Unverified,
    )
}

fn request_id(request: &saml_rs::SoapRequest) -> Result<String, Box<dyn std::error::Error>> {
    let doc = roxmltree::Document::parse(request.envelope())?;
    Ok(doc
        .descendants()
        .find(|n| n.has_tag_name((PROTOCOL, "AttributeQuery")))
        .and_then(|n| n.attribute("ID"))
        .ok_or("missing ID")?
        .to_owned())
}

fn signed_exchange(
    roles: &str,
    sign_assertion: bool,
    sign_response: bool,
    corrupt_assertion: bool,
) -> Result<(AttributeQuery, String), Box<dyn std::error::Error>> {
    let query = authority(roles)?.query(
        EntityId::try_new("https://sp.example")?,
        NameId::new("alice"),
        "urn:mail",
        NOW,
    )?;
    let id = request_id(query.request())?;
    let mut xml = format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns="{ASSERTION}" ID="_r" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" InResponseTo="{id}">
<Issuer>https://aa.example</Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
<Assertion ID="_a" Version="2.0" IssueInstant="1970-01-01T00:00:00Z">
<Issuer>https://aa.example</Issuer><Subject><NameID>alice</NameID></Subject>
<Conditions><AudienceRestriction><Audience>https://sp.example</Audience></AudienceRestriction></Conditions>
<AttributeStatement><Attribute Name="urn:mail" NameFormat="{URI}"><AttributeValue>a@example.org</AttributeValue></Attribute></AttributeStatement>
</Assertion></p:Response>"#
    );
    let key = read_private_key(KEY, None)?;
    if sign_assertion {
        xml = sign_saml_xml(&xml, false, &key, CERT, RSA_SHA256, &[], None)?;
    }
    if corrupt_assertion {
        xml = xml.replace("a@example.org", "wrong@example.org");
    }
    if sign_response {
        xml = sign_saml_xml(&xml, true, &key, CERT, RSA_SHA256, &[], None)?;
    }
    Ok((query, SoapResponse::try_new(&xml)?.envelope().to_owned()))
}

#[test]
fn verifies_each_signature_with_the_authority_signing_key() -> Result<(), Box<dyn std::error::Error>>
{
    let channel = SoapChannel::mutually_authenticated_confidential();
    let signing = role("", CERT, 1, "query");
    for (assertion, response) in [(true, false), (false, true), (true, true)] {
        let (query, xml) = signed_exchange(&signing, assertion, response, false)?;
        let mail = query.finish(&xml, channel, NOW)?.ok_or("missing mail")?;
        assert_eq!(mail.text_values()?, ["a@example.org"]);
    }
    let (query, xml) = signed_exchange(
        &role(r#"use="signing""#, CERT, 1, "query"),
        true,
        true,
        true,
    )?;
    assert!(matches!(
        query.finish(&xml, channel, NOW),
        Err(SamlError::SignatureVerification { .. })
    ));
    let (query, xml) = signed_exchange(&signing, true, true, false)?;
    let tampered = xml.replacen("00:00:00Z", "00:00:01Z", 1);
    assert!(matches!(
        query.finish(&tampered, channel, NOW),
        Err(SamlError::SignatureVerification { .. })
    ));
    let (query, xml) = signed_exchange(&signing, false, true, false)?;
    assert!(matches!(
        query.finish(&xml, SoapChannel::unattested(), NOW),
        Err(SamlError::SoapChannelProtection)
    ));
    let (query, xml) = signed_exchange(
        &role(r#"use="encryption""#, CERT, 1, "query"),
        false,
        true,
        false,
    )?;
    assert!(matches!(
        query.finish(&xml, channel, NOW),
        Err(SamlError::NoTrustedCertificate)
    ));
    Ok(())
}

#[test]
fn trusts_only_the_role_that_supplied_the_endpoint() -> Result<(), Box<dyn std::error::Error>> {
    let other = include_str!("../../tests/fixtures/key/idp/cert.cer");
    let roles = role("", other, 1, "first") + &role("", CERT, 1, "second");
    let (query, xml) = signed_exchange(&roles, false, true, false)?;
    assert_eq!(
        query.request().endpoint().as_str(),
        "https://aa.example/first"
    );
    assert!(matches!(
        query.finish(
            &xml,
            SoapChannel::mutually_authenticated_confidential(),
            NOW
        ),
        Err(SamlError::SignatureVerification { .. })
    ));
    Ok(())
}

#[test]
fn enforces_chain_limits_only_for_signed_replies() -> Result<(), Box<dyn std::error::Error>> {
    let roles = role("", CERT, 9, "query");
    let channel = SoapChannel::mutually_authenticated_confidential();
    let (query, xml) = signed_exchange(&roles, false, false, false)?;
    assert!(query.finish(&xml, channel, NOW)?.is_some());
    let (query, xml) = signed_exchange(&roles, false, true, false)?;
    assert!(matches!(
        query.finish(&xml, channel, NOW),
        Err(SamlError::LimitExceeded {
            limit: ResourceLimit::X509DataCertificates,
            maximum: 8
        })
    ));
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn applies_the_requesters_signature_profile() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::signature_algorithm::RSA_SHA1;
    use saml_rs::{ServiceProvider, SpValidationPolicy, XmlSignatureProfile};
    let aa = authority(&role("", CERT, 1, "query"))?;
    let key = read_private_key(KEY, None)?;
    let reply =
        |request: &saml_rs::SoapRequest| -> Result<SoapResponse, Box<dyn std::error::Error>> {
            let xml = empty_success(request)?;
            Ok(SoapResponse::try_new(&sign_saml_xml(
                &xml,
                true,
                &key,
                CERT,
                RSA_SHA1,
                &[],
                None,
            )?)?)
        };
    let channel = SoapChannel::mutually_authenticated_confidential();
    let direct = aa.query(
        EntityId::try_new("https://sp.example")?,
        NameId::new("alice"),
        "urn:mail",
        NOW,
    )?;
    let xml = reply(direct.request())?;
    assert!(direct.finish(xml.envelope(), channel, NOW)?.is_none());
    for strict in [false, true] {
        let mut validation = SpValidationPolicy::default();
        if strict {
            validation.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
        }
        let sp = ServiceProvider::builder("https://sp.example")
            .acs_post("https://sp.example/acs")
            .validation(validation)
            .build()?;
        let query = sp
            .attribute_authority(&aa)
            .query(NameId::new("alice"), "urn:mail")?;
        let xml = reply(query.request())?;
        let typed = sp
            .attribute_authority(&aa)
            .query(NameId::new("alice"), "urn:mail")?;
        let typed_reply = reply(typed.request())?;
        let outcome = typed.finish_with_fault(typed_reply.envelope(), channel);
        let many = sp
            .attribute_authority(&aa)
            .query_many(NameId::new("alice"), &["urn:mail", "urn:given"])?;
        let many_reply = reply(many.request())?;
        let released = many.finish_with_fault(many_reply.envelope(), channel);
        let result = query.finish(xml.envelope(), channel);
        if strict {
            assert!(matches!(released, Err(SamlError::AlgorithmUnsupported)));
            assert!(matches!(outcome, Err(SamlError::AlgorithmUnsupported)));
            assert!(matches!(result, Err(SamlError::AlgorithmUnsupported)));
        } else {
            assert!(matches!(
                outcome?,
                saml_rs::AttributeQueryOutcome::Response(None)
            ));
            assert!(
                matches!(released?, saml_rs::MultiAttributeQueryOutcome::Response(attrs) if attrs.as_slice().is_empty())
            );
            assert!(result?.is_none());
        }
    }
    Ok(())
}

fn empty_success(request: &saml_rs::SoapRequest) -> Result<String, Box<dyn std::error::Error>> {
    let id = request_id(request)?;
    Ok(format!(
        r#"<p:Response xmlns:p="{PROTOCOL}" xmlns:saml="{ASSERTION}" ID="_r" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" InResponseTo="{id}">
<saml:Issuer>https://aa.example</saml:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status></p:Response>"#
    ))
}

#[test]
fn inclusive_signature_keeps_the_soap_body_language() -> Result<(), Box<dyn std::error::Error>> {
    let aa = authority(&role("", CERT, 1, "query"))?;
    let query = aa.query(
        EntityId::try_new("https://sp.example")?,
        NameId::new("alice"),
        "urn:mail",
        NOW,
    )?;
    let reply = SoapResponse::try_new(&empty_success(query.request())?)?;
    let xml = super::artifact_sso::soap_signatures::sign_rsa(reply.envelope(), KEY)?;
    assert!(query
        .finish(
            &xml,
            SoapChannel::mutually_authenticated_confidential(),
            NOW
        )?
        .is_none());
    Ok(())
}

#[test]
fn response_signature_must_reference_the_response() -> Result<(), Box<dyn std::error::Error>> {
    use bergshamra::{DsigContext, KeysManager, VerifyResult};
    use saml_rs::crypto::keys::load_certificate;

    let (query, xml) = signed_exchange(&role("", CERT, 1, "query"), true, false, false)?;
    let doc = roxmltree::Document::parse(&xml)?;
    let signature = doc
        .descendants()
        .find(|n| n.has_tag_name((DSIG, "Signature")))
        .ok_or("missing signature")?
        .range();
    let mut moved = xml.clone();
    moved.replace_range(signature.clone(), "");
    let moved = moved.replacen("<p:Status>", &format!("{}<p:Status>", &xml[signature]), 1);

    let mut keys = KeysManager::new();
    keys.add_key(load_certificate(CERT)?);
    let context = DsigContext::new(keys)
        .with_trusted_keys_only(true)
        .with_insecure(true);
    assert!(matches!(
        bergshamra::verify(&context, &moved)?,
        VerifyResult::Valid { .. }
    ));
    assert!(matches!(
        query.finish(
            &moved,
            SoapChannel::mutually_authenticated_confidential(),
            NOW
        ),
        Err(SamlError::SignedReferenceMismatch)
    ));
    Ok(())
}
