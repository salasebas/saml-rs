#![cfg(crypto)]

mod condition_content;
mod exclusive_canonicalization;
mod in_response_to;
mod replay;
mod replay_deadlines;
mod session_evidence;
mod sibling_assertions;
mod statement;
mod subject_identifier;
mod text_only_values;
mod time_values;

use super::common;
use super::post_validation::post_validation;

use super::replay_cache;

use replay_cache::RecordingReplayCache;

use common::signing_credentials;

#[cfg(not(feature = "crypto-fips"))]
use saml_rs::{CertificatePem, PrivateKeyPem};

use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::name_id_format::PERSISTENT;
use saml_rs::constants::signature_algorithm::{RSA_SHA256, RSA_SHA384, RSA_SHA512};
use saml_rs::crypto::{keys::read_private_key, sign_octet_string, sign_saml_xml};
use saml_rs::error::SignatureVerificationReason;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, EntityId, FormField, IdentityProvider, IdpConfig,
    IdpDescriptor, IdpValidationPolicy, Inbound, MetadataTrustPolicy, NameId, NameIdFormat,
    Outbound, PendingAuthnRequest, ReplayKey, ReplayPolicy, RespondSso, SamlError,
    SamlValidationContext, ServiceProvider, SpConfig, SpDescriptor, SpValidationPolicy,
    SsoAssertion, SsoEndpoint, SsoSession, StartSso, VerifiedXmlSignatureCoverage,
    XmlSignatureProfile,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS_POST: &str = "https://sp.example.com/acs/post";
const SP_ACS_SIMPLE: &str = "https://sp.example.com/acs/simple";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const OTHER_AUDIENCE: &str = "https://other.example/metadata";
const PRIVKEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

struct Exchange {
    sp: saml_rs::ServiceProvider,
    idp_descriptor: IdpDescriptor,
    pending: Option<PendingAuthnRequest>,
    response_fields: Vec<FormField>,
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

fn principal() -> NameId {
    NameId::new("alice@example.com")
}

fn post_fields<Message>(outbound: &Outbound<Message>) -> Result<Vec<FormField>, SamlError> {
    Ok(outbound.post_form()?.fields().to_vec())
}

fn descriptors(
    sp: &saml_rs::ServiceProvider,
    idp: &saml_rs::IdentityProvider,
) -> Result<(SpDescriptor, IdpDescriptor), SamlError> {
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
    Ok((sp_descriptor, idp_descriptor))
}

fn exchange_for(
    sp_validation: SpValidationPolicy,
    unsolicited: bool,
) -> Result<Exchange, Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS_POST)?.with_default(),
        )
        .credentials(signing_credentials())
        .name_id_format(NameIdFormat::Unspecified)
        .validation(sp_validation)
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
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    if unsolicited {
        let response = idp.initiate_sso(
            &sp_descriptor,
            SsoAssertion::new(principal(), SystemTime::now()),
            RespondSso::post(),
        )?;
        return Ok(Exchange {
            sp,
            idp_descriptor,
            pending: None,
            response_fields: post_fields(&response)?,
        });
    }
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(post_fields(&started.outbound)?),
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::post(),
    )?;
    Ok(Exchange {
        sp,
        idp_descriptor,
        pending: Some(started.pending),
        response_fields: post_fields(&response)?,
    })
}

fn response_xml(fields: &[FormField]) -> Result<String, Box<dyn std::error::Error>> {
    let encoded = fields
        .iter()
        .find(|field| field.name() == "SAMLResponse")
        .map(FormField::value)
        .ok_or("missing SAMLResponse")?;
    Ok(String::from_utf8(STANDARD.decode(encoded)?)?)
}

fn fields_with_xml(
    mut fields: Vec<FormField>,
    xml: &str,
) -> Result<Vec<FormField>, Box<dyn std::error::Error>> {
    let field = fields
        .iter_mut()
        .find(|field| field.name() == "SAMLResponse")
        .ok_or("missing SAMLResponse")?;
    *field = FormField::new("SAMLResponse", STANDARD.encode(xml.as_bytes()));
    Ok(fields)
}

fn strip_embedded_signatures(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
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

fn resign_response(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(PRIVKEY, None)?;
    Ok(sign_saml_xml(
        &strip_embedded_signatures(xml)?,
        true,
        &key,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

fn insert_after_audience_restriction(
    xml: &str,
    element: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let needle = "</saml:AudienceRestriction>";
    let at = xml.find(needle).ok_or("missing audience restriction")?;
    let mut altered = xml.to_string();
    altered.insert_str(at + needle.len(), element);
    Ok(altered)
}

fn duplicate_assertion(xml: &str, new_id: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let end_tag = "</saml:Assertion>";
    let relative_end = xml[start..].find(end_tag).ok_or("unterminated assertion")?;
    let end = start + relative_end + end_tag.len();
    let mut clone = xml[start..end].to_string();
    let id_at = clone.find("ID=\"").ok_or("missing assertion ID")?;
    let value_start = id_at + "ID=\"".len();
    let value_end = clone[value_start..]
        .find('"')
        .ok_or("unterminated assertion ID")?
        + value_start;
    clone.replace_range(value_start..value_end, new_id);
    let insert_at = xml
        .rfind("</samlp:Response>")
        .ok_or("missing response end")?;
    let mut altered = xml.to_string();
    altered.insert_str(insert_at, &clone);
    Ok(altered)
}

fn replace_in_last_assertion(
    xml: &str,
    from: &str,
    to: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let assertion = xml.rfind("<saml:Assertion").ok_or("missing assertion")?;
    let at = xml[assertion..]
        .find(from)
        .ok_or("missing text in the last assertion")?
        + assertion;
    let mut altered = xml.to_string();
    altered.replace_range(at..at + from.len(), to);
    Ok(altered)
}

fn assertion_ids(xml: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut ids = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<saml:Assertion") {
        let open_end = rest[start..].find('>').ok_or("unterminated assertion")?;
        let opening = &rest[start..start + open_end];
        let id_at = opening.find("ID=\"").ok_or("missing assertion ID")?;
        let value = &opening[id_at + "ID=\"".len()..];
        let value_end = value.find('"').ok_or("unterminated assertion ID")?;
        ids.push(value[..value_end].to_string());
        rest = &rest[start + open_end..];
    }
    Ok(ids)
}

fn accept(exchange: &Exchange, xml: &str) -> Result<SsoSession, Box<dyn std::error::Error>> {
    accept_with(exchange, xml, post_validation(&mut Default::default()))
}

fn accept_with<'a>(
    exchange: &Exchange,
    xml: &str,
    validation: SamlValidationContext<'a>,
) -> Result<SsoSession, Box<dyn std::error::Error>> {
    let fields = fields_with_xml(exchange.response_fields.clone(), xml)?;
    let input = Inbound::post(fields);
    if let Some(pending) = &exchange.pending {
        return Ok(exchange
            .sp
            .finish_sso(&exchange.idp_descriptor, pending, input, validation)?);
    }
    Ok(exchange
        .sp
        .accept_unsolicited_sso(&exchange.idp_descriptor, input, validation)?)
}

fn resigned(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    resign_response(xml)
}

fn replace_element_id(
    xml: &str,
    element: &str,
    new_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find(element).ok_or("missing element")?;
    let id_at = xml[start..].find("ID=\"").ok_or("missing element ID")? + start;
    let value_start = id_at + "ID=\"".len();
    let value_end = xml[value_start..]
        .find('"')
        .ok_or("unterminated element ID")?
        + value_start;
    let mut altered = xml.to_string();
    altered.replace_range(value_start..value_end, new_id);
    Ok(altered)
}

fn set_name_id_format(
    xml: &str,
    index: usize,
    format: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut rest = xml;
    let mut offset = 0;
    for _ in 0..index {
        let start = rest.find("<saml:NameID").ok_or("missing NameID")?;
        let end = rest[start..].find('>').ok_or("unterminated NameID")? + start;
        offset += end + 1;
        rest = &xml[offset..];
    }
    let start = xml[offset..].find("<saml:NameID").ok_or("missing NameID")? + offset;
    let end = xml[start..].find('>').ok_or("unterminated NameID")? + start;
    let opening = xml[start..=end].to_string();
    let replaced = match (opening.find(" Format=\""), format) {
        (Some(format_at), Some(format)) => {
            let value_start = format_at + " Format=\"".len();
            let value_end = opening[value_start..]
                .find('"')
                .ok_or("unterminated Format")?
                + value_start;
            let mut opening = opening;
            opening.replace_range(value_start..value_end, format);
            opening
        }
        (Some(format_at), None) => {
            let value_start = format_at + " Format=\"".len();
            let value_end = opening[value_start..]
                .find('"')
                .ok_or("unterminated Format")?
                + value_start
                + 1;
            let mut opening = opening;
            opening.replace_range(format_at..value_end, "");
            opening
        }
        (None, Some(format)) => {
            opening.replace("<saml:NameID", &format!("<saml:NameID Format=\"{format}\""))
        }
        (None, None) => opening,
    };
    let mut altered = xml.to_string();
    altered.replace_range(start..=end, &replaced);
    Ok(altered)
}

fn simple_sign_fields(
    fields: &[FormField],
    xml: &str,
) -> Result<Vec<FormField>, Box<dyn std::error::Error>> {
    let sig_alg = fields
        .iter()
        .find(|field| field.name() == "SigAlg")
        .map(FormField::value)
        .ok_or("missing SigAlg")?;
    let relay_state = fields
        .iter()
        .find(|field| field.name() == "RelayState")
        .map(FormField::value);
    let octet = match relay_state {
        Some(relay_state) => {
            format!("SAMLResponse={xml}&RelayState={relay_state}&SigAlg={sig_alg}")
        }
        None => format!("SAMLResponse={xml}&SigAlg={sig_alg}"),
    };
    let key = read_private_key(PRIVKEY, None)?;
    let signature = sign_octet_string(&octet, &key, sig_alg)?;
    let mut signed = vec![
        FormField::new("SAMLResponse", STANDARD.encode(xml.as_bytes())),
        FormField::new("SigAlg", sig_alg),
        FormField::new("Signature", signature),
    ];
    if let Some(relay_state) = relay_state {
        signed.insert(1, FormField::new("RelayState", relay_state));
    }
    Ok(signed)
}

fn exchange_simple_sign(
    validation: SpValidationPolicy,
) -> Result<Exchange, Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS_POST)?,
        )
        .acs_endpoint(AcsEndpoint::simple_sign(SP_ACS_SIMPLE)?.with_default())
        .name_id_format(NameIdFormat::Unspecified)
        .credentials(signing_credentials())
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
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let response = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::simple_sign(),
    )?;
    Ok(Exchange {
        sp,
        idp_descriptor,
        pending: None,
        response_fields: post_fields(&response)?,
    })
}

fn accept_simple_sign(
    exchange: &Exchange,
    xml: &str,
) -> Result<SsoSession, Box<dyn std::error::Error>> {
    let fields = simple_sign_fields(&exchange.response_fields, xml)?;
    Ok(exchange.sp.accept_unsolicited_sso(
        &exchange.idp_descriptor,
        Inbound::simple_sign(fields),
        validation(),
    )?)
}

fn sign_first_assertion(xml: &str, algorithm: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(PRIVKEY, None)?;
    Ok(sign_saml_xml(xml, false, &key, CERT, algorithm, &[], None)?)
}

fn move_last_assertion_first(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let first = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let last = xml.rfind("<saml:Assertion").ok_or("missing assertion")?;
    if first == last {
        return Err("expected two assertions".into());
    }
    let end_tag = "</saml:Assertion>";
    let relative_end = xml[last..].find(end_tag).ok_or("unterminated assertion")?;
    let end = last + relative_end + end_tag.len();
    let assertion = xml[last..end].to_string();
    let mut moved = xml.to_string();
    moved.replace_range(last..end, "");
    let insert_at = moved.find("<saml:Assertion").ok_or("missing assertion")?;
    moved.insert_str(insert_at, &assertion);
    Ok(moved)
}

fn drop_assertion_namespace_declaration(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let open_end = xml[start..].find('>').ok_or("unterminated assertion")? + start;
    let attr = " xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"";
    let relative = xml[start..open_end]
        .find(attr)
        .ok_or("missing assertion namespace declaration")?;
    let at = start + relative;
    let mut altered = xml.to_string();
    altered.replace_range(at..at + attr.len(), "");
    Ok(altered)
}

fn expect_unrecognized(
    result: Result<SsoSession, Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    match result {
        Err(error) => match error.downcast_ref::<SamlError>() {
            Some(SamlError::UnrecognizedCondition {
                element,
                attribute: None,
            }) if element == "Condition" => Ok(()),
            _ => Err(format!("expected UnrecognizedCondition, got {error}").into()),
        },
        Ok(_) => Err("expected UnrecognizedCondition".into()),
    }
}

#[test]
fn finish_sso_rejects_an_unknown_condition() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&insert_after_audience_restriction(
        &response_xml(&exchange.response_fields)?,
        "<saml:Condition/>",
    )?)?;
    expect_unrecognized(accept(&exchange, &xml))
}

#[test]
fn accept_unsolicited_sso_rejects_an_unknown_condition() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), true)?;
    let xml = resigned(&insert_after_audience_restriction(
        &response_xml(&exchange.response_fields)?,
        "<saml:Condition/>",
    )?)?;
    expect_unrecognized(accept(&exchange, &xml))
}

#[test]
fn weak_algorithms_still_reject_an_unknown_condition() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(
        SpValidationPolicy {
            xml_signatures: XmlSignatureProfile::AllowWeakAlgorithms,
            ..SpValidationPolicy::default()
        },
        false,
    )?;
    let xml = resigned(&insert_after_audience_restriction(
        &response_xml(&exchange.response_fields)?,
        "<saml:Condition/>",
    )?)?;
    expect_unrecognized(accept(&exchange, &xml))
}

#[test]
fn finish_sso_accepts_proxy_restriction() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&insert_after_audience_restriction(
        &response_xml(&exchange.response_fields)?,
        "<saml:ProxyRestriction Count=\"0\"/>",
    )?)?;
    let session = accept(&exchange, &xml)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn accept_unsolicited_sso_accepts_proxy_restriction() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), true)?;
    let xml = resigned(&insert_after_audience_restriction(
        &response_xml(&exchange.response_fields)?,
        "<saml:ProxyRestriction Count=\"0\"/>",
    )?)?;
    let session = accept(&exchange, &xml)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn one_time_use_is_accepted_and_a_later_exchange_succeeds() -> Result<(), Box<dyn std::error::Error>>
{
    let first = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&insert_after_audience_restriction(
        &response_xml(&first.response_fields)?,
        "<saml:OneTimeUse/>",
    )?)?;
    let session = accept(&first, &xml)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    assert!(session.is_one_time_use());

    let later = exchange_for(SpValidationPolicy::default(), false)?;
    let later_session = accept(&later, &response_xml(&later.response_fields)?)?;
    assert_ne!(
        session.assertion_id().as_str(),
        later_session.assertion_id().as_str()
    );
    assert!(!later_session.is_one_time_use());
    Ok(())
}

fn audience_groups(session: &SsoSession) -> Vec<Vec<&str>> {
    session
        .audience_restrictions()
        .iter()
        .map(|restriction| {
            restriction
                .audiences()
                .iter()
                .map(EntityId::as_str)
                .collect()
        })
        .collect()
}

#[test]
fn audience_restrictions_accept_alternative_audiences_in_each_group(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;

    let both = resigned(&insert_after_audience_restriction(
        &original,
        &format!(
            "<saml:AudienceRestriction><saml:Audience>{OTHER_AUDIENCE}</saml:Audience><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>"
        ),
    )?)?;
    assert_eq!(
        audience_groups(&accept(&exchange, &both)?),
        [vec![SP_ENTITY_ID], vec![OTHER_AUDIENCE, SP_ENTITY_ID]]
    );

    let alternatives = resigned(&original.replacen(
        &format!("<saml:Audience>{SP_ENTITY_ID}</saml:Audience>"),
        &format!(
            "<saml:Audience>{SP_ENTITY_ID}</saml:Audience><saml:Audience>{OTHER_AUDIENCE}</saml:Audience>"
        ),
        1,
    ))?;
    assert_eq!(
        audience_groups(&accept(&exchange, &alternatives)?),
        [[SP_ENTITY_ID, OTHER_AUDIENCE]]
    );

    Ok(())
}

#[test]
fn each_sso_entry_point_rejects_one_unsatisfied_audience_restriction(
) -> Result<(), Box<dyn std::error::Error>> {
    for unsolicited in [false, true] {
        let exchange = exchange_for(SpValidationPolicy::default(), unsolicited)?;
        let original = response_xml(&exchange.response_fields)?;
        let missing = resigned(&insert_after_audience_restriction(
            &original,
            &format!(
                "<saml:AudienceRestriction><saml:Audience>{OTHER_AUDIENCE}</saml:Audience></saml:AudienceRestriction>"
            ),
        )?)?;
        let error = accept(&exchange, &missing)
            .err()
            .ok_or("expected AudienceMismatch")?;
        assert!(
            matches!(
                error.downcast_ref::<SamlError>(),
                Some(SamlError::AudienceMismatch { expected }) if expected == SP_ENTITY_ID
            ),
            "unexpected error: {error}"
        );
    }
    Ok(())
}

#[test]
fn padded_destination_recipient_and_audience_are_read_as_any_uri_values(
) -> Result<(), Box<dyn std::error::Error>> {
    let pad = |xml: String, from: String, to: String| match xml.matches(&from).count() {
        1 => Ok(xml.replacen(&from, &to, 1)),
        count => Err(format!("expected one {from:?}, found {count}")),
    };
    for unsolicited in [false, true] {
        let exchange = exchange_for(SpValidationPolicy::default(), unsolicited)?;
        let xml = response_xml(&exchange.response_fields)?;
        let xml = pad(
            xml,
            format!("Destination=\"{SP_ACS_POST}\""),
            format!("Destination=\" {SP_ACS_POST}&#9;\""),
        )?;
        let xml = pad(
            xml,
            format!("Recipient=\"{SP_ACS_POST}\""),
            format!("Recipient=\"&#10;{SP_ACS_POST} \""),
        )?;
        let xml = pad(
            xml,
            format!("<saml:Audience>{SP_ENTITY_ID}</saml:Audience>"),
            format!("<saml:Audience>\n    {SP_ENTITY_ID}\n  </saml:Audience>"),
        )?;
        let session = accept(&exchange, &resigned(&xml)?)?;
        assert_eq!(audience_groups(&session), [[SP_ENTITY_ID]]);
    }
    Ok(())
}

#[test]
fn every_assertion_is_evaluated_when_they_share_issuer_and_principal(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let xml = resigned(&duplicate_assertion(&original, "_second_assertion")?)?;
    let session = accept(&exchange, &xml)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    assert_eq!(
        session.assertion_id().as_str(),
        assertion_ids(&original)?[0]
    );
    Ok(())
}

#[test]
fn a_second_assertion_with_another_issuer_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&replace_in_last_assertion(
        &duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?,
        IDP_ENTITY_ID,
        "https://other.example/metadata",
    )?)?;
    match accept(&exchange, &xml) {
        Err(error) => match error.downcast_ref::<SamlError>() {
            Some(SamlError::IssuerMismatch { .. }) => Ok(()),
            _ => Err(format!("expected IssuerMismatch, got {error}").into()),
        },
        Ok(_) => Err("expected IssuerMismatch".into()),
    }
}

#[test]
fn a_second_assertion_may_name_the_principal_with_another_name_id(
) -> Result<(), Box<dyn std::error::Error>> {
    for unsolicited in [false, true] {
        let exchange = exchange_for(SpValidationPolicy::default(), unsolicited)?;
        let duplicated = duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?;
        let other_value =
            replace_in_last_assertion(&duplicated, "alice@example.com", "a1b2c3@example.com")?;
        let other_format = set_name_id_format(&duplicated, 1, Some(PERSISTENT))?;
        for xml in [other_value, other_format] {
            let session = accept(&exchange, &resigned(&xml)?)?;
            assert_eq!(session.name_id(), Some(&principal()));
        }
    }
    Ok(())
}
#[test]
fn one_valid_bearer_confirmation_is_enough() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let at = original.find("</saml:Subject>").ok_or("missing subject")?;
    let mut altered = original;
    altered.insert_str(
        at,
        "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:holder-of-key\"><saml:SubjectConfirmationData/></saml:SubjectConfirmation>",
    );
    let session = accept(&exchange, &resigned(&altered)?)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn an_additional_assertion_without_bearer_stays_accepted() -> Result<(), Box<dyn std::error::Error>>
{
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&replace_in_last_assertion(
        &duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?,
        "urn:oasis:names:tc:SAML:2.0:cm:bearer",
        "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key",
    )?)?;
    let session = accept(&exchange, &xml)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

#[test]
fn a_bearer_assertion_with_the_wrong_audience_fails_only_the_session_it_supplies(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let wrong_sibling = replace_in_last_assertion(
        &duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?,
        SP_ENTITY_ID,
        OTHER_AUDIENCE,
    )?;

    let session = accept(&exchange, &resigned(&wrong_sibling)?)?;
    assert_ne!(session.assertion_id().as_str(), "_second_assertion");
    assert_eq!(audience_groups(&session), [[SP_ENTITY_ID]]);

    expect_error(
        accept(
            &exchange,
            &resigned(&move_last_assertion_first(&wrong_sibling)?)?,
        ),
        |error| matches!(error, SamlError::AudienceMismatch { expected } if expected == SP_ENTITY_ID),
    )
}

#[test]
fn an_unsigned_sibling_assertion_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let stripped = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let key = read_private_key(PRIVKEY, None)?;
    let signed = sign_saml_xml(&stripped, false, &key, CERT, RSA_SHA256, &[], None)?;
    let forged = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_forged\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><saml:Subject><saml:NameID>attacker@evil.com</saml:NameID></saml:Subject></saml:Assertion>";
    let at = signed.find("<saml:Assertion").ok_or("missing assertion")?;
    let mut attacked = signed;
    attacked.insert_str(at, forged);
    match accept(&exchange, &attacked) {
        Err(error) => match error.downcast_ref::<SamlError>() {
            Some(SamlError::PotentialWrappingAttack) => Ok(()),
            _ => Err(format!("expected PotentialWrappingAttack, got {error}").into()),
        },
        Ok(session) => Err(format!(
            "trusted {}, including a forged sibling",
            session.name_id().ok_or("missing NameID")?.value()
        )
        .into()),
    }
}

#[test]
fn a_success_response_without_an_assertion_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let end = xml
        .find("</saml:Assertion>")
        .ok_or("unterminated assertion")?
        + "</saml:Assertion>".len();
    let mut without_assertion = xml.clone();
    without_assertion.replace_range(start..end, "");
    expect_error(accept(&exchange, &resigned(&without_assertion)?), |error| {
        matches!(error, SamlError::AssertionMissing)
    })
}

#[test]
fn an_unknown_condition_is_rejected_when_its_namespace_is_inherited(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let xml = resigned(&insert_after_audience_restriction(
        &drop_assertion_namespace_declaration(&response_xml(&exchange.response_fields)?)?,
        "<saml:Condition/>",
    )?)?;
    expect_unrecognized(accept(&exchange, &xml))
}

#[test]
fn the_session_comes_from_the_assertion_with_a_padded_bearer_method(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let duplicated = duplicate_assertion(
        &response_xml(&exchange.response_fields)?,
        "_second_assertion",
    )?;
    let bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    let at = duplicated
        .find(bearer)
        .ok_or("missing bearer confirmation")?;
    let mut altered = duplicated;
    altered.replace_range(
        at..at + bearer.len(),
        "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key",
    );
    let altered = altered.replace(bearer, &format!("&#10;{bearer} &#9;"));
    let session = accept(&exchange, &resigned(&altered)?)?;
    assert_eq!(session.assertion_id().as_str(), "_second_assertion");
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

fn holder_of_key_assertion_first(
    exchange: &Exchange,
) -> Result<String, Box<dyn std::error::Error>> {
    move_last_assertion_first(&replace_in_last_assertion(
        &duplicate_assertion(
            &strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?,
            "_second_assertion",
        )?,
        "urn:oasis:names:tc:SAML:2.0:cm:bearer",
        "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key",
    )?)
}

#[test]
fn only_the_bearer_assertion_signature_is_consumed_assertion_evidence(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let holder_of_key_signed =
        sign_first_assertion(&holder_of_key_assertion_first(&exchange)?, RSA_SHA384)?;
    let both_signed = sign_first_assertion(
        &move_last_assertion_first(&holder_of_key_signed)?,
        RSA_SHA512,
    )?;
    let xml = move_last_assertion_first(&both_signed)?;
    assert_eq!(xml.matches("</ds:Signature>").count(), 2);

    let session = accept(&exchange, &xml)?;

    assert!(session.assertion_digest.is_none());
    assert_ne!(session.assertion_id().as_str(), "_second_assertion");
    let [signature] = session.verified_xml_signatures() else {
        return Err(format!(
            "expected only the bearer assertion signature, got {:?}",
            session.verified_xml_signatures()
        )
        .into());
    };
    assert_eq!(
        (signature.algorithm_uri(), signature.coverage()),
        (RSA_SHA512, VerifiedXmlSignatureCoverage::ConsumedAssertion)
    );
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn a_later_sha1_assertion_signature_is_rejected_by_the_rsa_sha2_profile(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::signature_algorithm::{RSA_SHA1, RSA_SHA256};
    use saml_rs::XmlSignatureProfile;

    let policy = SpValidationPolicy {
        xml_signatures: XmlSignatureProfile::StrictRsaSha2,
        ..Default::default()
    };
    let exchange = exchange_for(policy, false)?;
    let duplicated = duplicate_assertion(
        &strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?,
        "_second_assertion",
    )?;
    let sha1_on_first = sign_first_assertion(&duplicated, RSA_SHA1)?;
    let unsigned_first = move_last_assertion_first(&sha1_on_first)?;
    let signed = sign_first_assertion(&unsigned_first, RSA_SHA256)?;
    match accept(&exchange, &signed) {
        Err(error) => match error.downcast_ref::<SamlError>() {
            Some(SamlError::AlgorithmUnsupported) => Ok(()),
            _ => Err(format!("expected AlgorithmUnsupported, got {error}").into()),
        },
        Ok(_) => Err("expected AlgorithmUnsupported".into()),
    }
}

#[test]
fn a_response_or_assertion_id_that_is_not_an_ncname_is_accepted(
) -> Result<(), Box<dyn std::error::Error>> {
    const UUID: &str = "0c5b1a3e-9f2d-4c7a-8b6e-2d4f1a9c3e70";
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;

    let assertion = resigned(&replace_element_id(&original, "<saml:Assertion", UUID)?)?;
    let session = accept(&exchange, &assertion)?;
    assert_eq!(session.assertion_id().as_str(), UUID);

    let response = resigned(&replace_element_id(&original, "<samlp:Response", UUID)?)?;
    accept(&exchange, &response)?;
    Ok(())
}

#[test]
fn replay_stores_every_assertion_identifier() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_for(SpValidationPolicy::default(), false)?;
    let original = response_xml(&exchange.response_fields)?;
    let xml = resigned(&duplicate_assertion(&original, "_second_assertion")?)?;
    let mut cache = RecordingReplayCache::default();
    accept_with(
        &exchange,
        &xml,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache)),
    )?;
    if !cache.seen.contains_key("assertion_id:_second_assertion") {
        return Err("second assertion identifier was not stored".into());
    }

    let reused = resigned(&replace_element_id(
        &replace_element_id(&original, "<saml:Assertion", "_second_assertion")?,
        "<samlp:Response",
        "_other_response",
    )?)?;
    match accept_with(
        &exchange,
        &reused,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache)),
    ) {
        Err(error) => match error.downcast_ref::<SamlError>() {
            Some(SamlError::ReplayDetected {
                key: ReplayKey::Assertion(id),
            }) if id.as_str() == "_second_assertion" => Ok(()),
            _ => Err(format!("expected ReplayDetected, got {error}").into()),
        },
        Ok(_) => Err("expected ReplayDetected".into()),
    }
}

#[test]
fn several_assertions_are_accepted_over_simple_sign() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = exchange_simple_sign(SpValidationPolicy::default())?;
    let xml = duplicate_assertion(
        &response_xml(&exchange.response_fields)?,
        "_second_assertion",
    )?;
    let session = accept_simple_sign(&exchange, &xml)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    assert_ne!(session.assertion_id().as_str(), "_second_assertion");
    Ok(())
}

fn expect_error(
    result: Result<SsoSession, Box<dyn std::error::Error>>,
    expected: fn(&SamlError) -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match result {
        Err(error) => match error.downcast_ref::<SamlError>() {
            Some(saml_error) if expected(saml_error) => Ok(()),
            _ => Err(format!("unexpected error {error:?}").into()),
        },
        Ok(session) => {
            Err(format!("accepted assertion {}", session.assertion_id().as_str()).into())
        }
    }
}

fn sign_response(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(PRIVKEY, None)?;
    Ok(sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &[], None)?)
}

fn assertion_signed(exchange: &Exchange) -> Result<String, Box<dyn std::error::Error>> {
    sign_first_assertion(
        &strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?,
        RSA_SHA256,
    )
}

fn with_name_id_changed(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    if !xml.contains(">alice@example.com<") {
        return Err("missing NameID value".into());
    }
    Ok(xml.replacen(">alice@example.com<", ">mallory@example.com<", 1))
}

fn is_reference_digest_failure(error: &SamlError) -> bool {
    matches!(
        error,
        SamlError::SignatureVerification {
            reason: SignatureVerificationReason::ReferenceDigest
        }
    )
}

#[test]
fn an_assertion_signature_that_does_not_verify_rejects_a_signed_response(
) -> Result<(), Box<dyn std::error::Error>> {
    for policy in [
        SpValidationPolicy::default(),
        SpValidationPolicy {
            xml_signatures: XmlSignatureProfile::AllowWeakAlgorithms,
            ..SpValidationPolicy::default()
        },
        SpValidationPolicy {
            assertion_signatures: AssertionSignaturePolicy::RequireSigned,
            ..SpValidationPolicy::default()
        },
    ] {
        let exchange = exchange_for(policy, false)?;
        let signed = assertion_signed(&exchange)?;
        accept(&exchange, &sign_response(&signed)?)?;
        expect_error(
            accept(&exchange, &sign_response(&with_name_id_changed(&signed)?)?),
            is_reference_digest_failure,
        )?;
    }
    Ok(())
}

#[test]
fn an_assertion_signature_that_does_not_verify_rejects_a_simple_sign_response(
) -> Result<(), Box<dyn std::error::Error>> {
    for xml_signatures in [
        XmlSignatureProfile::ExcludeWeakAlgorithms,
        XmlSignatureProfile::AllowWeakAlgorithms,
    ] {
        let exchange = exchange_simple_sign(SpValidationPolicy {
            xml_signatures,
            ..SpValidationPolicy::default()
        })?;
        let signed = assertion_signed(&exchange)?;
        accept_simple_sign(&exchange, &signed)?;
        expect_error(
            accept_simple_sign(&exchange, &with_name_id_changed(&signed)?),
            is_reference_digest_failure,
        )?;
    }
    Ok(())
}

/// Each `<EncryptedAssertion>` of a response is decrypted and evaluated as a
/// plaintext `<Assertion>` is (Conformance §3.4).
///
/// FIPS rejects the SHA-1 RSA-OAEP key transport these tests use.
#[cfg(not(feature = "crypto-fips"))]
mod encrypted_assertions {
    use super::*;
    use saml_rs::constants::data_encryption_algorithm::{AES_128_GCM, AES_256};
    use saml_rs::constants::key_encryption_algorithm::RSA_OAEP_MGF1P;
    use saml_rs::crypto::encrypt_assertion;
    use saml_rs::{AssertionEncryptionPolicy, XmlPolicy};

    mod decrypted_context;
    mod unsigned_responses;

    const OTHER_RECIPIENT_CERT: &str = include_str!("../../tests/fixtures/key/idp/cert.cer");

    fn decrypting_sp(
        acs: AcsEndpoint,
        validation: SpValidationPolicy,
        xml: XmlPolicy,
    ) -> Result<saml_rs::ServiceProvider, SamlError> {
        Ok(ServiceProvider::new(
            SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, acs)
                .name_id_format(NameIdFormat::Unspecified)
                .credentials(signing_credentials().with_decryption_credential(
                    saml_rs::X509Credential::new(
                        CertificatePem::new(CERT),
                        PrivateKeyPem::new(PRIVKEY),
                    ),
                ))
                .validation(validation)
                .xml(xml)
                .build()?,
        ))
    }

    fn post_exchange(
        validation: SpValidationPolicy,
    ) -> Result<Exchange, Box<dyn std::error::Error>> {
        Ok(Exchange {
            sp: decrypting_sp(
                AcsEndpoint::post(SP_ACS_POST)?.with_default(),
                validation,
                XmlPolicy::default(),
            )?,
            ..exchange_for(SpValidationPolicy::default(), false)?
        })
    }

    fn two_assertions(exchange: &Exchange) -> Result<String, Box<dyn std::error::Error>> {
        strip_embedded_signatures(&duplicate_assertion(
            &response_xml(&exchange.response_fields)?,
            "_second_assertion",
        )?)
    }

    fn encrypt_first(
        xml: &str,
        data_algorithm: &str,
        recipient_cert: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        Ok(encrypt_assertion(
            xml,
            recipient_cert,
            data_algorithm,
            RSA_OAEP_MGF1P,
            "saml",
        )?)
    }

    fn both_encrypted_then_response_signed(
        xml: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let first = encrypt_first(xml, AES_256, CERT)?;
        let both = encrypt_first(&first, AES_256, CERT)?;
        assert_eq!(both.matches("<saml:EncryptedAssertion").count(), 2);
        resign_response(&both)
    }

    #[test]
    fn every_encrypted_assertion_is_evaluated_and_replay_recorded(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let plaintext = two_assertions(&exchange)?;
        let xml = both_encrypted_then_response_signed(&plaintext)?;
        let mut cache = RecordingReplayCache::default();
        let session = accept_with(
            &exchange,
            &xml,
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache)),
        )?;
        assert_eq!(
            session.name_id().ok_or("missing NameID")?.value(),
            "alice@example.com"
        );
        for id in assertion_ids(&plaintext)? {
            if !cache.seen.contains_key(&format!("assertion_id:{id}")) {
                return Err(format!("assertion {id} was not replay-recorded").into());
            }
        }
        Ok(())
    }

    #[test]
    fn an_encrypted_assertion_with_the_wrong_audience_fails_only_the_session_it_supplies(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let wrong_sibling =
            replace_in_last_assertion(&two_assertions(&exchange)?, SP_ENTITY_ID, OTHER_AUDIENCE)?;

        let session = accept(
            &exchange,
            &both_encrypted_then_response_signed(&wrong_sibling)?,
        )?;
        assert_ne!(session.assertion_id().as_str(), "_second_assertion");
        assert_eq!(audience_groups(&session), [[SP_ENTITY_ID]]);

        let wrong_first = move_last_assertion_first(&wrong_sibling)?;
        expect_error(
            accept(
                &exchange,
                &both_encrypted_then_response_signed(&wrong_first)?,
            ),
            |error| matches!(error, SamlError::AudienceMismatch { expected } if expected == SP_ENTITY_ID),
        )
    }

    #[test]
    fn a_second_encrypted_assertion_that_does_not_decrypt_is_rejected(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let first = encrypt_first(&two_assertions(&exchange)?, AES_256, CERT)?;
        let xml = resign_response(&encrypt_first(&first, AES_256, OTHER_RECIPIENT_CERT)?)?;
        expect_error(accept(&exchange, &xml), |error| {
            matches!(error, SamlError::Crypto { .. })
        })
    }

    #[test]
    fn each_decrypted_assertion_must_be_signed_when_assertions_must_be_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy {
            assertion_signatures: AssertionSignaturePolicy::RequireSigned,
            ..SpValidationPolicy::default()
        })?;
        let first_signed = encrypt_first(
            &sign_first_assertion(&two_assertions(&exchange)?, RSA_SHA256)?,
            AES_256,
            CERT,
        )?;

        let both_signed = encrypt_first(
            &sign_first_assertion(&first_signed, RSA_SHA256)?,
            AES_256,
            CERT,
        )?;
        accept(&exchange, &resign_response(&both_signed)?)?;

        let second_unsigned = encrypt_first(&first_signed, AES_256, CERT)?;
        expect_error(
            accept(&exchange, &resign_response(&second_unsigned)?),
            |error| matches!(error, SamlError::SignatureMissing),
        )
    }

    #[test]
    fn only_the_decrypted_bearer_assertion_signature_is_consumed_assertion_evidence(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for policy in [SpValidationPolicy::default(), require_signed()] {
            let exchange = post_exchange(policy)?;
            let holder_of_key_encrypted = encrypt_first(
                &sign_first_assertion(&holder_of_key_assertion_first(&exchange)?, RSA_SHA384)?,
                AES_256,
                CERT,
            )?;
            let both_encrypted = encrypt_first(
                &sign_first_assertion(&holder_of_key_encrypted, RSA_SHA512)?,
                AES_256,
                CERT,
            )?;

            let session = accept(&exchange, &resign_response(&both_encrypted)?)?;

            assert_ne!(session.assertion_id().as_str(), "_second_assertion");
            assert_eq!(
                session_evidence::xml_signature_evidence(&session),
                [
                    (RSA_SHA256, VerifiedXmlSignatureCoverage::ResponseRoot),
                    (RSA_SHA512, VerifiedXmlSignatureCoverage::ConsumedAssertion),
                ]
            );
        }
        Ok(())
    }

    fn require_signed() -> SpValidationPolicy {
        SpValidationPolicy {
            assertion_signatures: AssertionSignaturePolicy::RequireSigned,
            ..SpValidationPolicy::default()
        }
    }

    fn sign_and_encrypt_first(
        xml: &str,
        data_algorithm: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        encrypt_first(
            &sign_first_assertion(xml, RSA_SHA256)?,
            data_algorithm,
            CERT,
        )
    }

    fn first_assertion_range(
        xml: &str,
    ) -> Result<std::ops::Range<usize>, Box<dyn std::error::Error>> {
        let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
        let end_tag = "</saml:Assertion>";
        let end =
            xml[start..].find(end_tag).ok_or("unterminated assertion")? + start + end_tag.len();
        Ok(start..end)
    }

    #[test]
    fn response_and_decrypted_assertions_share_the_signature_limit(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let mixed = sign_and_encrypt_first(&two_assertions(&exchange)?, AES_128_GCM)?;
        let mut response = sign_first_assertion(&mixed, RSA_SHA256)?;
        let at = first_assertion_range(&response)?.start;
        for count in 2..=15 {
            let next = replace_element_id(&mixed, "<saml:Assertion", &format!("_plain{count}"))?;
            let signed = sign_first_assertion(&next, RSA_SHA256)?;
            response.insert_str(at, &signed[first_assertion_range(&signed)?]);
            if count == 14 {
                accept(&exchange, &sign_response(&response)?)?;
            }
        }
        expect_error(accept(&exchange, &sign_response(&response)?), |error| {
            matches!(
                error,
                SamlError::LimitExceeded {
                    limit: saml_rs::ResourceLimit::XmlSignatures,
                    maximum: 16,
                }
            )
        })
    }

    #[test]
    fn each_assertion_signed_inside_its_encryption_must_be_signed_when_assertions_must_be_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(require_signed())?;
        let first_signed = sign_and_encrypt_first(&two_assertions(&exchange)?, AES_128_GCM)?;

        accept(
            &exchange,
            &sign_and_encrypt_first(&first_signed, AES_128_GCM)?,
        )?;

        let second_unsigned = encrypt_first(&first_signed, AES_128_GCM, CERT)?;
        assert!(!second_unsigned.contains("<ds:Signature"));
        expect_error(accept(&exchange, &second_unsigned), |error| {
            matches!(error, SamlError::PotentialWrappingAttack)
        })
    }

    #[test]
    fn an_unsigned_plaintext_assertion_beside_a_signed_encrypted_one_is_rejected_when_assertions_must_be_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(require_signed())?;
        let xml = sign_and_encrypt_first(&two_assertions(&exchange)?, AES_128_GCM)?;
        assert_eq!(xml.matches("<saml:EncryptedAssertion").count(), 1);
        assert!(xml.contains("<saml:Assertion "));
        expect_error(accept(&exchange, &xml), |error| {
            matches!(error, SamlError::PotentialWrappingAttack)
        })
    }

    #[test]
    fn each_encrypted_assertion_must_be_signed_over_simple_sign_when_assertions_must_be_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = Exchange {
            sp: decrypting_sp(
                AcsEndpoint::simple_sign(SP_ACS_SIMPLE)?.with_default(),
                require_signed(),
                XmlPolicy::default(),
            )?,
            ..exchange_simple_sign(SpValidationPolicy::default())?
        };
        let first_signed = sign_and_encrypt_first(&two_assertions(&exchange)?, AES_256)?;

        accept_simple_sign(&exchange, &sign_and_encrypt_first(&first_signed, AES_256)?)?;

        let second_unsigned = encrypt_first(&first_signed, AES_256, CERT)?;
        expect_error(accept_simple_sign(&exchange, &second_unsigned), |error| {
            matches!(error, SamlError::PotentialWrappingAttack)
        })
    }

    /// Core §1.3.1: a `NameID` needs a character other than XML whitespace.
    /// The sender of a signed response need not be the party that encrypted
    /// its CBC ciphertext, so a blank `NameID` fails as any `EncryptedID`
    /// plaintext that is not one `NameID` does (E93).
    #[test]
    fn an_encrypted_id_of_a_blank_name_id_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let original = response_xml(&exchange.response_fields)?;
        let with_encrypted_name_id = |name_id: &str| -> Result<String, Box<dyn std::error::Error>> {
            let template = format!(
                "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"{AES_256}\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"{RSA_OAEP_MGF1P}\"/><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"
            );
            let mut keys = bergshamra::KeysManager::new();
            keys.add_key(saml_rs::crypto::keys::load_certificate(CERT)?);
            let plaintext = format!(
                "<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{name_id}</saml:NameID>"
            );
            let data = bergshamra::encrypt(
                &bergshamra::EncContext::new(keys),
                &template,
                plaintext.as_bytes(),
            )?;
            let start = original.find("<saml:NameID").ok_or("missing NameID")?;
            let end_tag = "</saml:NameID>";
            let end = original[start..]
                .find(end_tag)
                .ok_or("unterminated NameID")?
                + start
                + end_tag.len();
            let mut xml = original.clone();
            xml.replace_range(
                start..end,
                &format!("<saml:EncryptedID>{data}</saml:EncryptedID>"),
            );
            resigned(&xml)
        };

        let session = accept(&exchange, &with_encrypted_name_id("alice")?)?;
        assert_eq!(session.name_id().map(NameId::value), Some("alice"));
        expect_error(
            accept(&exchange, &with_encrypted_name_id(" \t")?),
            |error| matches!(error, SamlError::ProtocolProfile(message) if message == "EncryptedID must carry one NameID"),
        )
    }

    #[test]
    fn the_session_assertion_signed_inside_its_encryption_is_evaluated(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let plaintext = move_last_assertion_first(&replace_in_last_assertion(
            &two_assertions(&exchange)?,
            SP_ENTITY_ID,
            OTHER_AUDIENCE,
        )?)?;
        let first = encrypt_first(
            &sign_first_assertion(&plaintext, RSA_SHA256)?,
            AES_128_GCM,
            CERT,
        )?;
        let xml = encrypt_first(
            &sign_first_assertion(&first, RSA_SHA256)?,
            AES_128_GCM,
            CERT,
        )?;
        assert!(!xml.contains("<ds:Signature"));
        expect_error(
            accept(&exchange, &xml),
            |error| matches!(error, SamlError::AudienceMismatch { expected } if expected == SP_ENTITY_ID),
        )
    }

    fn move_encrypted_assertion_last(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
        let start = xml
            .find("<saml:EncryptedAssertion")
            .ok_or("missing encrypted assertion")?;
        let end_tag = "</saml:EncryptedAssertion>";
        let end = xml[start..]
            .find(end_tag)
            .ok_or("unterminated encrypted assertion")?
            + start
            + end_tag.len();
        let encrypted = xml[start..end].to_string();
        let mut moved = xml.to_string();
        moved.replace_range(start..end, "");
        let insert_at = moved
            .rfind("</samlp:Response>")
            .ok_or("missing response end")?;
        moved.insert_str(insert_at, &encrypted);
        Ok(moved)
    }

    fn both_orders(xml: &str) -> Result<[String; 2], Box<dyn std::error::Error>> {
        assert_eq!(xml.matches("<saml:EncryptedAssertion").count(), 1);
        assert_eq!(xml.matches("<saml:Assertion ").count(), 1);
        Ok([xml.to_string(), move_encrypted_assertion_last(xml)?])
    }

    #[test]
    fn a_signed_response_mixing_a_plaintext_and_an_encrypted_assertion_is_accepted(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let plaintext = two_assertions(&exchange)?;
        let mixed = encrypt_first(&plaintext, AES_256, CERT)?;
        let inherited_prefix = drop_assertion_namespace_declaration(&mixed)?;
        for unsigned in both_orders(&mixed)?
            .into_iter()
            .chain(both_orders(&inherited_prefix)?)
        {
            let mut cache = RecordingReplayCache::default();
            let session = accept_with(
                &exchange,
                &resign_response(&unsigned)?,
                SamlValidationContext::new(
                    SystemTime::now(),
                    ReplayPolicy::RequireCache(&mut cache),
                ),
            )?;
            assert_eq!(
                session.name_id().ok_or("missing NameID")?.value(),
                "alice@example.com"
            );
            for id in assertion_ids(&plaintext)? {
                if !cache.seen.contains_key(&format!("assertion_id:{id}")) {
                    return Err(format!("assertion {id} was not replay-recorded").into());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn an_unsigned_response_is_rejected_when_only_its_plaintext_assertion_is_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let mixed = encrypt_first(&two_assertions(&exchange)?, AES_128_GCM, CERT)?;
        let plaintext_signed = sign_first_assertion(&mixed, RSA_SHA256)?;
        for unsigned_response in both_orders(&plaintext_signed)? {
            assert_eq!(unsigned_response.matches("</ds:Signature>").count(), 1);
            expect_error(accept(&exchange, &unsigned_response), |error| {
                matches!(error, SamlError::PotentialWrappingAttack)
            })?;
        }
        Ok(())
    }

    #[test]
    fn required_encryption_rejects_either_order_of_a_signed_mixed_response(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut xml = XmlPolicy::default();
        xml.encryption.assertions = AssertionEncryptionPolicy::EncryptAssertions;
        let exchange = Exchange {
            sp: decrypting_sp(
                AcsEndpoint::post(SP_ACS_POST)?.with_default(),
                SpValidationPolicy::default(),
                xml,
            )?,
            ..exchange_for(SpValidationPolicy::default(), false)?
        };
        let mixed = encrypt_first(&two_assertions(&exchange)?, AES_256, CERT)?;
        for unsigned in both_orders(&mixed)? {
            expect_error(accept(&exchange, &resign_response(&unsigned)?), |error| {
                matches!(
                    error,
                    SamlError::EncryptionRequired {
                        element: "Assertion",
                        ..
                    }
                )
            })?;
        }
        Ok(())
    }

    #[test]
    fn a_signed_mixed_response_is_judged_by_the_assertion_the_session_reads(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let wrong_audience =
            replace_in_last_assertion(&two_assertions(&exchange)?, SP_ENTITY_ID, OTHER_AUDIENCE)?;
        let [valid_encrypted_first, wrong_plaintext_first] =
            both_orders(&encrypt_first(&wrong_audience, AES_256, CERT)?)?;
        let [wrong_encrypted_first, valid_plaintext_first] = both_orders(&encrypt_first(
            &move_last_assertion_first(&wrong_audience)?,
            AES_256,
            CERT,
        )?)?;
        for unsigned in [wrong_plaintext_first, wrong_encrypted_first] {
            expect_error(
                accept(&exchange, &resign_response(&unsigned)?),
                |error| matches!(error, SamlError::AudienceMismatch { expected } if expected == SP_ENTITY_ID),
            )?;
        }
        for unsigned in [valid_encrypted_first, valid_plaintext_first] {
            let session = accept(&exchange, &resign_response(&unsigned)?)?;
            assert_ne!(session.assertion_id().as_str(), "_second_assertion");
            assert_eq!(audience_groups(&session), [[SP_ENTITY_ID]]);
        }
        Ok(())
    }

    #[test]
    fn every_assertion_of_a_signed_mixed_response_must_be_signed_when_assertions_must_be_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(require_signed())?;
        let encrypted_signed = encrypt_first(
            &sign_first_assertion(&two_assertions(&exchange)?, RSA_SHA512)?,
            AES_256,
            CERT,
        )?;
        for unsigned_plaintext in both_orders(&encrypted_signed)? {
            expect_error(
                accept(&exchange, &sign_response(&unsigned_plaintext)?),
                |error| matches!(error, SamlError::AssertionSignatureRequired),
            )?;
        }

        let [encrypted_first, plaintext_first] =
            both_orders(&sign_first_assertion(&encrypted_signed, RSA_SHA384)?)?;
        for (xml, consumed_algorithm) in
            [(encrypted_first, RSA_SHA512), (plaintext_first, RSA_SHA384)]
        {
            let session = accept(&exchange, &sign_response(&xml)?)?;
            let evidence: Vec<_> = session
                .verified_xml_signatures()
                .iter()
                .map(|signature| (signature.algorithm_uri(), signature.coverage()))
                .collect();
            assert_eq!(
                evidence,
                [
                    (RSA_SHA256, VerifiedXmlSignatureCoverage::ResponseRoot),
                    (
                        consumed_algorithm,
                        VerifiedXmlSignatureCoverage::ConsumedAssertion
                    ),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn the_encrypted_session_assertion_is_evaluated_over_simple_sign(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = Exchange {
            sp: decrypting_sp(
                AcsEndpoint::simple_sign(SP_ACS_SIMPLE)?.with_default(),
                SpValidationPolicy::default(),
                XmlPolicy::default(),
            )?,
            ..exchange_simple_sign(SpValidationPolicy::default())?
        };
        let plaintext = move_last_assertion_first(&replace_in_last_assertion(
            &two_assertions(&exchange)?,
            SP_ENTITY_ID,
            OTHER_AUDIENCE,
        )?)?;
        let first = encrypt_first(&plaintext, AES_256, CERT)?;
        let xml = encrypt_first(&first, AES_256, CERT)?;
        expect_error(
            accept_simple_sign(&exchange, &xml),
            |error| matches!(error, SamlError::AudienceMismatch { expected } if expected == SP_ENTITY_ID),
        )
    }

    #[test]
    fn a_decrypted_assertion_signature_that_does_not_verify_rejects_a_signed_response(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = post_exchange(SpValidationPolicy::default())?;
        let signed = assertion_signed(&exchange)?;
        accept(
            &exchange,
            &resign_response(&encrypt_first(&signed, AES_256, CERT)?)?,
        )?;
        let altered = encrypt_first(&with_name_id_changed(&signed)?, AES_256, CERT)?;
        expect_error(
            accept(&exchange, &resign_response(&altered)?),
            is_reference_digest_failure,
        )
    }

    #[test]
    fn a_decrypted_assertion_signature_that_does_not_verify_rejects_a_simple_sign_response(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let exchange = Exchange {
            sp: decrypting_sp(
                AcsEndpoint::simple_sign(SP_ACS_SIMPLE)?.with_default(),
                SpValidationPolicy::default(),
                XmlPolicy::default(),
            )?,
            ..exchange_simple_sign(SpValidationPolicy::default())?
        };
        let signed = assertion_signed(&exchange)?;
        accept_simple_sign(&exchange, &encrypt_first(&signed, AES_256, CERT)?)?;
        let altered = encrypt_first(&with_name_id_changed(&signed)?, AES_256, CERT)?;
        expect_error(
            accept_simple_sign(&exchange, &altered),
            is_reference_digest_failure,
        )
    }
}
