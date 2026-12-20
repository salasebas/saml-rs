use super::{
    alice, descriptors, idp, post_validation, response_xml, sp, validation, Attribute, Attributes,
    FormField, Inbound, RespondSso, SsoAssertion, StartSso, SystemTime, STANDARD,
};
use crate::constants::signature_algorithm::RSA_SHA256;
use crate::crypto::{keys::read_private_key, sign_saml_xml};
use base64::Engine;

const STATEMENT: &str = include_str!("../../../tests/fixtures/shared-encrypted-key.xml");

fn finish(
    statement: &str,
    extension: &str,
    budget: usize,
    encrypted: bool,
) -> Result<Result<super::SsoSession, crate::SamlError>, Box<dyn std::error::Error>> {
    let sp = sp(crate::XmlEncryptionPolicy {
        max_decryption_work: budget,
        ..Default::default()
    })?;
    let idp = idp(Default::default())?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_sso(&idp_descriptor, StartSso::post())?;
    let received = idp.receive_sso(
        &sp_descriptor,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let response = idp.respond_sso(
        &sp_descriptor,
        &received,
        SsoAssertion::new(alice(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let mut xml = response_xml(&response)?;
    let doc = roxmltree::Document::parse(&xml)?;
    let signatures: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name("Signature"))
        .map(|n| n.range())
        .collect();
    for range in signatures.into_iter().rev() {
        xml.replace_range(range, "");
    }
    let unsigned = xml.replace(
        "</saml:Assertion>",
        &format!("{statement}</saml:Assertion>"),
    );
    let signed = sign_saml_xml(
        &unsigned,
        false,
        &read_private_key(super::PRIVKEY, None)?,
        super::CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    let signed = signed.replacen("<samlp:Status>", &format!("{extension}<samlp:Status>"), 1);
    let signed = if encrypted {
        use crate::crypto::enc::{
            encrypt_assertion_with_key_transport, EncryptionRecipient, KeyTransport,
        };
        let setting = crate::entity::EntitySetting {
            key_encryption_algorithm: crate::constants::key_encryption_algorithm::RSA_OAEP.into(),
            rsa_oaep_parameters: Some((
                crate::DigestAlgorithm::Sha256,
                crate::MaskGenerationFunction::Mgf1Sha256,
            )),
            ..Default::default()
        };
        let recipient = EncryptionRecipient::new(
            [super::CERT],
            crate::constants::data_encryption_algorithm::AES_256_GCM,
            KeyTransport::from_setting(&setting),
        );
        encrypt_assertion_with_key_transport(signed, &recipient, "saml")?
    } else {
        signed
    };
    if !extension.is_empty() {
        assert!(signed.contains(extension));
    }
    Ok(sp.finish_sso(
        &idp_descriptor,
        &started.pending,
        Inbound::post(vec![FormField::new(
            "SAMLResponse",
            STANDARD.encode(signed),
        )]),
        post_validation(&mut Default::default()),
    ))
}

#[test]
fn shared_key_in_signed_assertion() -> Result<(), Box<dyn std::error::Error>> {
    let session = finish(STATEMENT, "", 4, false)??;
    assert_eq!(
        session.attributes(),
        &Attributes::new([
            Attribute::text("mail", ["mail-value"]),
            Attribute::text("role", ["role-value"])
        ])
    );
    Ok(())
}

#[test]
fn shared_key_costs_one_more_decryption() -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        finish(STATEMENT, "", 3, false)?,
        Err(crate::SamlError::LimitExceeded {
            limit: crate::ResourceLimit::DecryptionWork,
            maximum: 3
        })
    ));
    Ok(())
}

#[test]
fn shared_key_outside_signed_assertion_is_unavailable() -> Result<(), Box<dyn std::error::Error>> {
    let doc = roxmltree::Document::parse(STATEMENT)?;
    let first = doc
        .root_element()
        .first_element_child()
        .ok_or("missing encrypted attribute")?
        .range();
    let extension = format!(
        r#"<samlp:Extensions xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{}</samlp:Extensions>"#,
        &STATEMENT[first.clone()]
    );
    let mut statement = STATEMENT.to_owned();
    statement.replace_range(first, "");
    let result = finish(&statement, &extension, 4, false)?;
    assert!(
        matches!(result, Err(crate::SamlError::Crypto { .. })),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn shared_key_requires_exact_reference() -> Result<(), Box<dyn std::error::Error>> {
    for statement in [
        STATEMENT
            .replace("URI=\"#shared\"", "URI=\"https://example.org/#shared\"")
            .replacen("https://example.org/#shared", "#shared", 1),
        STATEMENT
            .replace("#EncryptedKey\"", "#EncryptedKeyOther\"")
            .replacen("#EncryptedKeyOther", "#EncryptedKey", 1),
    ] {
        let result = finish(&statement, "", 4, false)?;
        assert!(
            matches!(result, Err(crate::SamlError::Crypto { .. })),
            "{result:?}"
        );
    }
    Ok(())
}

#[test]
fn shared_key_in_inline_key_info_keeps_its_inherited_prefix(
) -> Result<(), Box<dyn std::error::Error>> {
    let doc = roxmltree::Document::parse(STATEMENT)?;
    let key = doc
        .descendants()
        .find(|node| node.has_tag_name("EncryptedKey"))
        .ok_or("missing key")?
        .range();
    let method = doc
        .descendants()
        .find(|node| node.has_tag_name("RetrievalMethod"))
        .ok_or("missing reference")?
        .range();
    let mut statement = STATEMENT.to_owned();
    statement.replace_range(key.clone(), "");
    statement.replace_range(method, &STATEMENT[key]);
    let statement = statement
        .replace(
            r#"<saml:EncryptedAttribute xmlns:k="http://www.w3.org/2001/04/xmlenc#">"#,
            r#"<saml:EncryptedAttribute xmlns:k="urn:other" xmlns="urn:unrelated">"#,
        )
        .replacen("urn:other", "http://www.w3.org/2001/04/xmlenc#", 1);
    let session = finish(&statement, "", 4, false)??;
    assert_eq!(
        session.attributes().as_slice().last(),
        Some(&Attribute::text("role", ["role-value"]))
    );
    Ok(())
}

#[test]
fn shared_key_counts_against_the_outer_assertion_budget() -> Result<(), Box<dyn std::error::Error>>
{
    finish(STATEMENT, "", 6, true)??;
    let result = finish(STATEMENT, "", 5, true)?;
    assert!(
        matches!(
            result,
            Err(crate::SamlError::LimitExceeded {
                limit: crate::ResourceLimit::DecryptionWork,
                maximum: 5
            })
        ),
        "{result:?}"
    );
    Ok(())
}
