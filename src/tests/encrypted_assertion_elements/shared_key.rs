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
    finish_with(statement, budget, encrypted, |signed| {
        let xml = signed.replacen("<samlp:Status>", &format!("{extension}<samlp:Status>"), 1);
        assert!(xml.contains(extension));
        Ok(xml)
    })
}

fn finish_with(
    statement: &str,
    budget: usize,
    encrypted: bool,
    edit: impl FnOnce(String) -> Result<String, Box<dyn std::error::Error>>,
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
    let signed = sign_assertion(&unsigned)?;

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
    let signed = edit(signed)?;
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

fn sign_assertion(xml: &str) -> Result<String, crate::SamlError> {
    sign_saml_xml(
        xml,
        false,
        &read_private_key(super::PRIVKEY, None)?,
        super::CERT,
        RSA_SHA256,
        &[],
        None,
    )
}

fn sign_response(xml: &str) -> Result<String, crate::SamlError> {
    sign_saml_xml(
        xml,
        true,
        &read_private_key(super::PRIVKEY, None)?,
        super::CERT,
        RSA_SHA256,
        &[],
        None,
    )
}

#[test]
fn shared_key_in_extensions_requires_response_coverage() -> Result<(), Box<dyn std::error::Error>> {
    let doc = roxmltree::Document::parse(STATEMENT)?;
    let range = doc
        .descendants()
        .find(|n| n.has_tag_name("EncryptedKey"))
        .ok_or("missing key")?
        .range();
    let mut statement = STATEMENT.to_owned();
    let key = statement.drain(range).collect::<String>();
    let extension = format!(
        r#"<samlp:Extensions xmlns:k="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{key}</samlp:Extensions>"#
    );
    assert!(matches!(
        finish(&statement, &extension, 5, false)?,
        Err(crate::SamlError::Crypto { .. })
    ));
    let excluded = finish_with(&statement, 5, false, |xml| {
        let signed = sign_response(&xml)?;
        let edited = signed.replacen("</ds:KeyInfo>", &format!("{extension}</ds:KeyInfo>"), 1);
        assert_ne!(signed, edited);
        Ok(edited)
    })?;
    assert!(
        matches!(excluded, Err(crate::SamlError::Crypto { .. })),
        "{excluded:?}"
    );
    let session = finish_with(&statement, 5, false, |xml| {
        Ok(sign_response(&xml.replacen(
            "<samlp:Status>",
            &format!("{extension}<samlp:Status>"),
            1,
        ))?)
    })??;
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
fn encrypted_assertion_retrieves_key_from_signed_response() -> Result<(), Box<dyn std::error::Error>>
{
    let move_key = |xml: String| -> Result<String, Box<dyn std::error::Error>> {
        let (key, xml) = crate::tests::typed_sso::with_extension_key(&xml)?;
        Ok(xml.replacen(
            "<samlp:Status>",
            &format!("<samlp:Extensions>{key}</samlp:Extensions><samlp:Status>"),
            1,
        ))
    };
    let unsigned = finish_with("", 3, true, move_key)?;
    assert!(
        matches!(unsigned, Err(crate::SamlError::Crypto { .. })),
        "{unsigned:?}"
    );
    let session = finish_with("", 3, true, |xml| Ok(sign_response(&move_key(xml)?)?))??;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        alice().value()
    );
    Ok(())
}

#[test]
fn encrypted_subject_retrieves_key_in_signed_advice() -> Result<(), Box<dyn std::error::Error>> {
    let session = finish_with("", 3, false, |mut xml| {
        let doc = roxmltree::Document::parse(&xml)?;
        let name = doc
            .descendants()
            .find(|n| n.has_tag_name("NameID"))
            .ok_or("missing NameID")?
            .range();
        let signature = doc
            .descendants()
            .find(|n| n.has_tag_name("Signature"))
            .ok_or("missing signature")?
            .range();
        let plaintext = xml[name.clone()].replacen(
            "<saml:NameID",
            r#"<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#,
            1,
        );
        let encrypted = crate::tests::encrypted_requested_subject::encrypted_name_id(
            super::CERT,
            crate::constants::data_encryption_algorithm::AES_256_GCM,
            &plaintext,
        )?;
        let (key, subject) = crate::tests::typed_sso::with_extension_key(&encrypted)?;
        xml.replace_range(name, &subject);
        xml.replace_range(signature, "");
        let xml = xml.replacen(
            "</saml:Conditions>",
            &format!("</saml:Conditions><saml:Advice>{key}</saml:Advice>"),
            1,
        );
        Ok(sign_assertion(&xml)?)
    })??;
    assert_eq!(session.name_id(), Some(&alice()));
    Ok(())
}

#[test]
fn repeated_shared_key_references_require_one_target() -> Result<(), Box<dyn std::error::Error>> {
    let (before, after) = STATEMENT
        .rsplit_once("</KeyInfo>")
        .ok_or("missing KeyInfo")?;
    let with_reference = |id: &str, children: &str| {
        format!(
            r##"{before}<RetrievalMethod URI="#{id}" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey">{children}</RetrievalMethod></KeyInfo>{after}"##
        )
    };
    let session = finish(&with_reference("shared", ""), "", 4, false)??;
    assert_eq!(
        session.attributes().as_slice().last(),
        Some(&Attribute::text("role", ["role-value"]))
    );
    for statement in [
        with_reference("other", ""),
        with_reference("shared", "<Transforms/>"),
    ] {
        assert!(matches!(
            finish(&statement, "", 4, false)?,
            Err(crate::SamlError::Crypto { .. })
        ));
    }
    Ok(())
}
