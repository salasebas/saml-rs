use super::*;
use saml_rs::config::{
    AssertionElementEncryption, AttributeEncryptionPolicy, IdentifierEncryptionPolicy,
};
use saml_rs::crypto::enc::{encrypt_assertion_elements, EncryptionRecipient};

const MAIL_ATTRIBUTE: &str = concat!(
    "<saml:AttributeStatement><saml:Attribute Name=\"mail\">",
    "<saml:AttributeValue>alice@example.com</saml:AttributeValue>",
    "</saml:Attribute></saml:AttributeStatement>",
);

fn solicited_and_unsolicited() -> Result<[Exchange; 2], Box<dyn std::error::Error>> {
    let unsolicited = Exchange {
        sp: decrypting_sp(
            AcsEndpoint::post(SP_ACS_POST)?.with_default(),
            SpValidationPolicy::default(),
            XmlPolicy::default(),
        )?,
        ..exchange_for(SpValidationPolicy::default(), true)?
    };
    Ok([post_exchange(SpValidationPolicy::default())?, unsolicited])
}

fn two_assertion_ids(xml: &str) -> Result<[String; 2], Box<dyn std::error::Error>> {
    <[String; 2]>::try_from(assertion_ids(xml)?)
        .map_err(|ids| format!("expected two assertions, got {ids:?}").into())
}

fn accept_recording(
    exchange: &Exchange,
    xml: &str,
    cache: &mut RecordingReplayCache,
) -> Result<SsoSession, Box<dyn std::error::Error>> {
    accept_with(
        exchange,
        xml,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(cache)),
    )
}

fn evidence(session: &SsoSession) -> Vec<(&str, VerifiedXmlSignatureCoverage)> {
    session
        .verified_xml_signatures()
        .iter()
        .map(|signature| (signature.algorithm_uri(), signature.coverage()))
        .collect()
}

fn first_assertion_copied_last(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let end_tag = "</saml:Assertion>";
    let end = xml[start..].find(end_tag).ok_or("unterminated assertion")? + start + end_tag.len();
    let insert_at = xml
        .rfind("</samlp:Response>")
        .ok_or("missing response end")?;
    let mut copied = xml.to_string();
    copied.insert_str(insert_at, &xml[start..end]);
    Ok(copied)
}

fn without_last_authn_statement(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let assertion = xml.rfind("<saml:Assertion").ok_or("missing assertion")?;
    let start = xml[assertion..]
        .find("<saml:AuthnStatement")
        .ok_or("missing AuthnStatement")?
        + assertion;
    let end_tag = "</saml:AuthnStatement>";
    let end = xml[start..]
        .find(end_tag)
        .ok_or("unterminated AuthnStatement")?
        + start
        + end_tag.len();
    let mut without = xml.to_string();
    without.replace_range(start..end, "");
    Ok(without)
}

fn with_encrypted_identifiers_and_attributes(
    xml: &str,
    data_algorithm: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let end_tag = "</saml:AuthnStatement>";
    let with_attributes = xml.replace(end_tag, &format!("{end_tag}{MAIL_ATTRIBUTE}"));
    let encrypted = encrypt_assertion_elements(
        &with_attributes,
        &EncryptionRecipient::new([CERT], data_algorithm, RSA_OAEP_MGF1P.into()),
        AssertionElementEncryption {
            identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
            attributes: AttributeEncryptionPolicy::EncryptAttributes,
        },
    )?;
    assert_eq!(encrypted.matches("</saml:EncryptedID>").count(), 2);
    assert_eq!(encrypted.matches("</saml:EncryptedAttribute>").count(), 2);
    assert!(!encrypted.contains("alice@example.com"));
    Ok(encrypted)
}

fn encrypted_identifiers(
    xml: &str,
    recipient_cert: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    Ok(encrypt_assertion_elements(
        xml,
        &EncryptionRecipient::new([recipient_cert], AES_128_GCM, RSA_OAEP_MGF1P.into()),
        AssertionElementEncryption {
            identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
            ..AssertionElementEncryption::default()
        },
    )?)
}

fn first_assertion_range(xml: &str) -> Result<std::ops::Range<usize>, Box<dyn std::error::Error>> {
    let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let end_tag = "</saml:Assertion>";
    let end = xml[start..].find(end_tag).ok_or("unterminated assertion")? + start + end_tag.len();
    Ok(start..end)
}

fn with_first_identifier_for_another_recipient(
    exchange: &Exchange,
) -> Result<String, Box<dyn std::error::Error>> {
    let plaintext = two_assertions(exchange)?;
    let encrypted = with_encrypted_identifiers_and_attributes(&plaintext, AES_128_GCM)?;
    let donor = encrypted_identifiers(&plaintext, OTHER_RECIPIENT_CERT)?;
    let mut altered = encrypted.clone();
    altered.replace_range(
        first_assertion_range(&encrypted)?,
        &donor[first_assertion_range(&donor)?],
    );
    Ok(altered)
}

#[test]
fn an_unsigned_response_whose_plaintext_and_encrypted_assertions_are_each_signed_is_accepted(
) -> Result<(), Box<dyn std::error::Error>> {
    for exchange in solicited_and_unsolicited()? {
        let plaintext = two_assertions(&exchange)?;
        let [encrypted_id, plaintext_id] = two_assertion_ids(&plaintext)?;
        let encrypted_signed = encrypt_first(
            &sign_first_assertion(&plaintext, RSA_SHA384)?,
            AES_128_GCM,
            CERT,
        )?;
        let each_signed = sign_first_assertion(&encrypted_signed, RSA_SHA512)?;
        let [encrypted_first, plaintext_first] = both_orders(&each_signed)?;
        for (xml, consumed_id, consumed_algorithm) in [
            (encrypted_first, &encrypted_id, RSA_SHA384),
            (plaintext_first, &plaintext_id, RSA_SHA512),
        ] {
            assert_eq!(xml.matches("</ds:Signature>").count(), 1);
            let mut cache = RecordingReplayCache::default();
            let session = accept_recording(&exchange, &xml, &mut cache)?;
            assert_eq!(session.assertion_id().as_str(), consumed_id.as_str());
            assert_eq!(
                evidence(&session),
                [(
                    consumed_algorithm,
                    VerifiedXmlSignatureCoverage::ConsumedAssertion
                )]
            );
            for id in [&encrypted_id, &plaintext_id] {
                if !cache.seen.contains_key(&format!("assertion_id:{id}")) {
                    return Err(format!("assertion {id} was not replay-recorded").into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn an_unsigned_mixed_response_is_rejected_when_a_signed_assertion_is_moved_or_repeated(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let plaintext = two_assertions(&exchange)?;

    let moved_into_encryption = sign_and_encrypt_first(&plaintext, AES_128_GCM)?;
    assert!(!moved_into_encryption.contains("<ds:Signature"));

    let signed = sign_first_assertion(
        &strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?,
        RSA_SHA256,
    )?;
    let encrypted_copy = encrypt_first(&first_assertion_copied_last(&signed)?, AES_128_GCM, CERT)?;
    assert_eq!(encrypted_copy.matches("</ds:Signature>").count(), 1);

    for xml in both_orders(&moved_into_encryption)?
        .into_iter()
        .chain(both_orders(&encrypted_copy)?)
    {
        expect_error(accept(&exchange, &xml), |error| {
            matches!(error, SamlError::PotentialWrappingAttack)
        })?;
    }
    Ok(())
}

#[test]
fn an_unsigned_mixed_response_is_not_decrypted_when_its_encrypted_assertion_uses_cbc(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let encrypted_for_another_recipient = encrypt_first(
        &sign_first_assertion(&two_assertions(&exchange)?, RSA_SHA256)?,
        AES_256,
        OTHER_RECIPIENT_CERT,
    )?;
    let each_signed = sign_first_assertion(&encrypted_for_another_recipient, RSA_SHA256)?;
    for xml in both_orders(&each_signed)? {
        expect_error(accept(&exchange, &xml), |error| {
            matches!(error, SamlError::SignedReferenceMismatch)
        })?;
    }
    Ok(())
}

#[cfg(feature = "crypto-legacy-algorithms")]
#[test]
fn an_unsigned_mixed_response_is_not_decrypted_when_its_encrypted_assertion_uses_rsa15(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::key_encryption_algorithm::RSA_1_5;

    let exchange = post_exchange(SpValidationPolicy::default())?;
    let encrypted_for_another_recipient = encrypt_assertion(
        &sign_first_assertion(&two_assertions(&exchange)?, RSA_SHA256)?,
        OTHER_RECIPIENT_CERT,
        AES_128_GCM,
        RSA_1_5,
        "saml",
    )?;
    let each_signed = sign_first_assertion(&encrypted_for_another_recipient, RSA_SHA256)?;
    for xml in both_orders(&each_signed)? {
        expect_error(
            accept(&exchange, &xml),
            |error| matches!(error, SamlError::Unsupported(message) if message.contains(RSA_1_5)),
        )?;
    }
    Ok(())
}

#[test]
fn the_encrypted_elements_of_each_signed_assertion_of_an_unsigned_response_are_decrypted(
) -> Result<(), Box<dyn std::error::Error>> {
    for exchange in solicited_and_unsolicited()? {
        for data_algorithm in [AES_128_GCM, AES_256] {
            let encrypted = with_encrypted_identifiers_and_attributes(
                &two_assertions(&exchange)?,
                data_algorithm,
            )?;
            let [_, consumed_id] = two_assertion_ids(&encrypted)?;
            let first_signed = sign_first_assertion(&encrypted, RSA_SHA256)?;
            let each_signed =
                sign_first_assertion(&move_last_assertion_first(&first_signed)?, RSA_SHA256)?;
            assert_eq!(each_signed.matches("</ds:Signature>").count(), 2);

            let session = accept(&exchange, &each_signed)?;

            assert_eq!(session.assertion_id().as_str(), consumed_id);
            assert_eq!(
                session.name_id().ok_or("missing NameID")?.value(),
                "alice@example.com"
            );
            assert_eq!(
                session.attributes().first_value("mail"),
                Some(&saml_rs::AttributeValue::new("alice@example.com"))
            );
        }

        let sibling_for_another_recipient = with_first_identifier_for_another_recipient(&exchange)?;
        let first_signed = sign_first_assertion(&sibling_for_another_recipient, RSA_SHA256)?;
        let each_signed =
            sign_first_assertion(&move_last_assertion_first(&first_signed)?, RSA_SHA256)?;
        expect_error(accept(&exchange, &each_signed), |error| {
            matches!(error, SamlError::Crypto { .. })
        })?;
    }
    Ok(())
}

#[test]
fn encrypted_elements_are_not_decrypted_when_another_assertion_of_an_unsigned_response_is_unsigned(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let unsigned_for_another_recipient = with_first_identifier_for_another_recipient(&exchange)?;
    let last_signed = sign_first_assertion(
        &move_last_assertion_first(&unsigned_for_another_recipient)?,
        RSA_SHA256,
    )?;
    for xml in [
        last_signed.clone(),
        move_last_assertion_first(&last_signed)?,
    ] {
        assert_eq!(xml.matches("</ds:Signature>").count(), 1);
        expect_error(accept(&exchange, &xml), |error| {
            matches!(error, SamlError::PotentialWrappingAttack)
        })?;
    }
    Ok(())
}

#[test]
fn selected_identifier_encryption_applies_to_each_signed_assertion_of_an_unsigned_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut xml = XmlPolicy::default();
    xml.encryption.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers;
    let exchange = Exchange {
        sp: decrypting_sp(
            AcsEndpoint::post(SP_ACS_POST)?.with_default(),
            SpValidationPolicy::default(),
            xml,
        )?,
        ..exchange_for(SpValidationPolicy::default(), false)?
    };
    let plaintext = two_assertions(&exchange)?;
    let sign_each = |xml: &str| -> Result<String, Box<dyn std::error::Error>> {
        let first_signed = sign_first_assertion(xml, RSA_SHA256)?;
        sign_first_assertion(&move_last_assertion_first(&first_signed)?, RSA_SHA256)
    };

    let session = accept(
        &exchange,
        &sign_each(&encrypted_identifiers(&plaintext, CERT)?)?,
    )?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );

    expect_error(accept(&exchange, &sign_each(&plaintext)?), |error| {
        matches!(
            error,
            SamlError::EncryptionRequired {
                element: "NameID",
                ..
            }
        )
    })
}

#[test]
fn a_service_provider_without_a_decryption_key_reads_no_encrypted_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    for unsolicited in [false, true] {
        let exchange = exchange_for(SpValidationPolicy::default(), unsolicited)?;
        let plaintext = two_assertions(&exchange)?;
        let [encrypted_id, plaintext_id] = two_assertion_ids(&plaintext)?;
        let mixed =
            sign_first_assertion(&encrypt_first(&plaintext, AES_128_GCM, CERT)?, RSA_SHA256)?;
        for xml in both_orders(&mixed)? {
            let mut cache = RecordingReplayCache::default();
            let session = accept_recording(&exchange, &xml, &mut cache)?;
            assert_eq!(session.assertion_id().as_str(), plaintext_id);
            assert!(cache
                .seen
                .contains_key(&format!("assertion_id:{plaintext_id}")));
            assert!(!cache
                .seen
                .contains_key(&format!("assertion_id:{encrypted_id}")));
        }

        let only_encrypted_authenticates = sign_first_assertion(
            &encrypt_first(
                &without_last_authn_statement(&plaintext)?,
                AES_128_GCM,
                CERT,
            )?,
            RSA_SHA256,
        )?;
        expect_error(accept(&exchange, &only_encrypted_authenticates), |error| {
            matches!(error, SamlError::ProtocolProfile(_))
        })?;
    }
    Ok(())
}
