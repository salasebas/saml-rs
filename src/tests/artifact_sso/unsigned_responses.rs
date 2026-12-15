use super::*;
use saml_rs::config::{AssertionElementEncryption, IdentifierEncryptionPolicy};
use saml_rs::constants::data_encryption_algorithm::AES_128_GCM;
use saml_rs::constants::key_encryption_algorithm::RSA_OAEP_MGF1P;
use saml_rs::crypto::enc::{encrypt_assertion_elements, EncryptionRecipient};
use saml_rs::crypto::encrypt_assertion;
use saml_rs::X509Credential;

const COPY_ID: &str = "_copied_assertion";

fn decrypting_parties() -> Result<Parties, SamlError> {
    let (idp, sp) = artifact_config_builders(
        AcsEndpoint::post(SP_ACS_POST)?.with_default(),
        AcsEndpoint::artifact(SP_ACS_ARTIFACT)?,
    )?;
    build_parties(
        idp.credentials(signing_credentials()),
        sp.credentials(
            signing_credentials().with_decryption_credential(X509Credential::new(
                CertificatePem::new(CERT),
                PrivateKeyPem::new(PRIVKEY),
            )),
        ),
    )
}

fn assertion_range(xml: &str, from: usize) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    let start = xml[from..]
        .find("<saml:Assertion")
        .ok_or("missing assertion")?
        + from;
    let end_tag = "</saml:Assertion>";
    let end = xml[start..].find(end_tag).ok_or("unterminated assertion")? + start + end_tag.len();
    Ok((start, end))
}

fn with_copy_last(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let (start, end) = assertion_range(xml, 0)?;
    let assertion = &xml[start..end];
    let id_at = assertion.find(" ID=\"").ok_or("missing assertion ID")? + " ID=\"".len();
    let id_end = assertion[id_at..].find('"').ok_or("unterminated ID")? + id_at;
    let copy = format!("{}{COPY_ID}{}", &assertion[..id_at], &assertion[id_end..]);
    let mut altered = xml.to_string();
    altered.insert_str(end, &copy);
    Ok(altered)
}

fn last_assertion_first(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let (first, first_end) = assertion_range(xml, 0)?;
    let (last, last_end) = assertion_range(xml, first_end)?;
    Ok(format!(
        "{}{}{}{}",
        &xml[..first],
        &xml[last..last_end],
        &xml[first..last],
        &xml[last_end..]
    ))
}

fn sign_first_assertion(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(PRIVKEY, None)?;
    Ok(sign_saml_xml(
        xml,
        false,
        &key,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

fn encrypt_first_assertion(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(encrypt_assertion(
        xml,
        CERT,
        AES_128_GCM,
        RSA_OAEP_MGF1P,
        "saml",
    )?)
}

fn sign_both(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    sign_first_assertion(&last_assertion_first(&sign_first_assertion(xml)?)?)
}

fn finish(
    parties: &Parties,
    shape: impl FnOnce(&str) -> Result<String, Box<dyn std::error::Error>>,
) -> Result<SsoSession, Box<dyn std::error::Error>> {
    let mut issued = IssuedArtifacts::expire_after(ARTIFACT_LIFETIME);
    let (pending, xml) = unsigned_response(parties, &mut issued)?;
    store_and_finish(parties, &pending, &shape(&xml)?, &mut issued)
}

#[test]
fn an_unsigned_artifact_response_mixing_assertions_needs_a_signature_on_each(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = decrypting_parties()?;

    let each_signed = finish(&parties, |xml| {
        encrypt_first_assertion(&sign_both(&with_copy_last(xml)?)?)
    })?;
    assert_eq!(each_signed.assertion_id().as_str(), COPY_ID);
    assert_eq!(each_signed.name_id().ok_or("missing NameID")?.value(), USER);

    let encrypted_unsigned = finish(&parties, |xml| {
        encrypt_first_assertion(&last_assertion_first(&sign_first_assertion(
            &with_copy_last(xml)?,
        )?)?)
    });
    assert!(matches!(
        saml_error(encrypted_unsigned),
        Some(SamlError::PotentialWrappingAttack)
    ));
    Ok(())
}

#[test]
fn an_unsigned_artifact_response_decrypts_the_identifier_of_each_signed_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = decrypting_parties()?;
    let session = finish(&parties, |xml| {
        let encrypted = encrypt_assertion_elements(
            &with_copy_last(xml)?,
            &EncryptionRecipient::new([CERT], AES_128_GCM, RSA_OAEP_MGF1P.into()),
            AssertionElementEncryption {
                identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
                ..AssertionElementEncryption::default()
            },
        )?;
        assert!(!encrypted.contains(USER));
        sign_both(&encrypted)
    })?;
    assert_eq!(session.assertion_id().as_str(), COPY_ID);
    assert_eq!(session.name_id().ok_or("missing NameID")?.value(), USER);
    Ok(())
}

#[test]
fn an_artifact_service_provider_without_a_decryption_key_reads_no_encrypted_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let session = finish(&parties, |xml| {
        encrypt_first_assertion(&last_assertion_first(&sign_first_assertion(
            &with_copy_last(xml)?,
        )?)?)
    })?;
    assert_ne!(session.assertion_id().as_str(), COPY_ID);
    assert_eq!(session.name_id().ok_or("missing NameID")?.value(), USER);
    Ok(())
}
