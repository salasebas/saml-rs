use super::*;
use crate::constants::{
    data_encryption_algorithm::{AES_256, AES_256_GCM},
    key_encryption_algorithm::RSA_OAEP_MGF1P,
};
use crate::crypto::keys::read_private_key;
use crate::error::ResourceLimit;
use crate::flow::MessageAuthentication;
use crate::tests::{with_nested_entities, within_a_minute};
use crate::xml::XmlLimits;

const KEY: &str = include_str!("../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const LATIN1_DECLARATION: &str = r#" xmlns:a="encoding='iso-8859-1'""#;
/// `josé` in UTF-8, read as ISO-8859-1.
const MISREAD: &str = "jos\u{c3}\u{a9}";

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Decrypted = Result<Option<String>, SamlError>;

fn encrypted_data(algorithm: &str, plaintext: &str) -> Result<String, SamlError> {
    encrypt::EncryptionRecipient::new([CERT], algorithm, RSA_OAEP_MGF1P.into())
        .encrypt_first(plaintext.as_bytes())
        .map(|(_, data)| data)
}

/// Each message that carries an encrypted element, decrypted by its entry
/// point. `None` stands for an identifier that stays unread.
fn decrypt_everywhere(
    declarations: &str,
    data: impl Fn(&str) -> Result<String, SamlError>,
) -> Result<Vec<(&'static str, Decrypted)>, SamlError> {
    let keys = [read_private_key(KEY, None)?];
    let options = AssertionDecryptionOptions {
        authentication: MessageAuthentication::Authenticated,
        ..AssertionDecryptionOptions::default()
    };
    let limits = XmlLimits::default();
    let wrap = |root: &str, body: &str| {
        format!(
            "<{root}{declarations} xmlns:saml=\"{}\" xmlns:samlp=\"{}\">{body}</{root}>",
            namespace::ASSERTION,
            namespace::PROTOCOL
        )
    };
    let encrypted_id = format!(
        "<saml:EncryptedID>{}</saml:EncryptedID>",
        data("saml:NameID")?
    );
    let subject = format!("<saml:Subject>{encrypted_id}</saml:Subject>");
    let manage = wrap(
        "samlp:ManageNameIDRequest",
        &format!(
            "{encrypted_id}<samlp:NewEncryptedID>{}</samlp:NewEncryptedID>",
            data("samlp:NewID")?
        ),
    );
    let elements = |assertion: &str| {
        decrypt_assertion_elements(
            assertion,
            &keys,
            options,
            limits,
            AssertionElementEncryption::default(),
        )
        .map(Some)
    };
    Ok(vec![
        (
            "EncryptedAssertion",
            decrypt_assertion_with_limits(
                &wrap(
                    "samlp:Response",
                    &format!(
                        "<saml:EncryptedAssertion>{}</saml:EncryptedAssertion>",
                        data("saml:Assertion")?
                    ),
                ),
                &keys[0],
                options,
                limits,
            )
            .map(|(response, _)| Some(response)),
        ),
        (
            "EncryptedID in an assertion",
            elements(&wrap("saml:Assertion", &subject)),
        ),
        (
            "EncryptedAttribute",
            elements(&wrap(
                "saml:Assertion",
                &format!(
                    "<saml:AttributeStatement><saml:EncryptedAttribute>{}</saml:EncryptedAttribute></saml:AttributeStatement>",
                    data("saml:Attribute")?
                ),
            )),
        ),
        (
            "EncryptedID in an AuthnRequest",
            decrypt_authn_request_encrypted_id(
                &wrap("samlp:AuthnRequest", &subject),
                &[KEY.into()],
                options,
                limits,
            ),
        ),
        (
            "EncryptedID in a LogoutRequest",
            decrypt_logout_request_encrypted_id(
                &wrap("samlp:LogoutRequest", &encrypted_id),
                &keys,
                options,
                limits,
            )
            .and_then(|content| match content {
                LogoutRequestEncryptedId::Decrypted(xml) => Ok(Some(xml)),
                LogoutRequestEncryptedId::Unread => Ok(None),
                LogoutRequestEncryptedId::Malformed(error) => Err(error),
            }),
        ),
        (
            "EncryptedID in a ManageNameIDRequest",
            decrypt_root_child(&manage, MANAGED_NAME_ID, &keys, options, limits).map(Some),
        ),
        (
            "EncryptedID in a NameIDMappingRequest",
            decrypt_root_child(
                &wrap("samlp:NameIDMappingRequest", &encrypted_id),
                MAPPING_SOURCE,
                &keys,
                options,
                limits,
            )
            .map(Some),
        ),
        (
            "NewEncryptedID",
            decrypt_root_child(&manage, NEW_ID, &keys, options, limits).map(Some),
        ),
    ])
}

/// A requested subject and a logout identifier stay unread. Every other element
/// returns the error of the check that refused it.
#[track_caller]
fn assert_refused(message: &str, result: &Decrypted, expected: impl Fn(&SamlError) -> bool) {
    let refused = match message {
        "EncryptedID in an AuthnRequest" | "EncryptedID in a LogoutRequest" => {
            matches!(result, Ok(None))
        }
        _ => matches!(result, Err(error) if expected(error)),
    };
    assert!(refused, "{message}: {result:?}");
}

fn element(name: &str, attributes: &str, content: &str) -> String {
    format!(
        "<{name} xmlns:saml=\"{}\" xmlns:samlp=\"{}\"{attributes}>{content}</{name}>",
        namespace::ASSERTION,
        namespace::PROTOCOL
    )
}

#[test]
fn an_encoding_named_outside_the_ciphertext_does_not_change_the_plaintext() -> TestResult {
    for algorithm in [AES_256_GCM, AES_256] {
        let results = decrypt_everywhere(LATIN1_DECLARATION, |name| {
            encrypted_data(algorithm, &element(name, "", MISREAD))
        })?;
        for (message, result) in results {
            let xml = result?.ok_or(message)?;
            assert!(xml.contains(&format!(">{MISREAD}</")), "{message}: {xml}");
        }
    }
    Ok(())
}

/// bergshamra rewrites line ends and empty elements when it parses content.
#[test]
fn only_the_local_reader_parses_the_plaintext() -> TestResult {
    const CONTENT: &str = "alice\r\n<x a='1' ></x >";
    for (message, result) in decrypt_everywhere("", |name| {
        encrypted_data(AES_256_GCM, &element(name, "", CONTENT))
    })? {
        let xml = result?.ok_or(message)?;
        assert!(xml.contains(&format!(">{CONTENT}</")), "{message}: {xml}");
    }
    Ok(())
}

/// bergshamra converts a plaintext that names ISO-8859-1 in its first 200 bytes.
#[test]
fn a_plaintext_that_bergshamra_may_convert_is_refused() -> TestResult {
    const LATIN1: &str = "encoding='iso-8859-1'";
    let naming_at = |name: &str, end: usize, content: &str| {
        let start = element(name, " Format=\"", "");
        let start = start
            .find(" Format=\"")
            .map_or(0, |at| at + " Format=\"".len());
        let padding = " ".repeat(end - start - LATIN1.len());
        element(name, &format!(" Format=\"{padding}{LATIN1}\""), content)
    };
    for (end, content, readable) in [
        (200, MISREAD, false),
        (201, MISREAD, true),
        (200, "jose", true),
    ] {
        for (message, result) in decrypt_everywhere("", |name| {
            encrypted_data(AES_256_GCM, &naming_at(name, end, content))
        })? {
            if readable {
                let xml = result?.ok_or(message)?;
                assert!(xml.contains(&format!(">{content}</")), "{message}: {xml}");
            } else {
                assert_refused(
                    message,
                    &result,
                    |error| matches!(error, SamlError::Crypto { message, .. } if message.contains("ISO-8859-1")),
                );
            }
        }
    }
    let quoted = element("saml:NameID", " Format='encoding=\"ISO-8859-1\"'", MISREAD);
    let assertion = element(
        "saml:Assertion",
        "",
        &format!(
            "<saml:Subject><saml:EncryptedID>{}</saml:EncryptedID></saml:Subject>",
            encrypted_data(AES_256_GCM, &quoted)?
        ),
    );
    let result = decrypt_assertion_elements(
        &assertion,
        &[read_private_key(KEY, None)?],
        AssertionDecryptionOptions::default(),
        XmlLimits::default(),
        AssertionElementEncryption::default(),
    );
    assert!(
        matches!(&result, Err(SamlError::Crypto { message, .. }) if message.contains("ISO-8859-1")),
        "{result:?}"
    );
    Ok(())
}

const ELEMENT: &str = r#" Type="http://www.w3.org/2001/04/xmlenc#Element""#;

fn refused_as_not_the_expected_element(error: &SamlError) -> bool {
    matches!(error, SamlError::ProtocolProfile(reason) if reason.contains("must carry one"))
}

#[test]
fn content_that_does_not_declare_xml_is_not_read() -> TestResult {
    for (declared, readable) in [
        ("", true),
        (r#" Type="http://www.w3.org/2001/04/xmlenc#Content""#, true),
        (r#" MimeType="text/xml""#, true),
        (r#" MimeType="text/plain""#, false),
        (r#" Type="""#, true),
        (r#" Type="" MimeType="text/plain""#, false),
        (r#" Type="urn:example:octets""#, false),
        (
            r#" Type="urn:example:octets" xmlns:o="urn:example:other" o:Type="http://www.w3.org/2001/04/xmlenc#Element""#,
            false,
        ),
        (
            r#" Type="http://www.w3.org/2001/04/xmlenc#Element" xmlns:Type="urn:example:other" Type:MimeType="text/plain""#,
            true,
        ),
    ] {
        let results = decrypt_everywhere("", |name| {
            let data = encrypted_data(AES_256_GCM, &element(name, "", "alice"))?;
            assert_eq!(data.matches(ELEMENT).count(), 1);
            Ok(data.replacen(ELEMENT, declared, 1))
        })?;
        for (message, result) in results {
            if readable {
                assert!(result?.is_some(), "{message}:{declared}");
            } else {
                assert_refused(message, &result, refused_as_not_the_expected_element);
            }
        }
    }
    Ok(())
}

/// bergshamra returns content that does not declare XML without its encrypted
/// element, so the element around the expected one would be read in its place.
#[test]
fn an_element_around_the_expected_one_is_not_read_as_the_encrypted_element() -> TestResult {
    for declared in [r#" MimeType="text/plain""#, r#" Type="urn:example:octets""#] {
        let results = decrypt_everywhere("", |name| {
            let around = format!("<x>{}</x>", element(name, "", "alice"));
            let data = encrypted_data(AES_256_GCM, &around)?;
            assert_eq!(data.matches(ELEMENT).count(), 1);
            Ok(data.replacen(ELEMENT, declared, 1))
        })?;
        for (message, result) in results {
            assert_refused(message, &result, refused_as_not_the_expected_element);
        }
    }
    Ok(())
}

/// A parser that expands entities needs 2^40 steps to read the plaintext.
#[test]
fn no_parser_expands_the_entities_of_a_plaintext() -> TestResult {
    let results = within_a_minute(|| {
        decrypt_everywhere("", |name| {
            encrypted_data(
                AES_256_GCM,
                &with_nested_entities(name, &element(name, "", "alice&e40;")),
            )
        })
    })??;
    for (message, result) in results {
        assert_refused(
            message,
            &result,
            |error| matches!(error, SamlError::Xml { message, .. } if message == "DOCTYPE is not allowed"),
        );
    }
    Ok(())
}

#[test]
fn a_plaintext_over_the_attribute_limit_is_refused() -> TestResult {
    let attributes: String = (0..100).map(|index| format!(" a{index}=\"\"")).collect();
    for (message, result) in decrypt_everywhere("", |name| {
        encrypted_data(AES_256_GCM, &element(name, &attributes, "alice"))
    })? {
        assert_refused(message, &result, |error| {
            matches!(
                error,
                SamlError::LimitExceeded {
                    limit: ResourceLimit::XmlAttributesPerElement,
                    ..
                }
            )
        });
    }
    Ok(())
}
