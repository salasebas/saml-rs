#[cfg(all(test, not(feature = "crypto-fips")))]
mod content_tests;
mod decrypt;
mod encrypt;
mod policy;
mod work;
#[cfg(all(test, not(feature = "crypto-fips")))]
mod work_tests;

use std::ops::Range;

use crate::config::{
    AssertionElementEncryption, AttributeEncryptionPolicy, IdentifierEncryptionPolicy,
};
use crate::constants::namespace;
use crate::error::{crypto_err, SamlError};
use bergshamra::c14n::{canonicalize_doc_to, C14nMode};
use bergshamra::xml::{Document as XmlDocument, NodeId, NodeSet};

#[cfg(all(test, not(feature = "crypto-fips")))]
pub(crate) use decrypt::decrypt_assertion_with_limits;
pub(crate) use decrypt::AssertionDecryptionOptions;
pub(crate) use decrypt::{
    carries_encrypted_assertion_elements, decrypt_assertion_elements,
    decrypt_assertions_with_limits, decrypt_authn_request_encrypted_id,
    decrypt_logout_request_encrypted_id, decrypt_root_child, LogoutRequestEncryptedId,
};
#[cfg(test)]
pub(crate) use encrypt::encrypt_assertion;
#[cfg(all(test, any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc")))]
pub(crate) use encrypt::KeyTransport;
pub(crate) use encrypt::{
    encrypt_assertion_elements, encrypt_assertion_with_key_transport,
    encrypt_logout_request_name_id, encrypt_root_children, EncryptionRecipient,
};
pub(crate) use policy::response_uses_cbc_encrypted_assertion;

const ENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const ENC11: &str = "http://www.w3.org/2009/xmlenc11#";

#[derive(Debug, Clone, Copy)]
pub(crate) struct EncryptedElementKind {
    namespace: &'static str,
    parent: &'static str,
    plaintext: &'static str,
    encrypted: &'static str,
    unsupported_plaintext: &'static [&'static str],
    /// A decrypted identifier without a non-whitespace value (Core §1.3.1) is
    /// read as one that does not decrypt, so a peer that changes CBC
    /// ciphertext into an empty identifier learns nothing (E93).
    requires_plaintext_value: bool,
}

const ENCRYPTED_ASSERTION: EncryptedElementKind = EncryptedElementKind {
    namespace: namespace::ASSERTION,
    parent: "Response",
    plaintext: "Assertion",
    encrypted: "EncryptedAssertion",
    unsupported_plaintext: &[],
    requires_plaintext_value: false,
};

const ENCRYPTED_ID: EncryptedElementKind = EncryptedElementKind {
    namespace: namespace::ASSERTION,
    parent: "Subject",
    plaintext: "NameID",
    encrypted: "EncryptedID",
    unsupported_plaintext: &["BaseID", "Assertion"],
    requires_plaintext_value: true,
};

const ENCRYPTED_ATTRIBUTE: EncryptedElementKind = EncryptedElementKind {
    namespace: namespace::ASSERTION,
    parent: "AttributeStatement",
    plaintext: "Attribute",
    encrypted: "EncryptedAttribute",
    unsupported_plaintext: &[],
    requires_plaintext_value: false,
};

const LOGOUT_REQUEST_ENCRYPTED_ID: EncryptedElementKind = EncryptedElementKind {
    namespace: namespace::ASSERTION,
    parent: "LogoutRequest",
    plaintext: "NameID",
    encrypted: "EncryptedID",
    unsupported_plaintext: &[],
    requires_plaintext_value: true,
};

pub(crate) const MAPPING_SOURCE: EncryptedElementKind = EncryptedElementKind {
    parent: "NameIDMappingRequest",
    ..MANAGED_NAME_ID
};

pub(crate) const MAPPED_NAME_ID: EncryptedElementKind = EncryptedElementKind {
    parent: "NameIDMappingResponse",
    ..MANAGED_NAME_ID
};

pub(crate) const MANAGED_NAME_ID: EncryptedElementKind = EncryptedElementKind {
    namespace: namespace::ASSERTION,
    parent: "ManageNameIDRequest",
    plaintext: "NameID",
    encrypted: "EncryptedID",
    unsupported_plaintext: &[],
    requires_plaintext_value: true,
};

/// SAML Core §3.6.1, as amended by Errata 05 E12: the new value a
/// `<ManageNameIDRequest>` carries.
pub(crate) const NEW_ID: EncryptedElementKind = EncryptedElementKind {
    namespace: namespace::PROTOCOL,
    parent: "ManageNameIDRequest",
    plaintext: "NewID",
    encrypted: "NewEncryptedID",
    unsupported_plaintext: &[],
    requires_plaintext_value: true,
};

fn selected_kinds(selection: AssertionElementEncryption) -> Vec<EncryptedElementKind> {
    let mut kinds = Vec::new();
    match selection.identifiers {
        IdentifierEncryptionPolicy::EncryptIdentifiers => kinds.push(ENCRYPTED_ID),
        IdentifierEncryptionPolicy::PlaintextIdentifiers => {}
    }
    match selection.attributes {
        AttributeEncryptionPolicy::EncryptAttributes => kinds.push(ENCRYPTED_ATTRIBUTE),
        AttributeEncryptionPolicy::PlaintextAttributes => {}
    }
    kinds
}

fn assertion_children<'d>(
    document: &'d XmlDocument<'_>,
    parent: NodeId,
    local_name: &'d str,
) -> impl Iterator<Item = NodeId> + 'd {
    document.children_iter(parent).filter(move |&child| {
        matches!(
            document.element_ns_id_and_local(child),
            Some((_, Some(namespace::ASSERTION), name)) if name == local_name
        )
    })
}

fn root_children(
    document: &XmlDocument<'_>,
    namespace: &'static str,
    local_name: &'static str,
) -> Result<Vec<NodeId>, SamlError> {
    let root = document
        .document_element()
        .ok_or_else(|| SamlError::xml("no document element"))?;
    Ok(document.child_elements_by_name_ns(root, namespace, local_name))
}

fn assertions(document: &XmlDocument<'_>) -> Result<Vec<NodeId>, SamlError> {
    let root = document
        .document_element()
        .ok_or_else(|| SamlError::xml("no document element"))?;
    if matches!(
        document.element_ns_id_and_local(root),
        Some((_, Some(namespace::ASSERTION), "Assertion"))
    ) {
        return Ok(vec![root]);
    }
    Ok(assertion_children(document, root, "Assertion").collect())
}

fn assertion_elements(
    document: &XmlDocument<'_>,
    parent: &'static str,
    name: &'static str,
) -> Result<Vec<NodeId>, SamlError> {
    let mut elements = Vec::new();
    for assertion in assertions(document)? {
        for parent in assertion_children(document, assertion, parent) {
            elements.extend(assertion_children(document, parent, name));
        }
    }
    Ok(elements)
}

fn node_range(document: &XmlDocument<'_>, node: NodeId) -> Result<Range<usize>, SamlError> {
    document
        .node_range(node)
        .ok_or_else(|| SamlError::xml("element has no source range"))
}

fn namespace_complete(document: &XmlDocument<'_>, element: NodeId) -> Result<Vec<u8>, SamlError> {
    canonical_nodes(
        document,
        &NodeSet::tree_without_comments(element, document),
        0,
    )
}

#[cfg(test)]
thread_local! {
    static CANONICALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn canonical_nodes(
    document: &XmlDocument<'_>,
    nodes: &NodeSet,
    capacity: usize,
) -> Result<Vec<u8>, SamlError> {
    #[cfg(test)]
    CANONICALIZATIONS.set(CANONICALIZATIONS.get() + 1);
    let mut output = Vec::with_capacity(capacity);
    canonicalize_doc_to(
        document,
        C14nMode::Inclusive,
        Some(nodes),
        &[] as &[&str],
        &mut output,
    )
    .map_err(crypto_err)?;
    Ok(output)
}

struct Spliced {
    xml: String,
    replacement_ranges: Vec<Range<usize>>,
}

fn splice(xml: &str, replacements: &[(Range<usize>, impl AsRef<str>)]) -> Spliced {
    let mut order: Vec<usize> = (0..replacements.len()).collect();
    order.sort_by_key(|&index| replacements[index].0.start);
    let capacity = replacements
        .iter()
        .fold(xml.len(), |len, (range, replacement)| {
            len - range.len() + replacement.as_ref().len()
        });
    let mut output = String::with_capacity(capacity);
    let mut replacement_ranges = vec![0..0; replacements.len()];
    let mut cursor = 0;
    for index in order {
        let (range, replacement) = &replacements[index];
        output.push_str(&xml[cursor..range.start]);
        let start = output.len();
        output.push_str(replacement.as_ref());
        replacement_ranges[index] = start..output.len();
        cursor = range.end;
    }
    output.push_str(&xml[cursor..]);
    Spliced {
        xml: output,
        replacement_ranges,
    }
}

#[cfg(all(test, not(feature = "crypto-fips")))]
mod tests {
    use super::*;
    use crate::constants::data_encryption_algorithm::AES_256;
    use crate::constants::key_encryption_algorithm::RSA_OAEP_MGF1P;
    use crate::crypto::keys::read_private_key;
    use crate::xml::dom::XmlLimits;
    use bergshamra::{decrypt, EncContext, KeysManager};

    const SP_PRIVKEY: &str =
        include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    const SP_CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    const RESPONSE: &str = include_str!("../../tests/fixtures/misc/response.xml");

    #[test]
    fn encrypted_key_names_the_certificate_the_key_was_loaded_from(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let with_preamble = format!("Subject: CN=sp.example.com\n{SP_CERT}");
        let encrypted =
            encrypt_assertion(RESPONSE, &with_preamble, AES_256, RSA_OAEP_MGF1P, "saml")?;
        let named = format!(
            "<ds:X509Certificate>{}</ds:X509Certificate>",
            crate::util::normalize_cert_string(SP_CERT)
        );
        assert_eq!(encrypted.matches(&named).count(), 1, "{encrypted}");
        assert!(!encrypted.contains("Subject:"), "{encrypted}");
        Ok(())
    }

    #[test]
    fn encrypt_then_decrypt_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let start = RESPONSE
            .find("<saml:Assertion ")
            .ok_or("missing assertion")?;
        let end_tag = "</saml:Assertion>";
        let end = RESPONSE.find(end_tag).ok_or("missing assertion end")? + end_tag.len();
        let standalone = RESPONSE[start..end].replacen(
            "<saml:Assertion ",
            r#"<saml:Assertion xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" "#,
            1,
        );

        let encrypted = encrypt_assertion(RESPONSE, SP_CERT, AES_256, RSA_OAEP_MGF1P, "saml")?;
        let encrypted_data = only_encrypted_data(&encrypted)?;
        assert_eq!(
            encrypted.replacen(encrypted_data, "", 1),
            format!(
                r#"{}<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"></saml:EncryptedAssertion>{}"#,
                &RESPONSE[..start],
                &RESPONSE[end..]
            )
        );

        let key = read_private_key(SP_PRIVKEY, None)?;
        let (response, assertion) = decrypt_assertion_with_limits(
            &encrypted,
            &key,
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
        )?;
        assert_eq!(assertion, standalone);
        assert_eq!(
            response,
            format!("{}{standalone}{}", &RESPONSE[..start], &RESPONSE[end..])
        );
        Ok(())
    }

    #[test]
    fn decrypt_assertion_decrypts_every_encrypted_assertion(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let start = RESPONSE
            .find("<saml:Assertion ")
            .ok_or("missing assertion")?;
        let end_tag = "</saml:Assertion>";
        let end = RESPONSE.find(end_tag).ok_or("missing assertion end")? + end_tag.len();
        let assertion = &RESPONSE[start..end];
        let two = format!("{}{assertion}{}", &RESPONSE[..end], &RESPONSE[end..]);
        let first = encrypt_assertion(&two, SP_CERT, AES_256, RSA_OAEP_MGF1P, "saml")?;
        let encrypted = encrypt_assertion(&first, SP_CERT, AES_256, RSA_OAEP_MGF1P, "saml")?;
        assert_eq!(encrypted.matches("<saml:EncryptedAssertion").count(), 2);

        let key = read_private_key(SP_PRIVKEY, None)?;
        let (response, decrypted) = decrypt_assertion_with_limits(
            &encrypted,
            &key,
            AssertionDecryptionOptions::default(),
            crate::XmlLimits::default(),
        )?;
        assert!(!response.contains("EncryptedAssertion"));
        let standalone = assertion.replacen(
            "<saml:Assertion ",
            r#"<saml:Assertion xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" "#,
            1,
        );
        assert_eq!(response.matches(&standalone).count(), 2);
        assert_eq!(decrypted, standalone);
        Ok(())
    }

    #[test]
    fn a_blank_decrypted_identifier_does_not_decrypt() -> Result<(), Box<dyn std::error::Error>> {
        let keys = [read_private_key(SP_PRIVKEY, None)?];
        let options = AssertionDecryptionOptions::default();
        let limits = XmlLimits::default();
        let encrypted = |prefix: &str, name: &str, value: &str| {
            let namespace = if prefix == "samlp" {
                namespace::PROTOCOL
            } else {
                namespace::ASSERTION
            };
            let plaintext = format!(
                "<{prefix}:{name} xmlns:{prefix}=\"{namespace}\">{value}</{prefix}:{name}>"
            );
            encrypt::EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into())
                .encrypt_first(plaintext.as_bytes())
                .map(|(_, data)| data)
        };
        let wrap = |root: &str, body: &str| {
            format!(
                "<{root} xmlns:saml=\"{}\" xmlns:samlp=\"{}\">{body}</{root}>",
                namespace::ASSERTION,
                namespace::PROTOCOL
            )
        };
        for (value, readable) in [("", false), (" \t\r\n", false), ("alice", true)] {
            let name_id = format!(
                "<saml:EncryptedID>{}</saml:EncryptedID>",
                encrypted("saml", "NameID", value)?
            );
            let new_id = format!(
                "<samlp:NewEncryptedID>{}</samlp:NewEncryptedID>",
                encrypted("samlp", "NewID", value)?
            );
            let authn = decrypt_authn_request_encrypted_id(
                &wrap(
                    "samlp:AuthnRequest",
                    &format!("<saml:Subject>{name_id}</saml:Subject>"),
                ),
                &[SP_PRIVKEY.into()],
                AssertionDecryptionOptions {
                    authentication: crate::flow::MessageAuthentication::Authenticated,
                    ..options
                },
                limits,
            )?;
            let logout = decrypt_logout_request_encrypted_id(
                &wrap("samlp:LogoutRequest", &name_id),
                &keys,
                options,
                limits,
            )?;
            let manage = wrap("samlp:ManageNameIDRequest", &format!("{name_id}{new_id}"));
            let assertion = wrap(
                "saml:Assertion",
                &format!("<saml:Subject>{name_id}</saml:Subject>"),
            );
            let results = [
                authn.is_some(),
                matches!(logout, LogoutRequestEncryptedId::Decrypted(_)),
                decrypt_root_child(&manage, MANAGED_NAME_ID, &keys, options, limits).is_ok(),
                decrypt_root_child(&manage, NEW_ID, &keys, options, limits).is_ok(),
                decrypt_assertion_elements(&assertion, &keys, options, limits, encrypted_ids())
                    .is_ok(),
            ];
            assert_eq!(results, [readable; 5], "value {value:?}");
        }
        Ok(())
    }

    fn encrypted_ids() -> AssertionElementEncryption {
        AssertionElementEncryption {
            identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
            ..AssertionElementEncryption::default()
        }
    }

    fn only_encrypted_data(xml: &str) -> Result<&str, Box<dyn std::error::Error>> {
        let start = xml
            .find("<xenc:EncryptedData")
            .ok_or("missing EncryptedData")?;
        let end_tag = "</xenc:EncryptedData>";
        let end = xml.find(end_tag).ok_or("missing EncryptedData end")? + end_tag.len();
        Ok(&xml[start..end])
    }

    #[test]
    fn encrypted_id_plaintext_declares_the_namespaces_it_uses(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let encrypted = encrypt_assertion_elements(
            RESPONSE,
            &EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into()),
            encrypted_ids(),
        )?;
        assert!(encrypted.contains("<saml:Subject><saml:EncryptedID><xenc:EncryptedData"));

        let mut manager = KeysManager::new();
        manager.add_key(read_private_key(SP_PRIVKEY, None)?);
        let plaintext = decrypt(&EncContext::new(manager), only_encrypted_data(&encrypted)?)?;
        let document = uppsala::parse(&plaintext)?;
        let root = document.document_element().ok_or("no plaintext element")?;
        let name_id = document
            .element(root)
            .ok_or("plaintext is not an element")?;
        assert!(name_id.matches_name_ns(namespace::ASSERTION, "NameID"));
        assert_eq!(
            document.element_text(root),
            Some("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7")
        );
        Ok(())
    }

    fn response_with_encrypted_id_carrying(
        plaintext: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        response_with_encrypted_id_beside(plaintext, "")
    }

    fn response_with_encrypted_id_beside(
        plaintext: &str,
        beside: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let (_, encrypted_data) =
            EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into())
                .encrypt_first(plaintext.as_bytes())?;
        response_with_encrypted_id(&format!("{encrypted_data}{beside}"))
    }

    fn response_with_encrypted_id(content: &str) -> Result<String, Box<dyn std::error::Error>> {
        let start = RESPONSE.find("<saml:NameID").ok_or("missing NameID")?;
        let end_tag = "</saml:NameID>";
        let end = RESPONSE.find(end_tag).ok_or("missing NameID end")? + end_tag.len();
        Ok(format!(
            "{}<saml:EncryptedID>{content}</saml:EncryptedID>{}",
            &RESPONSE[..start],
            &RESPONSE[end..]
        ))
    }

    #[test]
    fn decrypted_name_id_preserves_character_data() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        for (xml, expected) in [
            ("<![CDATA[<b></b>]]>", "<b></b>"),
            ("<![CDATA[x <b /> y]]>", "x <b /> y"),
            ("alice>", "alice>"),
        ] {
            let encrypted = response_with_encrypted_id_carrying(&format!(
                r#"<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{xml}</saml:NameID>"#
            ))?;
            let decrypted = decrypt_assertion_elements(
                &encrypted,
                std::slice::from_ref(&key),
                AssertionDecryptionOptions::default(),
                XmlLimits::default(),
                encrypted_ids(),
            )?;
            let document = uppsala::parse(&decrypted)?;
            let name_id = document
                .descendants(document.root())
                .into_iter()
                .find(|&id| {
                    document.element(id).is_some_and(|element| {
                        element.matches_name_ns(namespace::ASSERTION, "NameID")
                    })
                })
                .ok_or("missing NameID")?;
            assert_eq!(document.element_text(name_id), Some(expected));
        }
        Ok(())
    }

    #[test]
    fn decrypted_assertion_preserves_signed_character_data(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::constants::signature_algorithm::RSA_SHA256;
        use crate::crypto::sign::sign_saml_xml;
        use crate::crypto::verify::verify_signature;

        let key = read_private_key(SP_PRIVKEY, None)?;
        let response = RESPONSE.replace(
            "_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7",
            "<![CDATA[<b></b>]]>",
        );
        let signed = sign_saml_xml(&response, false, &key, SP_CERT, RSA_SHA256, &[], None)?;
        let encrypted = encrypt_assertion(&signed, SP_CERT, AES_256, RSA_OAEP_MGF1P, "saml")?;
        let (decrypted, _) = decrypt_assertion_with_limits(
            &encrypted,
            &key,
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
        )?;
        let (verified, _) = verify_signature(&decrypted, &[SP_CERT.to_owned()])?;
        assert!(verified);
        Ok(())
    }

    #[test]
    fn encrypted_id_must_carry_a_name_id() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let decrypt = |xml: &str| {
            decrypt_assertion_elements(
                xml,
                std::slice::from_ref(&key),
                AssertionDecryptionOptions::default(),
                XmlLimits::default(),
                encrypted_ids(),
            )
        };

        let attribute = response_with_encrypted_id_carrying(
            "<saml:Attribute xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" Name=\"mail\"/>",
        )?;
        assert!(matches!(
            decrypt(&attribute),
            Err(SamlError::ProtocolProfile(message)) if message == "EncryptedID must carry one NameID"
        ));

        let base_id = response_with_encrypted_id_carrying(
            "<saml:BaseID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>",
        )?;
        assert!(matches!(decrypt(&base_id), Err(SamlError::Unsupported(_))));

        let assertion = response_with_encrypted_id_carrying(concat!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
            "ID=\"_inner\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">",
            "<saml:Issuer>https://idp.example.com/metadata</saml:Issuer></saml:Assertion>",
        ))?;
        assert!(matches!(
            decrypt(&assertion),
            Err(SamlError::Unsupported(message)) if message == "EncryptedID carrying Assertion is not supported"
        ));

        let two_elements = response_with_encrypted_id_carrying(
            "<saml:NameID>a</saml:NameID><saml:NameID>b</saml:NameID>",
        )?;
        assert!(matches!(
            decrypt(&two_elements),
            Err(SamlError::ProtocolProfile(message)) if message == "EncryptedID must carry one NameID"
        ));

        let name_id_and_key = response_with_encrypted_id_carrying(&format!(
            "<saml:NameID>a</saml:NameID><xenc:EncryptedKey xmlns:xenc=\"{ENC}\"/>"
        ))?;
        assert!(matches!(
            decrypt(&name_id_and_key),
            Err(SamlError::ProtocolProfile(message)) if message == "EncryptedID must carry one NameID"
        ));

        let key_only = response_with_encrypted_id_carrying(&format!(
            "<xenc:EncryptedKey xmlns:xenc=\"{ENC}\"/>"
        ))?;
        assert!(matches!(
            decrypt(&key_only),
            Err(SamlError::ProtocolProfile(message)) if message == "EncryptedID must carry one NameID"
        ));
        Ok(())
    }

    #[test]
    fn encrypted_id_holds_only_encrypted_data_and_encrypted_keys(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let plaintext_beside = response_with_encrypted_id_beside(
            &format!("<xenc:EncryptedKey xmlns:xenc=\"{ENC}\"/>"),
            "<saml:NameID>alice</saml:NameID>",
        )?;
        let result = decrypt_assertion_elements(
            &plaintext_beside,
            &[read_private_key(SP_PRIVKEY, None)?],
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
            encrypted_ids(),
        );
        assert!(
            matches!(
                &result,
                Err(SamlError::ProtocolProfile(message))
                    if message == "EncryptedID must contain one EncryptedData and only EncryptedKey after it"
            ),
            "{result:?}"
        );
        Ok(())
    }

    const CIPHER_REFERENCE: &str = concat!(
        "<xenc:CipherReference URI=\"#_ciphertext\"><xenc:Transforms>",
        "<ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" ",
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
        "</xenc:Transforms></xenc:CipherReference>",
    );
    const ALICE: &[u8] =
        b"<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">alice</saml:NameID>";

    fn is_cipher_reference_refusal(result: &Result<impl std::fmt::Debug, SamlError>) -> bool {
        matches!(result, Err(SamlError::Unsupported(message)) if message.contains("CipherReference"))
    }

    fn with_cipher_reference_inside(
        xml: &str,
        start: usize,
        owner_end: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let (open_tag, close_tag) = ("<xenc:CipherValue>", "</xenc:CipherValue>");
        let end = start
            + xml[start..]
                .find(close_tag)
                .ok_or("missing CipherValue end")?;
        let ciphertext = &xml[start + open_tag.len()..end];
        let after = end + close_tag.len();
        let owner_end = after + xml[after..].find(owner_end).ok_or("missing owner end")?;
        Ok(format!(
            "{}{CIPHER_REFERENCE}{}<xenc:EncryptionProperties><xenc:EncryptionProperty Id=\"_ciphertext\">{ciphertext}</xenc:EncryptionProperty></xenc:EncryptionProperties>{}",
            &xml[..start],
            &xml[after..owner_end],
            &xml[owner_end..]
        ))
    }

    fn decrypts_with_bergshamra(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
        let mut manager = KeysManager::new();
        manager.add_key(read_private_key(SP_PRIVKEY, None)?);
        Ok(decrypt(&EncContext::new(manager), xml)?)
    }

    #[test]
    fn cipher_reference_inside_the_encrypted_element_is_refused(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_, encrypted_data) =
            EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into())
                .encrypt_first(ALICE)?;
        let first_value = encrypted_data
            .find("<xenc:CipherValue>")
            .ok_or("missing CipherValue")?;
        let last_value = encrypted_data
            .rfind("<xenc:CipherValue>")
            .ok_or("missing CipherValue")?;
        let in_data =
            with_cipher_reference_inside(&encrypted_data, last_value, "</xenc:EncryptedData>")?;
        let in_key =
            with_cipher_reference_inside(&encrypted_data, first_value, "</xenc:EncryptedKey>")?;
        let in_peer_key = with_peer_key(&in_key)?;
        let rsa15_allowed = AssertionDecryptionOptions {
            allow_rsa15_key_transport_decryption: true,
            ..AssertionDecryptionOptions::default()
        };
        for (content, options) in [
            (&in_data, AssertionDecryptionOptions::default()),
            (&in_key, AssertionDecryptionOptions::default()),
            (&in_peer_key, AssertionDecryptionOptions::default()),
            (&in_data, rsa15_allowed),
        ] {
            let response = response_with_encrypted_id(content)?;
            let decrypted = decrypts_with_bergshamra(&response)?;
            assert!(decrypted.contains(">alice</saml:NameID>"), "{decrypted}");

            let result = decrypt_assertion_elements(
                &response,
                &[read_private_key(SP_PRIVKEY, None)?],
                options,
                XmlLimits::default(),
                encrypted_ids(),
            );
            assert!(is_cipher_reference_refusal(&result), "{result:?}");
        }
        Ok(())
    }

    #[test]
    fn logout_request_encrypted_id_with_a_cipher_reference_is_not_read(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let encrypted = encrypt_logout_request_name_id(
            LOGOUT_REQUEST,
            &EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into()),
        )?;
        let start = encrypted
            .rfind("<xenc:CipherValue>")
            .ok_or("missing CipherValue")?;
        let referencing = with_cipher_reference_inside(&encrypted, start, "</xenc:EncryptedData>")?;
        let decrypted = decrypts_with_bergshamra(&referencing)?;
        assert!(decrypted.contains(">alice</n:NameID>"), "{decrypted}");

        let result = decrypt_logout_request_encrypted_id(
            &referencing,
            &[read_private_key(SP_PRIVKEY, None)?],
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
        );
        assert!(
            matches!(result, Ok(LogoutRequestEncryptedId::Unread)),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn cipher_reference_to_ciphertext_outside_the_encrypted_id_does_not_decrypt(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_, encrypted_data) =
            EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into())
                .encrypt_first(ALICE)?;
        let (open_tag, close_tag) = ("<xenc:CipherValue>", "</xenc:CipherValue>");
        let start = encrypted_data
            .rfind(open_tag)
            .ok_or("missing CipherValue")?;
        let end = encrypted_data
            .rfind(close_tag)
            .ok_or("missing CipherValue end")?;
        let ciphertext = &encrypted_data[start + open_tag.len()..end];
        let referencing = format!(
            "{}{CIPHER_REFERENCE}{}",
            &encrypted_data[..start],
            &encrypted_data[end + close_tag.len()..]
        );
        let response = response_with_encrypted_id(&referencing)?.replacen(
            "<samlp:Status>",
            &format!(
                "<samlp:Extensions><x:Ciphertext xmlns:x=\"urn:example:ciphertext\" Id=\"_ciphertext\">{ciphertext}</x:Ciphertext></samlp:Extensions><samlp:Status>"
            ),
            1,
        );

        let whole_message = decrypts_with_bergshamra(&response)?;
        assert!(
            whole_message.contains(">alice</saml:NameID>"),
            "{whole_message}"
        );

        let result = decrypt_assertion_elements(
            &response,
            &[read_private_key(SP_PRIVKEY, None)?],
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
            encrypted_ids(),
        );
        assert!(is_cipher_reference_refusal(&result), "{result:?}");
        Ok(())
    }

    /// Move the inline `EncryptedKey` of `encrypted_data` beside it, linked by a
    /// `RetrievalMethod`: the SAML Core Errata 05 E43 peer placement.
    fn with_peer_key(encrypted_data: &str) -> Result<String, Box<dyn std::error::Error>> {
        let start = encrypted_data
            .find("<xenc:EncryptedKey>")
            .ok_or("missing EncryptedKey")?;
        let end_tag = "</xenc:EncryptedKey>";
        let end = encrypted_data
            .find(end_tag)
            .ok_or("missing EncryptedKey end")?
            + end_tag.len();
        let key = encrypted_data[start..end].replacen(
            "<xenc:EncryptedKey>",
            &format!("<xenc:EncryptedKey xmlns:xenc=\"{ENC}\" Id=\"_peer_key\">"),
            1,
        );
        let retrieval =
            format!("<ds:RetrievalMethod URI=\"#_peer_key\" Type=\"{ENC}EncryptedKey\"/>");
        Ok(format!(
            "{}{retrieval}{}{key}",
            &encrypted_data[..start],
            &encrypted_data[end..]
        ))
    }

    #[test]
    fn encrypted_id_resolves_a_peer_key_named_by_retrieval_method(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let encrypted = encrypt_assertion_elements(
            RESPONSE,
            &EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into()),
            encrypted_ids(),
        )?;
        let encrypted_data = only_encrypted_data(&encrypted)?;
        let peer = encrypted.replacen(encrypted_data, &with_peer_key(encrypted_data)?, 1);
        assert!(peer.contains("</xenc:EncryptedData><xenc:EncryptedKey"));

        let decrypted = decrypt_assertion_elements(
            &peer,
            &[read_private_key(SP_PRIVKEY, None)?],
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
            encrypted_ids(),
        )?;
        assert!(!decrypted.contains("EncryptedID"));
        assert!(decrypted.contains(">_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7</saml:NameID>"));
        Ok(())
    }

    #[test]
    fn encrypted_assertion_resolves_a_peer_key_named_by_retrieval_method(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let encrypted = encrypt_assertion(RESPONSE, SP_CERT, AES_256, RSA_OAEP_MGF1P, "saml")?;
        let encrypted_data = only_encrypted_data(&encrypted)?;
        let peer = encrypted.replacen(
            encrypted_data,
            &with_peer_key(encrypted_data)?.replacen(
                "<xenc:EncryptedKey",
                "<?pi?><xenc:EncryptedKey",
                1,
            ),
            1,
        );
        assert!(peer.contains("</xenc:EncryptedData><?pi?><xenc:EncryptedKey"));

        let (response, assertion) = decrypt_assertion_with_limits(
            &peer,
            &read_private_key(SP_PRIVKEY, None)?,
            AssertionDecryptionOptions::default(),
            crate::XmlLimits::default(),
        )?;
        assert!(assertion.starts_with("<saml:Assertion"));
        assert!(assertion.contains("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7"));
        assert!(response.contains(&assertion));
        assert!(!response.contains("EncryptedAssertion"));
        assert!(!response.contains("EncryptedKey"));
        Ok(())
    }

    const LOGOUT_REQUEST: &str = concat!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
        r#"ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">"#,
        r#"<n:Issuer xmlns:n="urn:oasis:names:tc:SAML:2.0:assertion">idp</n:Issuer>"#,
        r#"<n:NameID xmlns:n="urn:oasis:names:tc:SAML:2.0:assertion">alice</n:NameID>"#,
        r#"</samlp:LogoutRequest>"#,
    );

    #[test]
    fn encrypted_id_declares_the_namespace_of_its_prefix() -> Result<(), Box<dyn std::error::Error>>
    {
        let encrypted = encrypt_logout_request_name_id(
            LOGOUT_REQUEST,
            &EncryptionRecipient::new([SP_CERT], AES_256, RSA_OAEP_MGF1P.into()),
        )?;
        let document = uppsala::parse(&encrypted)?;
        if root_children(&document, namespace::ASSERTION, "EncryptedID")?.len() != 1 {
            return Err(format!("no assertion-namespace EncryptedID: {encrypted}").into());
        }
        let key = read_private_key(SP_PRIVKEY, None)?;
        let decrypted = decrypt_logout_request_encrypted_id(
            &encrypted,
            &[key],
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
        );
        assert!(
            matches!(
                &decrypted,
                Ok(LogoutRequestEncryptedId::Decrypted(xml)) if xml.contains(">alice</n:NameID>")
            ),
            "{decrypted:?}"
        );
        Ok(())
    }

    #[test]
    fn an_encrypted_element_carries_only_the_bindings_it_changes_from_its_parent(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = concat!(
            r#"<r:Root xmlns:r="urn:r" xmlns:a="urn:a" xmlns:b="urn:outer" xmlns="urn:default">"#,
            r#"<r:Wrapper xmlns:a="urn:&#97;" xmlns:b="urn:inner" xmlns:c="urn:c" "#,
            r#"xmlns:xml="http://www.w3.org/XML/1998/namespace" xmlns=""/></r:Root>"#,
        );
        let document = bergshamra::xml::uppsala::parse(xml)?;
        let root = document.document_element().ok_or("missing root")?;
        let wrapper = document.first_child(root).ok_or("missing wrapper")?;
        assert_eq!(
            decrypt::changed_bindings(&document, wrapper)?,
            [("b", "urn:inner"), ("c", "urn:c"), ("", "")]
        );
        Ok(())
    }

    #[cfg(feature = "crypto-legacy-algorithms")]
    #[test]
    fn decrypt_refuses_rsa15_key_transport_unless_selected(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::constants::key_encryption_algorithm::RSA_1_5;

        let embedded = encrypt_assertion(RESPONSE, SP_CERT, AES_256, RSA_1_5, "saml")?;
        let encrypted_data = only_encrypted_data(&embedded)?;
        let peer = embedded.replacen(encrypted_data, &with_peer_key(encrypted_data)?, 1);
        let key = read_private_key(SP_PRIVKEY, None)?;
        for encrypted in [embedded.as_str(), peer.as_str()] {
            let refused = decrypt_assertion_with_limits(
                encrypted,
                &key,
                AssertionDecryptionOptions::default(),
                crate::XmlLimits::default(),
            );
            assert!(
                matches!(&refused, Err(SamlError::Unsupported(message)) if message.contains("rsa-1_5")),
                "{refused:?}"
            );

            let selected = AssertionDecryptionOptions {
                allow_rsa15_key_transport_decryption: true,
                ..AssertionDecryptionOptions::default()
            };
            let (_, assertion) = decrypt_assertion_with_limits(
                encrypted,
                &key,
                selected,
                crate::XmlLimits::default(),
            )?;
            assert!(assertion.contains("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7"));
        }
        Ok(())
    }
}
