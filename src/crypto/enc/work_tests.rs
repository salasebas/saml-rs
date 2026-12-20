use super::*;
use crate::constants::{
    data_encryption_algorithm::AES_256_GCM, key_encryption_algorithm::RSA_OAEP_MGF1P,
};
use crate::crypto::document::parse_document;
use crate::crypto::keys::read_private_key;
use crate::flow::MessageAuthentication;
use crate::xml::XmlLimits;

const KEY: &str = include_str!("../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

#[test]
fn revealed_work_charges_only_encryption_elements_in_the_plaintext(
) -> Result<(), Box<dyn std::error::Error>> {
    let wrapper = format!(
        r#"<EncryptedAssertion xmlns:x="{ENC}" xmlns:k="http://www.w3.org/2009/xmlenc11#">
             <Assertion>
               <x:EncryptedData><x:EncryptedKey><k:DerivedKey/></x:EncryptedKey></x:EncryptedData>
               <DerivedKey xmlns="urn:other"/>
             </Assertion>
             <x:EncryptedKey/>
           </EncryptedAssertion>"#
    );
    assert_eq!(work::revealed_elements(&wrapper)?, 3);
    Ok(())
}

#[test]
fn unsigned_requested_subject_uses_the_canonicalized_data_algorithm(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_, data) = encrypt::EncryptionRecipient::new(
        [CERT],
        crate::constants::data_encryption_algorithm::AES_256,
        RSA_OAEP_MGF1P.into(),
    )
    .encrypt_first(
        b"<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">alice</saml:NameID>",
    )?;
    let shadowed = data.replacen(
        "<xenc:EncryptionMethod ",
        "<xenc:EncryptionMethod xmlns:other=\"urn:attributes\" other:Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\" ",
        1,
    );
    let request = format!("<samlp:AuthnRequest xmlns:samlp=\"{}\" xmlns:saml=\"{}\"><saml:Subject><saml:EncryptedID>{shadowed}</saml:EncryptedID></saml:Subject></samlp:AuthnRequest>", namespace::PROTOCOL, namespace::ASSERTION);
    assert!(decrypt_authn_request_encrypted_id(
        &request,
        &[KEY.into()],
        AssertionDecryptionOptions::default(),
        XmlLimits::default(),
    )?
    .is_none());
    assert!(decrypt_authn_request_encrypted_id(
        &request,
        &[KEY.into()],
        AssertionDecryptionOptions {
            authentication: MessageAuthentication::Authenticated,
            ..Default::default()
        },
        XmlLimits::default(),
    )?
    .is_some());
    Ok(())
}

#[test]
fn other_inbound_encrypted_elements_preflight_the_document(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_, data) = encrypt::EncryptionRecipient::new([CERT], AES_256_GCM, RSA_OAEP_MGF1P.into())
        .encrypt_first(
        b"<saml:NameID xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">alice</saml:NameID>",
    )?;
    let document = parse_document(&data)?;
    let key_info = document
        .descendants(document.root())
        .into_iter()
        .find(|node| {
            document
                .element(*node)
                .is_some_and(|element| element.matches_name_ns(ENC, "EncryptedKey"))
        })
        .ok_or("missing key")?;
    let key_xml = &data[node_range(&document, key_info)?];
    let crowded = data.replacen(key_xml, &key_xml.repeat(32), 1);
    let keys = [read_private_key(KEY, None)?];
    let limits = XmlLimits::default();
    let wrap = |root: &str, body: &str| {
        format!(
            "<{root} xmlns:saml=\"{}\" xmlns:samlp=\"{}\">{body}</{root}>",
            namespace::ASSERTION,
            namespace::PROTOCOL
        )
    };
    let encrypted_id = format!("<saml:EncryptedID>{crowded}</saml:EncryptedID>");
    let request = wrap(
        "samlp:AuthnRequest",
        &format!("<saml:Subject>{encrypted_id}</saml:Subject>"),
    );
    let logout = wrap("samlp:LogoutRequest", &encrypted_id);
    let manage = wrap(
        "samlp:ManageNameIDRequest",
        &format!("{encrypted_id}<samlp:NewEncryptedID>{crowded}</samlp:NewEncryptedID>"),
    );
    let assertion = wrap(
        "saml:Assertion",
        &format!("<saml:Subject>{encrypted_id}</saml:Subject>"),
    );
    let attribute = wrap("saml:Assertion", &format!("<saml:AttributeStatement><saml:EncryptedAttribute>{crowded}</saml:EncryptedAttribute></saml:AttributeStatement>"));
    for (maximum, exceeds) in [(16, true), (1, true), (128, false)] {
        let options = AssertionDecryptionOptions {
            max_decryption_work: maximum,
            ..AssertionDecryptionOptions::default()
        };
        for result in [
            decrypt_authn_request_encrypted_id(&request, &[KEY.into()], options, limits)
                .map(|_| ()),
            decrypt_logout_request_encrypted_id(&logout, &keys, options, limits).map(|_| ()),
            decrypt_root_child(&manage, MANAGED_NAME_ID, &keys, options, limits).map(|_| ()),
            decrypt_root_child(&manage, NEW_ID, &keys, options, limits).map(|_| ()),
            decrypt_assertion_elements(
                &assertion,
                &keys,
                options,
                limits,
                AssertionElementEncryption::default(),
            )
            .map(|_| ()),
            decrypt_assertion_elements(
                &attribute,
                &keys,
                options,
                limits,
                AssertionElementEncryption::default(),
            )
            .map(|_| ()),
        ] {
            assert_eq!(
                matches!(
                    result,
                    Err(SamlError::LimitExceeded {
                        limit: saml_rs::ResourceLimit::DecryptionWork,
                        ..
                    })
                ),
                exceeds,
                "inbound entry point did not honor the configured work allowance"
            );
        }
    }
    Ok(())
}

#[test]
fn shared_key_requires_an_unambiguous_xml_encryption_id() -> Result<(), Box<dyn std::error::Error>>
{
    let statement = include_str!("../../../tests/fixtures/shared-encrypted-key.xml");
    let key = read_private_key(KEY, None)?;
    for ambiguous in [
        statement.replacen(
            "<saml:AttributeStatement ",
            r#"<saml:AttributeStatement ds:id="shared" "#,
            1,
        ),
        statement.replace("Id=\"shared\"", "ds:Id=\"shared\""),
    ] {
        let xml = format!(
            r#"<Assertion xmlns="{}">{ambiguous}</Assertion>"#,
            namespace::ASSERTION
        );
        let result = decrypt_assertion_elements(
            &xml,
            std::slice::from_ref(&key),
            AssertionDecryptionOptions::default(),
            XmlLimits::default(),
            AssertionElementEncryption::default(),
        );
        assert!(
            matches!(result, Err(SamlError::Crypto { .. })),
            "{result:?}"
        );
    }
    Ok(())
}

#[test]
fn shared_key_cannot_cross_assertions() -> Result<(), Box<dyn std::error::Error>> {
    let statement = include_str!("../../../tests/fixtures/shared-encrypted-key.xml");
    let doc = roxmltree::Document::parse(statement)?;
    let mut wrappers = doc
        .root_element()
        .children()
        .filter(roxmltree::Node::is_element);
    let first = wrappers.next().ok_or("missing first attribute")?.range();
    let second = wrappers.next().ok_or("missing second attribute")?.range();
    let mut left = statement.to_owned();
    left.replace_range(second, "");
    let mut right = statement.to_owned();
    right.replace_range(first, "");
    let xml = format!(
        r#"<Response xmlns="{}"><Assertion>{left}</Assertion><Assertion>{right}</Assertion></Response>"#,
        namespace::ASSERTION
    );
    let result = decrypt_assertion_elements(
        &xml,
        &[read_private_key(KEY, None)?],
        AssertionDecryptionOptions::default(),
        XmlLimits::default(),
        AssertionElementEncryption::default(),
    );
    assert!(
        matches!(result, Err(SamlError::Crypto { .. })),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn management_charges_both_key_copies_before_decrypting_either_identifier(
) -> Result<(), Box<dyn std::error::Error>> {
    let data = r##"<x:EncryptedData><ds:KeyInfo><ds:RetrievalMethod URI="#key" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey"/></ds:KeyInfo></x:EncryptedData>"##;
    let xml = format!(
        r#"<p:ManageNameIDRequest xmlns:p="{}" xmlns:s="{}" xmlns:ds="{}" xmlns:x="{ENC}">
        <p:Extensions><x:EncryptedKey Id="key"/></p:Extensions>
        <s:EncryptedID>{data}</s:EncryptedID>
        <p:NewEncryptedID>{data}</p:NewEncryptedID>
        </p:ManageNameIDRequest>"#,
        namespace::PROTOCOL,
        namespace::ASSERTION,
        namespace::DSIG
    );
    let options = AssertionDecryptionOptions {
        authentication: MessageAuthentication::Authenticated,
        max_decryption_work: 4,
        ..Default::default()
    };
    let keys = [read_private_key(KEY, None)?];
    for kind in [MANAGED_NAME_ID, NEW_ID] {
        assert!(matches!(
            decrypt_root_child(&xml, kind, &keys, options, XmlLimits::default()),
            Err(SamlError::LimitExceeded {
                limit: crate::ResourceLimit::DecryptionWork,
                maximum: 4
            })
        ));
    }
    Ok(())
}
