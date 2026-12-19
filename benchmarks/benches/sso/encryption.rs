use crate::{
    login, measure, now,
    reference::{check_attributes, verifier, FixtureCache},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use criterion::Criterion;
use gamlastan::{
    core::{
        assertion::{
            name_id::NameId,
            types::{AssertionRef, EncryptedAssertion},
        },
        protocol::response::{Response, ResponseRef},
    },
    crypto::{
        encryptor::{encrypted_data_template_for_cert, CertEncryptionOptions},
        keys::{build_idp_keys_manager, loader},
        KeyUsage, KeysManager, SamlDecryptor, SamlEncryptor, SamlSigner, VerifyResult,
    },
    profiles::sso::{
        idp::{
            assertion_to_self_contained_xml, create_response, encrypt_response_assertions_to_cert,
            sign_response_xml,
        },
        sp::process_response_with_verified_signatures,
        web_browser::{ResponseOptions, ResponseTimes},
    },
    security::config::SecurityConfig,
    xml::{parse_saml, parse_secure, SamlSerialize},
};
use jiff::Timestamp;
use std::hint::black_box;

fn decrypt(response: &mut Response, decryptor: &SamlDecryptor) {
    assert!(response.assertions.is_empty());
    assert_eq!(response.encrypted_assertions.len(), 1);
    let encrypted = response.encrypted_assertions.pop().unwrap();
    let wrapped = std::str::from_utf8(&encrypted.raw).unwrap();
    let doc = roxmltree::Document::parse(wrapped).unwrap();
    let data = doc.root_element().first_element_child().unwrap();
    let xml = decryptor.decrypt(&wrapped[data.range()]).unwrap();
    let doc = parse_secure(&xml).unwrap();
    response
        .assertions
        .push(parse_saml::<AssertionRef>(&doc).unwrap().to_owned());
}

fn certificate(pem: &str) -> Vec<u8> {
    STANDARD
        .decode(
            pem.lines()
                .filter(|s| !s.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap()
}

pub(super) fn run(
    c: &mut Criterion,
    name: &str,
    body: &str,
    metadata: &str,
    session: &saml_rs::SsoSession,
) {
    let request = session.in_response_to().unwrap().as_str();
    let mut keys = KeysManager::new();
    let mut key = loader::load_pem_auto(fixture!("sp-signing-key.pem").as_bytes(), None).unwrap();
    key.usage = KeyUsage::Decrypt;
    keys.add_key(key);
    let decryptor = SamlDecryptor::new(keys);
    let verifier = verifier(metadata);
    let security = SecurityConfig {
        require_signed_responses: true,
        require_signed_assertions: false,
        ..Default::default()
    };
    let finish_for = |encoded: &str, cache: &FixtureCache, correlation: &str| {
        let bytes = gamlastan::bindings::encoding::base64_decode(encoded).unwrap();
        let doc = parse_secure(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let signatures = verifier.verify_all_enveloped_document(&doc).unwrap();
        let [VerifyResult::Valid { references, .. }] = signatures.as_slice() else {
            panic!("expected one verified response signature")
        };
        assert_eq!(references.len(), 1);
        assert!(references[0].digest_verified);
        let id = references[0].uri.strip_prefix('#').unwrap();
        let mut response = parse_saml::<ResponseRef>(&doc).unwrap().to_owned();
        assert_eq!(id, response.base.id);
        decrypt(&mut response, &decryptor);
        process_response_with_verified_signatures(
            &response,
            &security,
            cache,
            login::SP,
            login::ACS,
            Some(correlation),
            login::IDP,
            &[id],
            Timestamp::try_from(now()).unwrap(),
        )
    };
    let finish = |encoded: &str, cache: &FixtureCache| finish_for(encoded, cache, request);
    let cache = FixtureCache::default();
    let accepted = finish(body, &cache).unwrap();
    assert_eq!(accepted.name_id, login::USER);
    check_attributes(&accepted, session);
    assert!(
        matches!(finish(body,&cache),Err(gamlastan::profiles::ProfileError::AssertionValidation(errors)) if errors.contains("replay"))
    );
    measure(c, &format!("finish/{name}/gamlastan"), || {
        finish(black_box(body), &FixtureCache::default()).unwrap()
    });

    let user = NameId {
        value: login::USER.into(),
        format: Some(saml_rs::NameIdFormat::EmailAddress.as_uri().into()),
        name_qualifier: None,
        sp_name_qualifier: None,
        sp_provided_id: None,
    };
    let opts = ResponseOptions {
        idp_entity_id: login::IDP.into(),
        sp_entity_id: login::SP.into(),
        acs_url: login::ACS.into(),
        in_response_to: Some(request.into()),
        session_index: accepted.session_index,
        authn_context_class_ref: accepted.authn_context_class_ref,
        assertion_lifetime_seconds: 300,
        attributes: accepted.attributes,
        ..Default::default()
    };
    let signer = SamlSigner::new(build_idp_keys_manager(crate::IDP_KEY.as_bytes()).unwrap());
    let cert = STANDARD.encode(certificate(crate::IDP_CERT));
    let times = ResponseTimes::at(Timestamp::try_from(now()).unwrap());
    let recipient = certificate(fixture!("sp-signing-cert.pem"));
    let encryptor = SamlEncryptor::for_certificate(&recipient).unwrap();
    let template = encrypted_data_template_for_cert(&recipient,&CertEncryptionOptions::default()).replace(
        r#"<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>"#,
        r#"<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/></xenc:EncryptionMethod>"#);
    let issue_for = |options: &ResponseOptions| {
        let mut response = create_response(black_box(options), &user, times);
        let plaintext =
            assertion_to_self_contained_xml(&response.assertions.pop().unwrap()).unwrap();
        let data = encryptor.encrypt(&template, plaintext.as_bytes()).unwrap();
        let raw = format!(r#"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{data}</saml:EncryptedAssertion>"#).into_bytes();
        response
            .encrypted_assertions
            .push(EncryptedAssertion { raw });
        let xml = response.to_xml_string().unwrap();
        STANDARD.encode(
            sign_response_xml(&xml, &signer, &cert, &response.base.id, None, false, true).unwrap(),
        )
    };
    let issue = || issue_for(&opts);
    let issued = issue();
    let xml = String::from_utf8(STANDARD.decode(&issued).unwrap()).unwrap();
    assert!(xml.contains("#mgf1sha256"));
    let result = finish(&issued, &FixtureCache::default()).unwrap();
    assert_eq!(result.name_id, login::USER);
    check_attributes(&result, session);
    measure(c, &format!("issue/{name}/gamlastan"), issue);

    let exchange = crate::requests::exchange(false);
    let login = || {
        let mut options = opts.clone();
        let id = exchange();
        options.in_response_to = Some(id.clone());
        finish_for(&issue_for(&options), &FixtureCache::default(), &id).unwrap()
    };
    assert_eq!(login().name_id, login::USER);
    measure(c, &format!("login/{name}/gamlastan"), login);

    if name != "encrypted-assertion" {
        return;
    }

    let encrypt = || {
        let doc = parse_secure(black_box(fixture!("response.xml"))).unwrap();
        let response = parse_saml::<ResponseRef>(&doc).unwrap().to_owned();
        let response = encrypt_response_assertions_to_cert(response, &recipient, None).unwrap();
        response.to_xml_string().unwrap()
    };
    let encrypted = encrypt();
    let decrypt_capture = || {
        let doc = parse_secure(black_box(&encrypted)).unwrap();
        let mut response = parse_saml::<ResponseRef>(&doc).unwrap().to_owned();
        decrypt(&mut response, &decryptor);
        response
    };
    assert_eq!(decrypt_capture().assertions.len(), 1);
    measure(c, "crypto/encrypt/gamlastan", encrypt);
    measure(c, "crypto/decrypt/gamlastan", decrypt_capture);
}
