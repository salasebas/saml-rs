use super::*;
use crate::constants::signature_algorithm::{RSA_SHA256, RSA_SHA384, RSA_SHA512};
use crate::constants::{digest_algorithm, namespace, transform_algorithm};
use crate::crypto::keys::read_private_key;
use crate::crypto::sign_saml_xml;
use crate::util::normalize_cert_string;
use crate::xml::{extract, ExtractorField};
use bergshamra::sign;

#[test]
fn external_reference_detection() {
    assert!(!is_external_reference(""));
    assert!(!is_external_reference("#_assertion123"));
    assert!(is_external_reference("https://evil.example.com/x"));
    assert!(is_external_reference("/etc/passwd"));
    assert!(is_external_reference("file:///etc/passwd"));
    assert!(is_external_reference("cid:attachment"));
}

#[test]
fn advice_assertion_is_not_a_wrapping_shape() -> Result<(), Box<dyn std::error::Error>> {
    let document = dom::parse_document(&format!(
        "<samlp:Response xmlns:samlp=\"{protocol}\" xmlns:saml=\"{assertion}\"><saml:Assertion ID=\"_outer\"><saml:Advice><saml:Assertion ID=\"_advice\"/></saml:Advice></saml:Assertion></samlp:Response>",
        protocol = namespace::PROTOCOL,
        assertion = namespace::ASSERTION,
    ), crate::XmlLimits::default())?;
    assert!(!wrapping_detected(&document.root));
    Ok(())
}

#[test]
fn subject_confirmation_data_assertion_is_a_wrapping_shape(
) -> Result<(), Box<dyn std::error::Error>> {
    let document = dom::parse_document(&format!(
        "<samlp:Response xmlns:samlp=\"{protocol}\" xmlns:saml=\"{assertion}\"><saml:Assertion ID=\"_outer\"><saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData><saml:Assertion ID=\"_nested\"/></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject></saml:Assertion></samlp:Response>",
        protocol = namespace::PROTOCOL,
        assertion = namespace::ASSERTION,
    ), crate::XmlLimits::default())?;
    assert!(wrapping_detected(&document.root));
    Ok(())
}

#[test]
fn duplicate_saml_id_allows_unique_ids() -> Result<(), Box<dyn std::error::Error>> {
    let doc = dom::parse_document(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion"/></samlp:Response>"#,
        crate::XmlLimits::default(),
    )?;
    assert_eq!(duplicate_saml_id(saml_ids(&doc.root)), None);
    Ok(())
}

#[test]
fn duplicate_saml_id_returns_repeated_value() -> Result<(), Box<dyn std::error::Error>> {
    let doc = dom::parse_document(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_same"/><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_same"/></samlp:Response>"#,
        crate::XmlLimits::default(),
    )?;
    assert_eq!(duplicate_saml_id(saml_ids(&doc.root)), Some("_same"));

    let doc = dom::parse_document(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_same"><x:Legacy xmlns:x="urn:example" AssertionID="_same"/></samlp:Response>"#,
        crate::XmlLimits::default(),
    )?;
    assert_eq!(duplicate_saml_id(saml_ids(&doc.root)), Some("_same"));
    Ok(())
}

#[test]
fn duplicate_saml_id_ignores_empty_values() -> Result<(), Box<dyn std::error::Error>> {
    let doc = dom::parse_document(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID=""><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID=""/></samlp:Response>"#,
        crate::XmlLimits::default(),
    )?;
    assert_eq!(duplicate_saml_id(saml_ids(&doc.root)), None);
    Ok(())
}

const RESPONSE_SIGNED: &str = include_str!("../../../tests/fixtures/misc/response_signed.xml");
const ATTACK: &str = include_str!("../../../tests/fixtures/misc/attack_response_signed.xml");
const RESPONSE: &str = include_str!("../../../tests/fixtures/misc/response.xml");
const REQUEST: &str = include_str!("../../../tests/fixtures/misc/request.xml");
const SP_PRIVKEY: &str =
    include_str!("../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const IDP_CERT: &str = include_str!("../../../tests/fixtures/key/idp/cert.cer");
const SP_CERT: &str = include_str!("../../../tests/fixtures/key/sp/cert.cer");
const SP_SIGNING_CERT: &str =
    include_str!("../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const UNTRUSTED_PRIVKEY: &str =
    include_str!("../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
const UNTRUSTED_CERT: &str = include_str!("../../../tests/fixtures/key/idp/cert.cer");

fn signed_response_with_foreign_extension_certificate() -> Result<String, Box<dyn std::error::Error>>
{
    let response = RESPONSE.replacen(
        "<samlp:Status>",
        r#"<samlp:Extensions><x:Signature xmlns:x="urn:example:extension"><x:X509Certificate>attacker</x:X509Certificate></x:Signature></samlp:Extensions><samlp:Status>"#,
        1,
    );
    let key = read_private_key(SP_PRIVKEY, None)?;
    Ok(sign_saml_xml(
        &response,
        false,
        &key,
        SP_SIGNING_CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

fn response_with_first_invalid_signature() -> Result<String, Box<dyn std::error::Error>> {
    let cert = normalize_cert_string(SP_SIGNING_CERT);
    let invalid_signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc_c14n}\"/><ds:SignatureMethod Algorithm=\"{sig_alg}\"/><ds:Reference URI=\"#_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc_c14n}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>invalid</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc_c14n = transform_algorithm::EXC_C14N,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        sig_alg = RSA_SHA256,
        digest = digest_algorithm::SHA256,
    );
    let key = read_private_key(SP_PRIVKEY, None)?;
    let assertion_signed = sign_saml_xml(
        RESPONSE,
        false,
        &key,
        SP_SIGNING_CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    Ok(assertion_signed.replacen(
        "<samlp:Status>",
        &format!("{invalid_signature}<samlp:Status>"),
        1,
    ))
}

fn tampered_signed_request() -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(SP_PRIVKEY, None)?;
    let signed = sign_saml_xml(REQUEST, true, &key, SP_SIGNING_CERT, RSA_SHA256, &[], None)?;
    let tampered = signed.replacen(
        "https://sp.example.org/sp/sso",
        "https://evil.example.com/sso",
        1,
    );
    if tampered == signed {
        return Err("the signed request has no AssertionConsumerServiceURL".into());
    }
    Ok(tampered)
}

fn signature_over_top_level_issuer(
    key_pem: &str,
    certificate: &str,
    algorithm: &str,
    digest: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let issuer_id = "_signed_response_issuer";
    let response = RESPONSE.replacen(
        "<saml:Issuer>",
        &format!("<saml:Issuer ID=\"{issuer_id}\">"),
        1,
    );
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc_c14n}\"/><ds:SignatureMethod Algorithm=\"{algorithm}\"/><ds:Reference URI=\"#{issuer_id}\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc_c14n}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc_c14n = transform_algorithm::EXC_C14N,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        cert = normalize_cert_string(certificate),
    );
    let template = response.replacen(
        "</saml:Issuer><samlp:Status>",
        &format!("</saml:Issuer>{signature}<samlp:Status>"),
        1,
    );
    let key = read_private_key(key_pem, None)?;
    let mut manager = KeysManager::new();
    manager.add_key(key);
    let context = DsigContext::new(manager).with_insecure(true);
    Ok(sign(&context, &template)?)
}

fn signature_over_response_and_assertion() -> Result<String, Box<dyn std::error::Error>> {
    let document = dom::parse_document(RESPONSE, crate::XmlLimits::default())?;
    let response_id = node_saml_id(&document.root).ok_or("missing Response ID")?;
    let assertion = document
        .root
        .child_named("Assertion")
        .ok_or("missing Assertion")?;
    let assertion_id = node_saml_id(assertion).ok_or("missing Assertion ID")?;
    let reference = |id: &str| {
        format!(
            "<ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc_c14n}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference>",
            enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
            exc_c14n = transform_algorithm::EXC_C14N,
            digest = digest_algorithm::SHA512,
        )
    };
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc_c14n}\"/><ds:SignatureMethod Algorithm=\"{algorithm}\"/>{response_reference}{assertion_reference}</ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc_c14n = transform_algorithm::EXC_C14N,
        algorithm = RSA_SHA512,
        response_reference = reference(response_id),
        assertion_reference = reference(assertion_id),
        cert = normalize_cert_string(SP_SIGNING_CERT),
    );
    let template = RESPONSE.replacen(
        "</saml:Issuer><samlp:Status>",
        &format!("</saml:Issuer>{signature}<samlp:Status>"),
        1,
    );
    let key = read_private_key(SP_PRIVKEY, None)?;
    let mut manager = KeysManager::new();
    manager.add_key(key);
    let context = DsigContext::new(manager).with_insecure(true);
    Ok(sign(&context, &template)?)
}

fn root_signature(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let document = dom::parse_document(xml, crate::XmlLimits::default())?;
    let signature = document
        .root
        .child_named("Signature")
        .ok_or("missing root Signature")?;
    Ok(xml[signature.start..signature.end].to_string())
}

fn remove_signature_key_info(signature: &str) -> Result<String, Box<dyn std::error::Error>> {
    let document = dom::parse_document(signature, crate::XmlLimits::default())?;
    let key_info = document
        .root
        .child_named("KeyInfo")
        .ok_or("missing KeyInfo")?;
    Ok(format!(
        "{}{}",
        &signature[..key_info.start],
        &signature[key_info.end..]
    ))
}

fn assertion_signed_response_with_extra_signature(
    extra_signature: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = RESPONSE.replacen(
        "<saml:Issuer>",
        "<saml:Issuer ID=\"_signed_response_issuer\">",
        1,
    );
    let key = read_private_key(SP_PRIVKEY, None)?;
    let assertion_signed = sign_saml_xml(
        &response,
        false,
        &key,
        SP_SIGNING_CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    Ok(assertion_signed.replacen(
        "</samlp:Response>",
        &format!("{extra_signature}</samlp:Response>"),
        1,
    ))
}

fn sign_template(template: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(SP_PRIVKEY, None)?;
    let mut manager = KeysManager::new();
    manager.add_key(key);
    let context = DsigContext::new(manager).with_insecure(true);
    Ok(sign(&context, template)?)
}

fn response_signed_over_assertion_with_foreign_xpath() -> Result<String, Box<dyn std::error::Error>>
{
    const XPATH_TRANSFORM: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    let document = dom::parse_document(RESPONSE, crate::XmlLimits::default())?;
    let assertion = document
        .root
        .child_named("Assertion")
        .ok_or("missing Assertion")?;
    let assertion_id = node_saml_id(assertion).ok_or("missing Assertion ID")?;
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc}\"/><ds:SignatureMethod Algorithm=\"{algorithm}\"/><ds:Reference URI=\"#{assertion_id}\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><Transform xmlns=\"urn:example:other\" Algorithm=\"{xpath}\"><XPath>0</XPath></Transform><ds:Transform Algorithm=\"{exc}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc = transform_algorithm::EXC_C14N,
        algorithm = RSA_SHA256,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        xpath = XPATH_TRANSFORM,
        digest = digest_algorithm::SHA256,
        cert = normalize_cert_string(SP_SIGNING_CERT),
    );
    let template = RESPONSE.replacen(
        "</saml:Issuer><saml:Subject>",
        &format!("</saml:Issuer>{signature}<saml:Subject>"),
        1,
    );
    sign_template(&template)
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
fn response_signed_over_assertion_with(
    algorithm: &str,
    digest: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let document = dom::parse_document(RESPONSE, crate::XmlLimits::default())?;
    let assertion = document
        .root
        .child_named("Assertion")
        .ok_or("missing Assertion")?;
    let assertion_id = node_saml_id(assertion).ok_or("missing Assertion ID")?;
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc}\"/><ds:SignatureMethod Algorithm=\"{algorithm}\"/><ds:Reference URI=\"#{assertion_id}\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc = transform_algorithm::EXC_C14N,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        cert = normalize_cert_string(SP_SIGNING_CERT),
    );
    let template = RESPONSE.replacen(
        "</saml:Issuer><saml:Subject>",
        &format!("</saml:Issuer>{signature}<saml:Subject>"),
        1,
    );
    sign_template(&template)
}

fn with_issuer_only_signature(
    message: &str,
    canonicalization: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = message.replacen(
        "<saml:Issuer>",
        "<saml:Issuer ID=\"_signed_response_issuer\">",
        1,
    );
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{canonicalization}\"/><ds:SignatureMethod Algorithm=\"{algorithm}\"/><ds:Reference URI=\"#_signed_response_issuer\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        algorithm = RSA_SHA256,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        exc = transform_algorithm::EXC_C14N,
        digest = digest_algorithm::SHA256,
        cert = normalize_cert_string(SP_SIGNING_CERT),
    );
    let template = response.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
    sign_template(&template)
}

fn cid_reference_response() -> Result<String, Box<dyn std::error::Error>> {
    let cert = normalize_cert_string(SP_SIGNING_CERT);
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc_c14n}\"/><ds:SignatureMethod Algorithm=\"{sig_alg}\"/><ds:Reference URI=\"cid:attachment-1@example.com\"><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc_c14n = transform_algorithm::EXC_C14N,
        sig_alg = RSA_SHA256,
        digest = digest_algorithm::SHA256,
    );
    let template = RESPONSE.replacen("<samlp:Status>", &format!("{signature}<samlp:Status>"), 1);
    let key = read_private_key(SP_PRIVKEY, None)?;
    let mut manager = KeysManager::new();
    manager.add_key(key);
    let ctx = DsigContext::new(manager).with_insecure(true);
    Ok(sign(&ctx, &template)?)
}

fn assert_reference_resolution(
    result: Result<(bool, Option<String>), SamlError>,
    expected: ReferenceResolutionReason,
) -> Result<(), Box<dyn std::error::Error>> {
    match result {
        Err(SamlError::ReferenceResolution { reason }) if reason == expected => Ok(()),
        other => Err(format!("expected reference resolution {expected}, got {other:?}").into()),
    }
}

#[test]
fn dsig_context_secure_defaults_survive_insecure_builder() {
    let ctx = DsigContext::new(KeysManager::new());
    assert!(ctx.trusted_keys_only);
    assert!(ctx.strict_verification);
    assert!(ctx.require_reference_digests);
    assert_eq!(ctx.hmac_min_out_len, 160);
    assert!(!ctx.insecure);

    let insecure = ctx.with_insecure(true);
    assert!(insecure.insecure);
    assert!(insecure.trusted_keys_only);
    assert!(insecure.strict_verification);
    assert!(insecure.require_reference_digests);
    assert_eq!(insecure.hmac_min_out_len, 160);
}

#[test]
fn foreign_extension_certificate_is_not_treated_as_signature_key_info(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed = signed_response_with_foreign_extension_certificate()?;
    let (verified, content) = verify_signature(&signed, &[SP_SIGNING_CERT.to_string()])?;
    assert!(verified);
    assert!(content
        .ok_or("expected signed assertion")?
        .contains("Assertion"));
    Ok(())
}

#[test]
fn detailed_verification_ignores_foreign_extension_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed = signed_response_with_foreign_extension_certificate()?;
    let result = verify_signatures_detailed_with_profile(
        &mut 0,
        &signed,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
    )?;
    assert!(verified(&result)?.assertion_directly_covered());
    Ok(())
}

#[test]
fn inline_certificate_is_not_used_without_metadata_pin() -> Result<(), Box<dyn std::error::Error>> {
    match verify_signature(RESPONSE_SIGNED, &[]) {
        Err(SamlError::NoTrustedCertificate) => Ok(()),
        other => Err(format!("expected missing pinned certificate, got {other:?}").into()),
    }
}

#[test]
fn first_invalid_signature_prevents_later_valid_signature_from_authorizing_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let result = verify_signature(
        &response_with_first_invalid_signature()?,
        &[SP_SIGNING_CERT.to_string()],
    );
    assert_signature_failure(&result, SignatureVerificationReason::ReferenceDigest);
    Ok(())
}

fn verified(
    result: &SignatureVerification,
) -> Result<&VerifiedSignedContent, Box<dyn std::error::Error>> {
    match result {
        SignatureVerification::Verified(verified) => Ok(verified),
        SignatureVerification::Absent | SignatureVerification::Unverified(_) => {
            Err(format!("expected a verified signature, got {result:?}").into())
        }
    }
}

fn assert_signature_failure<T: std::fmt::Debug>(
    result: &Result<T, SamlError>,
    expected: SignatureVerificationReason,
) {
    assert!(
        matches!(
            result,
            Err(SamlError::SignatureVerification { reason }) if *reason == expected
        ),
        "{result:?}"
    );
}

fn assert_xml_signature_failure(result: &Result<SignatureVerification, SamlError>) {
    assert_signature_failure(result, SignatureVerificationReason::XmlSignature);
}

#[test]
fn detailed_verification_rejects_invalid_first_signature_before_later_assertion_coverage(
) -> Result<(), Box<dyn std::error::Error>> {
    let result = verify_signatures_detailed_with_profile(
        &mut 0,
        &response_with_first_invalid_signature()?,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
    );
    assert_signature_failure(&result, SignatureVerificationReason::ReferenceDigest);
    Ok(())
}

#[test]
fn detailed_verification_rejects_an_untrusted_response_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    let untrusted = root_signature(&signature_over_top_level_issuer(
        UNTRUSTED_PRIVKEY,
        UNTRUSTED_CERT,
        RSA_SHA512,
        digest_algorithm::SHA512,
    )?)?;
    let untrusted = remove_signature_key_info(&untrusted)?;
    let signed = assertion_signed_response_with_extra_signature(&untrusted)?;
    let result = verify_signatures_detailed_with_profile(
        &mut 0,
        &signed,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
    );
    assert_xml_signature_failure(&result);
    Ok(())
}

#[test]
fn detailed_verification_excludes_valid_unrelated_signature_evidence(
) -> Result<(), Box<dyn std::error::Error>> {
    let unrelated = root_signature(&signature_over_top_level_issuer(
        SP_PRIVKEY,
        SP_SIGNING_CERT,
        RSA_SHA512,
        digest_algorithm::SHA512,
    )?)?;
    let signed = assertion_signed_response_with_extra_signature(&unrelated)?;
    let result = verify_signatures_detailed_with_profile(
        &mut 0,
        &signed,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
    )?;

    let [signature] = verified(&result)?.signatures() else {
        return Err("expected only the Assertion-covering signature".into());
    };
    assert!(verified(&result)?.assertion_directly_covered());
    assert_eq!(signature.algorithm_uri(), RSA_SHA256);
    assert!(signature.assertion_directly_covered() && !signature.response_covered());
    Ok(())
}

#[test]
fn invalid_extra_response_signature_is_rejected_under_every_profile(
) -> Result<(), Box<dyn std::error::Error>> {
    let extra = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:Reference URI=\"#_response\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{sha256}\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>",
        dsig = namespace::DSIG,
        sha256 = digest_algorithm::SHA256,
    );
    let signed = assertion_signed_response_with_extra_signature(&extra)?;
    let verify_under = |profile| {
        verify_signatures_detailed_with_profile(
            &mut 0,
            &signed,
            &[SP_SIGNING_CERT.to_string()],
            None,
            XmlLimits::default(),
            profile,
        )
    };

    for profile in [
        XmlSignatureProfile::AllowWeakAlgorithms,
        XmlSignatureProfile::ExcludeWeakAlgorithms,
        XmlSignatureProfile::StrictRsaSha2,
    ] {
        assert_xml_signature_failure(&verify_under(profile));
    }
    Ok(())
}

#[test]
fn strict_profile_rejects_verified_covering_signature_with_two_references(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed = signature_over_response_and_assertion()?;
    let result = verify_signatures_detailed_with_profile(
        &mut 0,
        &signed,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::StrictRsaSha2,
    );

    assert!(matches!(result, Err(SamlError::SignedReferenceMismatch)));
    Ok(())
}

#[test]
fn every_profile_rejects_a_foreign_xpath_transform_on_a_verified_assertion_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed = response_signed_over_assertion_with_foreign_xpath()?;
    for profile in [
        XmlSignatureProfile::AllowWeakAlgorithms,
        XmlSignatureProfile::ExcludeWeakAlgorithms,
        XmlSignatureProfile::StrictRsaSha2,
    ] {
        let result = verify_signatures_detailed_with_profile(
            &mut 0,
            &signed,
            &[SP_SIGNING_CERT.to_string()],
            None,
            XmlLimits::default(),
            profile,
        );
        assert!(
            matches!(result, Err(SamlError::AlgorithmUnsupported)),
            "{profile:?}: {result:?}"
        );
    }
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn excluding_weak_algorithms_rejects_md5_and_ripemd160_but_keeps_sha1(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::constants::digest_algorithm::{SHA1, SHA256};
    use crate::constants::signature_algorithm::RSA_SHA1;
    const RSA_MD5: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-md5";
    const RSA_RIPEMD160: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160";
    const MD5: &str = "http://www.w3.org/2001/04/xmldsig-more#md5";
    const RIPEMD160: &str = "http://www.w3.org/2001/04/xmlenc#ripemd160";

    let verify_under = |signed: &str, profile| {
        verify_signatures_detailed_with_profile(
            &mut 0,
            signed,
            &[SP_SIGNING_CERT.to_string()],
            None,
            XmlLimits::default(),
            profile,
        )
    };
    for (algorithm, digest, excluded) in [
        (RSA_MD5, SHA256, true),
        (RSA_RIPEMD160, SHA256, true),
        (RSA_SHA256, MD5, true),
        (RSA_SHA256, RIPEMD160, true),
        (RSA_SHA1, SHA1, false),
    ] {
        let signed = response_signed_over_assertion_with(algorithm, digest)?;
        let compatible = verify_under(&signed, XmlSignatureProfile::AllowWeakAlgorithms)?;
        assert!(verified(&compatible)?.assertion_directly_covered());

        let weak_excluded = verify_under(&signed, XmlSignatureProfile::ExcludeWeakAlgorithms);
        if excluded {
            assert!(
                matches!(weak_excluded, Err(SamlError::AlgorithmUnsupported)),
                "{algorithm} with {digest}: {weak_excluded:?}"
            );
        } else {
            assert!(
                matches!(weak_excluded?, SignatureVerification::Verified(_)),
                "{algorithm} with {digest}"
            );
        }
    }
    Ok(())
}

#[test]
fn strict_profile_ignores_verified_signature_that_does_not_authenticate_the_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed =
        with_issuer_only_signature(RESPONSE, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315")?;
    let result = verify_signatures_detailed_with_profile(
        &mut 0,
        &signed,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::StrictRsaSha2,
    );
    assert!(matches!(result, Err(SamlError::SignedReferenceMismatch)));
    Ok(())
}

#[test]
fn signed_cid_reference_is_rejected_before_content_extraction(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_reference_resolution(
        verify_signature(&cid_reference_response()?, &[SP_SIGNING_CERT.to_string()]),
        ReferenceResolutionReason::ExternalReference,
    )
}

#[test]
fn rejects_signed_request_without_root_coverage() -> Result<(), Box<dyn std::error::Error>> {
    let signed = with_issuer_only_signature(REQUEST, transform_algorithm::EXC_C14N)?;
    match verify_signature(&signed, &[SP_SIGNING_CERT.to_string()]) {
        Err(SamlError::SignedReferenceMismatch) => Ok(()),
        other => Err(format!("expected uncovered AuthnRequest rejection, got {other:?}").into()),
    }
}

#[test]
fn rejects_tampered_signature() -> Result<(), Box<dyn std::error::Error>> {
    let result = verify_signature(&tampered_signed_request()?, &[SP_SIGNING_CERT.to_string()]);
    assert_signature_failure(&result, SignatureVerificationReason::ReferenceDigest);
    Ok(())
}

#[test]
fn rolling_cert_unloadable_peer_keeps_invalid_verdict() -> Result<(), Box<dyn std::error::Error>> {
    let garbage = "not a certificate".to_string();
    let signer = SP_SIGNING_CERT.to_string();
    let tampered = tampered_signed_request()?;
    for certs in [vec![garbage.clone(), signer.clone()], vec![signer, garbage]] {
        assert_signature_failure(
            &verify_signature(&tampered, &certs),
            SignatureVerificationReason::ReferenceDigest,
        );
    }
    Ok(())
}

#[test]
fn detailed_rolling_cert_unloadable_peer_keeps_invalid_verdict(
) -> Result<(), Box<dyn std::error::Error>> {
    let garbage = "not a certificate".to_string();
    let signer = SP_SIGNING_CERT.to_string();
    let tampered = tampered_signed_request()?;
    for certs in [vec![garbage.clone(), signer.clone()], vec![signer, garbage]] {
        let result = verify_signatures_detailed_with_profile(
            &mut 0,
            &tampered,
            &certs,
            None,
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )?;
        assert_eq!(
            result,
            SignatureVerification::Unverified(SignatureFailure::Invalid(
                SignatureVerificationReason::ReferenceDigest
            )),
            "unloadable leftover must not replace Invalid with Crypto"
        );
    }
    Ok(())
}

#[test]
fn rolling_cert_unloadable_peer_does_not_block_valid_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    // response_signed.xml is SHA-1; FIPS rejects that digest.
    let key = read_private_key(SP_PRIVKEY, None)?;
    let signed = sign_saml_xml(
        RESPONSE,
        false,
        &key,
        SP_SIGNING_CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    let (verified, content) = verify_signature(
        &signed,
        &["not a certificate".to_string(), SP_SIGNING_CERT.to_string()],
    )?;
    assert!(verified);
    assert!(content
        .ok_or("expected signed assertion")?
        .contains("Assertion"));
    Ok(())
}

#[test]
fn rolling_cert_key_info_naming_another_trusted_cert_still_verifies(
) -> Result<(), Box<dyn std::error::Error>> {
    let key = read_private_key(SP_PRIVKEY, None)?;
    let signed = sign_saml_xml(RESPONSE, false, &key, IDP_CERT, RSA_SHA256, &[], None)?;
    let signer = SP_SIGNING_CERT.to_string();
    let named = IDP_CERT.to_string();
    for certs in [vec![signer.clone(), named.clone()], vec![named, signer]] {
        assert!(verify_signature(&signed, &certs)?.0);
        let detailed = verify_signatures_detailed_with_profile(
            &mut 0,
            &signed,
            &certs,
            None,
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )?;
        assert!(verified(&detailed)?.assertion_directly_covered());
    }
    Ok(())
}

#[test]
fn rolling_cert_rejects_signer_outside_the_trusted_keys() -> Result<(), Box<dyn std::error::Error>>
{
    let key = read_private_key(UNTRUSTED_PRIVKEY, None)?;
    let signed = sign_saml_xml(RESPONSE, false, &key, SP_CERT, RSA_SHA256, &[], None)?;
    let certs = [SP_SIGNING_CERT.to_string(), SP_CERT.to_string()];
    assert_signature_failure(
        &verify_signature(&signed, &certs),
        SignatureVerificationReason::XmlSignature,
    );
    let detailed = verify_signatures_detailed_with_profile(
        &mut 0,
        &signed,
        &certs,
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
    );
    assert_xml_signature_failure(&detailed);
    Ok(())
}

#[cfg(not(feature = "crypto-fips"))]
#[test]
fn rolling_certs_and_hmac_secret_verify_only_with_their_own_key(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::binding::decode_base64;
    use crate::constants::signature_algorithm::HMAC_SHA1;
    use crate::crypto::keys::load_hmac_secret;

    let secret = HmacSecret::try_new(b"identity-provider-hmac-secret".as_slice())?;
    let certs = [SP_SIGNING_CERT.to_string(), IDP_CERT.to_string()];
    let verify = |signed: &str| {
        verify_signatures_detailed_with_profile(
            &mut 0,
            signed,
            &certs,
            Some(&secret),
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )
    };
    let sign_hmac = |key_bytes: &[u8]| -> Result<String, SamlError> {
        let key = load_hmac_secret(&HmacSecret::try_new(key_bytes)?)?;
        sign_saml_xml(RESPONSE, false, &key, IDP_CERT, HMAC_SHA1, &[], None)
    };

    let rsa_key = read_private_key(SP_PRIVKEY, None)?;
    let rsa = sign_saml_xml(RESPONSE, false, &rsa_key, IDP_CERT, RSA_SHA256, &[], None)?;
    assert!(matches!(verify(&rsa)?, SignatureVerification::Verified(_)));
    assert!(matches!(
        verify(&sign_hmac(secret.as_bytes())?)?,
        SignatureVerification::Verified(_)
    ));

    let base64 = normalize_cert_string(IDP_CERT);
    let pem = format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n");
    for forged_key in [
        decode_base64(&base64)?,
        base64.into_bytes(),
        pem.into_bytes(),
    ] {
        assert_xml_signature_failure(&verify(&sign_hmac(&forged_key)?));
    }
    Ok(())
}

#[test]
fn rejects_multi_root_wrapping_attack_before_signature_verification(
) -> Result<(), Box<dyn std::error::Error>> {
    match verify_signature(ATTACK, &[IDP_CERT.to_string()]) {
        Err(SamlError::Xml { message, .. }) if message == "multiple document elements" => Ok(()),
        other => Err(format!("expected multi-root XML rejection, got {other:?}").into()),
    }
}

#[test]
fn no_signature_returns_false() -> Result<(), Box<dyn std::error::Error>> {
    let (verified, content) = verify_signature(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\">x</samlp:Response>",
        &[],
    )?;
    assert!(!verified);
    assert!(content.is_none());
    let _ = extract("<a/>", &[ExtractorField::new("x", &["a"])])?;
    Ok(())
}

mod coverage;

const RESPONSE_ASSERTION_ID: &str = "_d71a3a8e9fcc45c9e9d248ef7049393fc8f04e5f75";

const RESPONSE_ID: &str = "_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6";

#[derive(Debug, Clone, Copy)]
enum IdSigned {
    Response,
    Assertion,
}

impl IdSigned {
    fn id(self) -> &'static str {
        match self {
            Self::Response => RESPONSE_ID,
            Self::Assertion => RESPONSE_ASSERTION_ID,
        }
    }

    /// The end of the `Issuer` that the signature follows in this element.
    fn issuer_end(self) -> &'static str {
        match self {
            Self::Response => "https://idp.example.com/metadata</saml:Issuer><samlp:Status>",
            Self::Assertion => "https://idp.example.com/metadata</saml:Issuer><saml:Subject>",
        }
    }
}

fn signed_by_reference(
    signed: IdSigned,
    id_attributes: &str,
    reference_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = RESPONSE.replacen(&format!(r#"ID="{}""#, signed.id()), id_attributes, 1);
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc}\"/><ds:SignatureMethod Algorithm=\"{algorithm}\"/><ds:Reference URI=\"#{reference_id}\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc = transform_algorithm::EXC_C14N,
        algorithm = RSA_SHA256,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        digest = digest_algorithm::SHA256,
        cert = normalize_cert_string(SP_SIGNING_CERT),
    );
    let issuer_end = signed.issuer_end();
    if response.matches(issuer_end).count() != 1 {
        return Err(format!("expected one {signed:?} Issuer").into());
    }
    let (issuer, next) = issuer_end
        .split_once("</saml:Issuer>")
        .ok_or("issuer end without Issuer")?;
    sign_template(&response.replacen(
        issuer_end,
        &format!("{issuer}</saml:Issuer>{signature}{next}"),
        1,
    ))
}

#[test]
fn a_qualified_id_attribute_does_not_identify_the_signed_element(
) -> Result<(), Box<dyn std::error::Error>> {
    let verify = |xml: &str| {
        verify_signatures_detailed_with_profile(
            &mut 0,
            xml,
            &[SP_SIGNING_CERT.to_string()],
            None,
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )
    };
    let evidence = |xml: &str| {
        verify_present_signatures(
            &mut 0,
            xml,
            &[SP_SIGNING_CERT.to_string()],
            None,
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )
    };

    for signed in [IdSigned::Response, IdSigned::Assertion] {
        let id = signed.id();
        let qualified_first = format!(r#"xmlns:x="urn:example:x" x:ID="_q" ID="{id}""#);
        let unqualified_first = format!(r#"ID="{id}" xmlns:x="urn:example:x" x:ID="_q""#);

        let signed_through_qualified_id = signed_by_reference(signed, &qualified_first, "_q")?;
        assert!(
            matches!(
                verify(&signed_through_qualified_id),
                Err(SamlError::SignedReferenceMismatch)
            ),
            "{signed:?}: {:?}",
            verify(&signed_through_qualified_id)
        );
        let reported = evidence(&signed_through_qualified_id)?;
        assert!(reported.is_empty(), "{signed:?}: {reported:?}");

        let signed_through_id = signed_by_reference(signed, &unqualified_first, id)?;
        for xml in [
            signed_through_id.clone(),
            format!("\u{feff}{signed_through_id}"),
        ] {
            let verification = verify(&xml)?;
            let covered = verified(&verification)?;
            match signed {
                IdSigned::Response => assert!(covered.response_covered()),
                IdSigned::Assertion => assert!(covered.assertion_directly_covered()),
            }
        }

        for (case, xml) in [
            (
                "signed through x:ID, then ID written first",
                signed_through_qualified_id.replacen(&qualified_first, &unqualified_first, 1),
            ),
            (
                "signed through ID, then x:ID written first",
                signed_through_id.replacen(&unqualified_first, &qualified_first, 1),
            ),
        ] {
            let result = verify(&xml);
            assert!(
                matches!(
                    result,
                    Err(SamlError::SignatureVerification {
                        reason: SignatureVerificationReason::XmlSignature
                    })
                ),
                "{signed:?} {case}: {result:?}"
            );
            let reported = evidence(&xml);
            assert!(
                !matches!(&reported, Ok(reported) if !reported.is_empty()),
                "{signed:?} {case}: {reported:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn duplicate_saml_id_reads_qualified_id_attributes() -> Result<(), Box<dyn std::error::Error>> {
    let doc = dom::parse_document(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:x="urn:example:x"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" x:ID="_same" ID="_unsigned"/><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_same"/></samlp:Response>"#,
        crate::XmlLimits::default(),
    )?;
    assert_eq!(duplicate_saml_id(saml_ids(&doc.root)), Some("_same"));
    Ok(())
}

mod shape;
mod unverifiable;
