use super::*;

const EC_CERT: &str = include_str!("../../../../tests/fixtures/key/prime256v1/cert.pem");
const UNKNOWN_SIGNATURE_METHOD: &str = "urn:example:unknown-signature-method";
const LOGOUT_REQUEST: &str = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><saml:NameID>alice</saml:NameID></samlp:LogoutRequest>"#;

fn sign_rsa_sha256(xml: &str) -> Result<String, SamlError> {
    let key = read_private_key(SP_PRIVKEY, None)?;
    sign_saml_xml(xml, true, &key, SP_SIGNING_CERT, RSA_SHA256, &[], None)
}

fn soap_envelope(message: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>{message}</soap:Body></soap:Envelope>"#
    )
}

fn verify_soap_body(envelope: &str, certificates: &[String]) -> Result<(), SamlError> {
    let message_start = envelope
        .find("<samlp:")
        .ok_or_else(|| SamlError::xml("test envelope has no SAML message"))?;
    verify_soap_body_signature(
        envelope,
        message_start,
        "_logout",
        certificates,
        None,
        XmlSignatureProfile::ExcludeWeakAlgorithms,
    )
}

fn detailed(xml: &str, certificates: &[String]) -> Result<SignatureVerification, SamlError> {
    verify_signatures_detailed_with_profile(
        xml,
        certificates,
        None,
        XmlLimits::default(),
        XmlSignatureProfile::ExcludeWeakAlgorithms,
    )
}

#[test]
fn a_key_of_another_type_or_an_unknown_signature_method_fails_as_xml_signature_on_every_path(
) -> Result<(), Box<dyn std::error::Error>> {
    let response = sign_rsa_sha256(RESPONSE)?;
    let envelope = soap_envelope(&sign_rsa_sha256(LOGOUT_REQUEST)?);
    let unknown_method = |xml: &str| xml.replacen(RSA_SHA256, UNKNOWN_SIGNATURE_METHOD, 1);
    let ec = vec![EC_CERT.to_string()];
    let signer = vec![SP_SIGNING_CERT.to_string()];

    for (case, response, envelope, certificates) in [
        (
            "EC certificate, RSA signature",
            response.clone(),
            envelope.clone(),
            &ec,
        ),
        (
            "unknown SignatureMethod",
            unknown_method(&response),
            unknown_method(&envelope),
            &signer,
        ),
    ] {
        let expected = SignatureVerificationReason::XmlSignature;
        let browser = detailed(&response, certificates);
        assert!(
            matches!(&browser, Err(SamlError::SignatureVerification { reason }) if *reason == expected),
            "{case}, browser message: {browser:?}"
        );
        let first_signature = verify_signature(&response, certificates);
        assert!(
            matches!(&first_signature, Err(SamlError::SignatureVerification { reason }) if *reason == expected),
            "{case}, first signature (signed metadata): {first_signature:?}"
        );
        let soap = verify_soap_body(&envelope, certificates);
        assert!(
            matches!(&soap, Err(SamlError::SignatureVerification { reason }) if *reason == expected),
            "{case}, SOAP body: {soap:?}"
        );
    }
    Ok(())
}

#[test]
fn an_identifier_that_two_elements_share_is_refused_before_any_signature_is_judged(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed = sign_rsa_sha256(RESPONSE)?;
    let shared = r#"<x:Extra xmlns:x="urn:example" id="_shared"/><x:Extra xmlns:x="urn:example" id="_shared"/>"#;
    let response = signed.replacen(
        "</samlp:Response>",
        &format!("{shared}</samlp:Response>"),
        1,
    );
    let signer = [SP_SIGNING_CERT.to_string()];

    let browser = detailed(&response, &signer);
    assert!(
        matches!(
            browser,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::XmlSignature
            })
        ),
        "an Unverified result would let an encrypted assertion be decrypted: {browser:?}"
    );
    assert_signature_failure(
        &verify_signature(&response, &signer),
        SignatureVerificationReason::XmlSignature,
    );
    let envelope = soap_envelope(&sign_rsa_sha256(LOGOUT_REQUEST)?).replacen(
        "</soap:Body>",
        &format!("</soap:Body>{shared}"),
        1,
    );
    assert_signature_failure(
        &verify_soap_body(&envelope, &signer),
        SignatureVerificationReason::XmlSignature,
    );
    Ok(())
}

const REPEATS_THE_MESSAGE_ID: &str = r#"<x:Receipt xmlns:x="urn:example" ID="_logout"/>"#;

#[test]
fn a_saml_id_that_an_element_after_the_soap_body_repeats_is_refused_before_any_key_is_tried(
) -> Result<(), Box<dyn std::error::Error>> {
    let envelope = soap_envelope(&sign_rsa_sha256(LOGOUT_REQUEST)?).replacen(
        "</soap:Body>",
        &format!("</soap:Body>{REPEATS_THE_MESSAGE_ID}"),
        1,
    );

    let refused = verify_soap_body(&envelope, &[]);
    assert!(
        matches!(refused, Err(SamlError::PotentialWrappingAttack)),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn a_saml_id_that_the_soap_header_repeats_is_set_aside_with_the_header(
) -> Result<(), Box<dyn std::error::Error>> {
    let envelope = soap_envelope(&sign_rsa_sha256(LOGOUT_REQUEST)?).replacen(
        "<soap:Body>",
        &format!("<soap:Header>{REPEATS_THE_MESSAGE_ID}</soap:Header><soap:Body>"),
        1,
    );

    verify_soap_body(&envelope, &[SP_SIGNING_CERT.to_string()])?;
    Ok(())
}
