use super::*;

#[test]
fn authn_request_uses_only_the_single_direct_signature_result(
) -> Result<(), Box<dyn std::error::Error>> {
    for children in [
        "<ds:Signature/><ds:Signature/>",
        "<Extension><ds:Signature/></Extension><ds:Signature/>",
    ] {
        let xml = format!(
            r#"<AuthnRequest xmlns:ds="{}">{children}</AuthnRequest>"#,
            bergshamra_ns::DSIG
        );
        let document = uppsala::parse(&xml)?;
        let [first, second] = document_signatures(&document, 3)[..] else {
            return Err("expected two test signatures".into());
        };
        let first_verified = || VerifyResult::Valid {
            signature_node: first,
            references: Vec::new(),
            key_info: bergshamra::VerifiedKeyInfo {
                algorithm: "RSA".into(),
                key_name: None,
                x509_chain: Vec::new(),
            },
        };
        let unverified = || VerifyResult::Invalid {
            reason: "unverified".into(),
        };
        for results in [
            [(first, first_verified()), (second, unverified())],
            [(first, unverified()), (second, first_verified())],
        ] {
            assert!(
                !matches!(
                    authn_request_signature_result(&document, &results),
                    Some((_, VerifyResult::Valid { .. }))
                ),
                "{children}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_detached_signature_without_the_enveloped_signature_transform_is_refused() {
    let result = verify_signature(RESPONSE_SIGNED, &[IDP_CERT.to_string()]);
    assert!(
        matches!(result, Err(SamlError::SignedReferenceMismatch)),
        "{result:?}"
    );
}

#[test]
fn verifies_generated_same_document_signature() -> Result<(), Box<dyn std::error::Error>> {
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
    let (verified, content) = verify_signature(&signed, &[SP_SIGNING_CERT.to_string()])?;
    assert!(verified);
    assert!(content
        .ok_or("expected signed assertion")?
        .contains("Assertion"));
    Ok(())
}

fn subject_confirmation_wrapping(root_open: &str, root_close: &str) -> String {
    format!(
        "{root_open}<saml:Assertion xmlns:saml=\"{assertion}\"><saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData><saml:Assertion/></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject></saml:Assertion>{root_close}",
        assertion = namespace::ASSERTION,
    )
}

#[test]
fn protocol_responses_reject_subject_confirmation_wrapping(
) -> Result<(), Box<dyn std::error::Error>> {
    for local_name in [
        "Response",
        "ArtifactResponse",
        "LogoutResponse",
        "ManageNameIDResponse",
        "NameIDMappingResponse",
    ] {
        let xml = subject_confirmation_wrapping(
            &format!(
                r#"<samlp:{local_name} xmlns:samlp="{protocol}">"#,
                protocol = namespace::PROTOCOL,
            ),
            &format!("</samlp:{local_name}>"),
        );
        for result in [
            verify_signature(&xml, &[]).map(|_| ()),
            verify_signatures_detailed_with_profile(
                &mut 0,
                &xml,
                &[],
                None,
                XmlLimits::default(),
                XmlSignatureProfile::AllowWeakAlgorithms,
            )
            .map(|_| ()),
        ] {
            match result {
                Err(SamlError::PotentialWrappingAttack) => {}
                other => {
                    return Err(format!(
                        "{local_name}: expected wrapping rejection, got {other:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn substring_and_foreign_namespace_roots_skip_response_wrapping(
) -> Result<(), Box<dyn std::error::Error>> {
    let protocol = namespace::PROTOCOL;
    let cases = [
        subject_confirmation_wrapping(
            &format!(r#"<samlp:FooResponse xmlns:samlp="{protocol}">"#),
            "</samlp:FooResponse>",
        ),
        subject_confirmation_wrapping(r#"<Response xmlns="urn:example:not-saml">"#, "</Response>"),
        subject_confirmation_wrapping(
            r#"<samlp:LogoutResponse xmlns:samlp="urn:example:not-saml">"#,
            "</samlp:LogoutResponse>",
        ),
        subject_confirmation_wrapping(
            r#"<samlp:ArtifactResponse xmlns:samlp="urn:example:not-saml">"#,
            "</samlp:ArtifactResponse>",
        ),
    ];
    for xml in cases {
        let (verified, content) = verify_signature(&xml, &[])?;
        assert!(!verified && content.is_none(), "{xml}");
        let detailed = verify_signatures_detailed_with_profile(
            &mut 0,
            &xml,
            &[],
            None,
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )?;
        assert_eq!(detailed, SignatureVerification::Absent, "{xml}");
    }
    Ok(())
}

fn sign_message_root(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(SP_PRIVKEY, None)?;
    Ok(sign_saml_xml(
        xml,
        true,
        &key,
        SP_SIGNING_CERT,
        RSA_SHA256,
        &[],
        None,
    )?)
}

fn signed_protocol_message(
    local_name: &str,
    inner: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let xml = format!(
        r#"<samlp:{local_name} xmlns:samlp="{protocol}" xmlns:saml="{assertion}" ID="_{local_name}" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>{inner}</samlp:{local_name}>"#,
        protocol = namespace::PROTOCOL,
        assertion = namespace::ASSERTION,
    );
    sign_message_root(&xml)
}

fn assert_both_verifiers_agree(
    signed: &str,
    response_covered: bool,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let certificates = [SP_SIGNING_CERT.to_string()];
    let (first_verified, content) = verify_signature(signed, &certificates)?;
    assert!(first_verified);
    let detailed = verify_signatures_detailed_with_profile(
        &mut 0,
        signed,
        &test_certificates(&certificates),
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
    )?;
    let detailed = verified(&detailed)?;
    assert_eq!(detailed.response_covered(), response_covered);
    assert!(!detailed.assertion_directly_covered());
    assert_eq!(
        content.as_deref(),
        Some(&signed[detailed.clone().into_content_range()])
    );
    Ok(content)
}

#[test]
fn logout_and_artifact_responses_keep_signature_coverage() -> Result<(), Box<dyn std::error::Error>>
{
    const NESTED_ASSERTION: &str = r#"<saml:Assertion ID="_nested" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer></saml:Assertion>"#;

    let logout =
        assert_both_verifiers_agree(&signed_protocol_message("LogoutResponse", "")?, true)?;
    let logout = logout.ok_or("expected signed LogoutResponse content")?;
    assert!(logout.contains("LogoutResponse"));

    let logout_assertion = assert_both_verifiers_agree(
        &signed_protocol_message("LogoutResponse", NESTED_ASSERTION)?,
        true,
    )?;
    let logout_assertion = logout_assertion.ok_or("expected LogoutResponse assertion content")?;
    assert!(logout_assertion.starts_with("<saml:Assertion"));
    assert!(!logout_assertion.contains("LogoutResponse"));

    let artifact =
        assert_both_verifiers_agree(&signed_protocol_message("ArtifactResponse", "")?, true)?;
    assert!(artifact
        .ok_or("expected signed ArtifactResponse content")?
        .contains("ArtifactResponse"));

    let artifact_assertion = assert_both_verifiers_agree(
        &signed_protocol_message("ArtifactResponse", NESTED_ASSERTION)?,
        true,
    )?;
    let artifact_assertion =
        artifact_assertion.ok_or("expected ArtifactResponse assertion content")?;
    assert!(artifact_assertion.starts_with("<saml:Assertion"));
    assert!(!artifact_assertion.contains("ArtifactResponse"));

    let custom = sign_message_root(
        r#"<FooResponse xmlns="urn:example:custom" ID="_foo"><Issuer>https://idp.example.com</Issuer><Assertion ID="_nested">kept</Assertion></FooResponse>"#,
    )?;
    let custom = assert_both_verifiers_agree(&custom, false)?;
    assert!(custom
        .ok_or("expected signed custom root content")?
        .contains("FooResponse"));
    Ok(())
}
#[test]
fn detailed_verification_aggregates_rolling_cert_coverage_after_first_signature_verifies(
) -> Result<(), Box<dyn std::error::Error>> {
    let assertion_key = read_private_key(UNTRUSTED_PRIVKEY, None)?;
    let response_key = read_private_key(SP_PRIVKEY, None)?;
    let certificates = [
        CertificatePem::new(SP_SIGNING_CERT),
        CertificatePem::new(IDP_CERT),
    ];
    for prefix in [None, Some("assertionSignature")] {
        let signed_assertion = sign_saml_xml(
            RESPONSE,
            false,
            &assertion_key,
            IDP_CERT,
            RSA_SHA256,
            &[],
            prefix,
        )?;
        let signed_response_and_assertion = sign_saml_xml(
            &signed_assertion,
            true,
            &response_key,
            SP_SIGNING_CERT,
            RSA_SHA256,
            &[],
            None,
        )?;
        let result = verify_signatures_detailed_with_profile(
            &mut 0,
            &signed_response_and_assertion,
            &certificates,
            None,
            XmlLimits::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
        )?;
        let result = verified(&result)?;
        assert!(result.assertion_directly_covered() && result.response_covered());
        assert_eq!(result.signatures().len(), 2);
    }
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
    let certs = [
        CertificatePem::new(SP_SIGNING_CERT),
        CertificatePem::new(IDP_CERT),
    ];
    let verify = |signed: &str, current_secret: Option<&HmacSecret>| {
        verify_signatures_detailed_with_profile(
            &mut 0,
            signed,
            &certs,
            current_secret,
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
    assert!(matches!(
        verify(&rsa, Some(&secret))?,
        SignatureVerification::Verified(_)
    ));
    let hmac = sign_hmac(secret.as_bytes())?;
    assert!(matches!(
        verify(&hmac, Some(&secret))?,
        SignatureVerification::Verified(_)
    ));
    let replacement = HmacSecret::try_new(b"replacement-provider-hmac-secret".as_slice())?;
    for current_secret in [None, Some(&replacement)] {
        assert_xml_signature_failure(&verify(&hmac, current_secret));
    }

    let base64 = normalize_cert_string(IDP_CERT);
    let pem = format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n");
    for forged_key in [
        decode_base64(&base64)?,
        base64.into_bytes(),
        pem.into_bytes(),
    ] {
        assert_xml_signature_failure(&verify(&sign_hmac(&forged_key)?, Some(&secret)));
    }
    Ok(())
}
