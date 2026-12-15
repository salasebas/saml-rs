use super::*;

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
    let key = load_private_key(SP_PRIVKEY, None)?;
    let signed = construct_saml_signature(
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
                XmlSignatureProfile::AllowProviderSupportedForCompatibility,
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
            XmlSignatureProfile::AllowProviderSupportedForCompatibility,
        )?;
        assert!(
            !detailed.verified() && !detailed.response_covered(),
            "{xml}"
        );
    }
    Ok(())
}

fn sign_message_root(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = load_private_key(SP_PRIVKEY, None)?;
    Ok(construct_saml_signature(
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
    let (verified, content) = verify_signature(signed, &certificates)?;
    assert!(verified);
    let detailed = verify_signatures_detailed_with_profile(
        &mut 0,
        signed,
        &certificates,
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowProviderSupportedForCompatibility,
    )?;
    assert!(detailed.verified());
    assert_eq!(detailed.response_covered(), response_covered);
    assert!(!detailed.assertion_directly_covered());
    let detailed_content = detailed.into_signed_content();
    assert_eq!(content.as_deref(), detailed_content.as_deref());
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
    let assertion_key = load_private_key(UNTRUSTED_PRIVKEY, None)?;
    let signed_assertion = construct_saml_signature(
        RESPONSE,
        false,
        &assertion_key,
        IDP_CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    let response_key = load_private_key(SP_PRIVKEY, None)?;
    let signed_response_and_assertion = construct_saml_signature(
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
        &[SP_SIGNING_CERT.to_string(), IDP_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowProviderSupportedForCompatibility,
    )?;
    assert!(result.verified() && result.assertion_directly_covered() && result.response_covered());
    assert_eq!(result.verified_embedded_signatures().len(), 2);
    Ok(())
}

const RESPONSE_ID: &str = "_8e8dc5f69a98cc4c1ff3427e5ce34606fd672f91e6";
const ASSERTION_ID: &str = "_d71a3a8e9fcc45c9e9d248ef7049393fc8f04e5f75";

fn signature_template(reference_id: &str) -> Result<String, Box<dyn std::error::Error>> {
    let digest = digest_for_signature(RSA_SHA256).ok_or("unknown digest")?;
    Ok(format!(
        "<ds:Signature xmlns:ds=\"{dsig}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc_c14n}\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:Reference URI=\"#{reference_id}\"><ds:Transforms><ds:Transform Algorithm=\"{enveloped}\"/><ds:Transform Algorithm=\"{exc_c14n}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest}\"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        dsig = namespace::DSIG,
        exc_c14n = transform_algorithm::EXC_C14N,
        enveloped = transform_algorithm::ENVELOPED_SIGNATURE,
        cert = normalize_cert_string(SP_SIGNING_CERT),
    ))
}

/// `RESPONSE` with `assertion_attributes` in place of the assertion `ID`, and
/// an assertion signature over the element that `reference_id` names.
fn assertion_signed_through(
    assertion_attributes: &str,
    reference_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = RESPONSE.replacen(&format!(r#"ID="{ASSERTION_ID}""#), assertion_attributes, 1);
    let issuer_end = "https://idp.example.com/metadata</saml:Issuer><saml:Subject>";
    if response.matches(issuer_end).count() != 1 {
        return Err("expected one assertion Issuer".into());
    }
    sign_template(&response.replacen(
        issuer_end,
        &format!(
            "https://idp.example.com/metadata</saml:Issuer>{}<saml:Subject>",
            signature_template(reference_id)?
        ),
        1,
    ))
}

fn verify_detailed(xml: &str) -> Result<SignatureVerification, SamlError> {
    verify_signatures_detailed_with_profile(
        &mut 0,
        xml,
        &[SP_SIGNING_CERT.to_string()],
        None,
        XmlLimits::default(),
        XmlSignatureProfile::AllowProviderSupportedForCompatibility,
    )
}

#[test]
fn a_reference_through_a_prefixed_id_covers_no_assertion() -> Result<(), Box<dyn std::error::Error>>
{
    let signed_through_prefixed_id = assertion_signed_through(
        &format!(r#"xmlns:x="urn:example:x" x:ID="_q" ID="{ASSERTION_ID}""#),
        "_q",
    )?;
    assert!(matches!(
        verify_detailed(&signed_through_prefixed_id),
        Err(SamlError::SignedReferenceMismatch)
    ));

    let response_signed = sign_template(&signed_through_prefixed_id.replacen(
        "</saml:Issuer><samlp:Status>",
        &format!(
            "</saml:Issuer>{}<samlp:Status>",
            signature_template(RESPONSE_ID)?
        ),
        1,
    ))?;
    let result = verify_detailed(&response_signed)?;
    let [signature] = result.verified_embedded_signatures() else {
        return Err(format!(
            "expected only the response signature as evidence: {:?}",
            result.verified_embedded_signatures()
        )
        .into());
    };
    assert!(signature.response_covered() && !signature.assertion_directly_covered());
    assert!(!result.assertion_directly_covered());
    Ok(())
}

#[test]
fn a_reference_to_the_unqualified_id_covers_its_assertion_after_a_byte_order_mark(
) -> Result<(), Box<dyn std::error::Error>> {
    let signed = assertion_signed_through(
        &format!(r#"ID="{ASSERTION_ID}" xmlns:x="urn:example:x" x:ID="_q""#),
        ASSERTION_ID,
    )?;
    for xml in [signed.clone(), format!("\u{feff}{signed}")] {
        assert!(verify_detailed(&xml)?.assertion_directly_covered());
    }
    Ok(())
}

#[test]
fn a_prefixed_id_that_repeats_another_id_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let signed = assertion_signed_through(&format!(r#"ID="{ASSERTION_ID}""#), ASSERTION_ID)?;
    let with_status = |attributes: &str| {
        signed.replacen("<samlp:Status>", &format!("<samlp:Status {attributes}>"), 1)
    };

    assert!(matches!(
        verify_detailed(&with_status(&format!(
            r#"xmlns:x="urn:example:x" ID="_status" x:ID="{ASSERTION_ID}""#
        ))),
        Err(SamlError::PotentialWrappingAttack)
    ));
    assert!(
        verify_detailed(&with_status(&format!(r#"xmlns:ID="{ASSERTION_ID}""#)))?
            .assertion_directly_covered()
    );
    Ok(())
}

#[test]
fn a_signature_beside_the_assertion_it_references_does_not_cover_it(
) -> Result<(), Box<dyn std::error::Error>> {
    let beside = sign_template(&RESPONSE.replacen(
        "</saml:Issuer><samlp:Status>",
        &format!(
            "</saml:Issuer>{}<samlp:Status>",
            signature_template(ASSERTION_ID)?
        ),
        1,
    ))?;
    for profile in [
        XmlSignatureProfile::AllowProviderSupportedForCompatibility,
        XmlSignatureProfile::ExcludeWeakAlgorithms,
        XmlSignatureProfile::StrictRsaSha2,
    ] {
        let result = verify_signatures_detailed_with_profile(
            &mut 0,
            &beside,
            &[SP_SIGNING_CERT.to_string()],
            None,
            XmlLimits::default(),
            profile,
        );
        assert!(
            matches!(result, Err(SamlError::SignedReferenceMismatch)),
            "{profile:?}: {result:?}"
        );
    }
    Ok(())
}
