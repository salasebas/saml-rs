use super::*;
use crate::ResourceLimit;

const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_11_WITH_COMMENTS: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const PROFILES: [XmlSignatureProfile; 3] = [
    XmlSignatureProfile::AllowWeakAlgorithms,
    XmlSignatureProfile::ExcludeWeakAlgorithms,
    XmlSignatureProfile::StrictRsaSha2,
];

fn transform(algorithm: &str) -> String {
    format!(r#"<ds:Transform Algorithm="{algorithm}"/>"#)
}

fn method(element: &str, algorithm: &str) -> String {
    format!(r#"<ds:{element} Algorithm="{algorithm}"/>"#)
}

fn reference(uri: &str, transforms: &str) -> String {
    format!(
        r#"<ds:Reference URI="{uri}">{transforms}{}<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>"#,
        method("DigestMethod", digest_algorithm::SHA256),
    )
}

fn saml_transforms() -> String {
    format!(
        "<ds:Transforms>{}{}</ds:Transforms>",
        transform(transform_algorithm::ENVELOPED_SIGNATURE),
        transform(transform_algorithm::EXC_C14N)
    )
}

fn signed_info(canonicalization: &str, signature_method: &str, references: &str) -> String {
    format!(
        "<ds:SignedInfo>{}{}{references}</ds:SignedInfo>",
        method("CanonicalizationMethod", canonicalization),
        method("SignatureMethod", signature_method),
    )
}

fn saml_signed_info() -> String {
    signed_info(
        transform_algorithm::EXC_C14N,
        RSA_SHA256,
        &reference("#_response", &saml_transforms()),
    )
}

fn signature(children: &str) -> String {
    format!(
        r#"<ds:Signature xmlns:ds="{}">{children}</ds:Signature>"#,
        namespace::DSIG
    )
}

const SIGNATURE_VALUE: &str = "<ds:SignatureValue>AAAA</ds:SignatureValue>";

fn response(signature: &str) -> String {
    format!(
        r#"<samlp:Response xmlns:samlp="{}" ID="_response"><saml:Issuer xmlns:saml="{}" ID="_issuer">https://idp.example.com</saml:Issuer>{signature}</samlp:Response>"#,
        namespace::PROTOCOL,
        namespace::ASSERTION,
    )
}

fn preflight(signature: &str, profile: XmlSignatureProfile) -> Result<(), SamlError> {
    let xml = response(signature);
    let document = parse_document(&xml)?;
    preflight_signature_processing(&document, SignatureSelection::All(&mut 0), profile).map(drop)
}

fn signed_response(
    info: &str,
    declarations: &str,
    count: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let root = signature(&format!("{info}{SIGNATURE_VALUE}"));
    let extra = root.repeat(count - 1);
    let template = response(&format!(
        "{root}<samlp:Extensions>{extra}</samlp:Extensions>"
    ))
    .replacen(
        r#" ID="_response""#,
        &format!(r#"{declarations} ID="_response""#),
        1,
    )
    .replace(">AAAA<", "><");
    sign_template(&template)
}

fn verify_response(
    xml: &str,
    profile: XmlSignatureProfile,
) -> Result<SignatureVerification, SamlError> {
    verify_signatures_detailed_with_profile(
        &mut 0,
        xml,
        &[CertificatePem::new(SP_SIGNING_CERT)],
        None,
        XmlLimits::default(),
        profile,
    )
}

#[test]
fn signature_limit_counts_only_signatures_selected_for_verification(
) -> Result<(), Box<dyn std::error::Error>> {
    let at_limit = signed_response(&saml_signed_info(), "", 16)?;
    let over_limit = signed_response(&saml_signed_info(), "", 17)?;
    for profile in PROFILES {
        assert!(verified(&verify_response(&at_limit, profile)?)?.response_covered());
        let result = verify_response(&over_limit, profile);
        assert!(
            matches!(
                result,
                Err(SamlError::LimitExceeded {
                    limit: ResourceLimit::XmlSignatures,
                    maximum: 16,
                })
            ),
            "{profile:?}: {result:?}"
        );
    }
    assert!(verify_signature(&over_limit, &[SP_SIGNING_CERT.to_string()])?.0);
    Ok(())
}

#[test]
fn signed_info_limit_counts_the_element_itself_and_all_descendant_elements(
) -> Result<(), Box<dyn std::error::Error>> {
    const TEMPLATE_ELEMENTS: usize = 9;
    let with_elements = |total: usize| {
        let extra = r#"<x:e xmlns:x="urn:example:extension"/>"#.repeat(total - TEMPLATE_ELEMENTS);
        let info =
            saml_signed_info().replace("</ds:SignedInfo>", &format!("{extra}</ds:SignedInfo>"));
        signed_response(&info, "", 1)
    };
    let certs = [SP_SIGNING_CERT.to_string()];
    assert!(verify_signature(&with_elements(64)?, &certs)?.0);
    let result = verify_signature(&with_elements(65)?, &certs);
    assert!(
        matches!(
            result,
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::SignedInfoElements,
                maximum: 64,
            })
        ),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn canonicalization_work_includes_prefixes_and_accumulates_across_signatures(
) -> Result<(), Box<dyn std::error::Error>> {
    let exclusive = transform_algorithm::EXC_C14N;
    let with_prefixes = |count| {
        let list = (1..count)
            .map(|index| format!("p{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        let with_list = |name: &str, prefixes: &str| {
            format!(
                r#"<ds:{name} Algorithm="{exclusive}"><ec:InclusiveNamespaces xmlns:ec="{exclusive}" PrefixList="{prefixes}"/></ds:{name}>"#
            )
        };
        let info = saml_signed_info()
            .replace(
                &method("CanonicalizationMethod", exclusive),
                &with_list("CanonicalizationMethod", "p0"),
            )
            .replace(&transform(exclusive), &with_list("Transform", &list));
        signed_response(&info, "", 1)
    };
    let bindings = |count| {
        (0..count)
            .map(|index| format!(r#" xmlns:p{index}="urn:n""#))
            .collect::<String>()
    };
    let declarations = bindings(14);
    let inclusive = saml_signed_info().replace(&transform(exclusive), &transform(C14N_10));
    let implicit = saml_signed_info().replace(&transform(exclusive), "");
    let fewer_bindings = bindings(12);
    let long_binding = fewer_bindings.replacen("urn:n", &format!("urn:{}", "a".repeat(2_048)), 1);
    let profile = XmlSignatureProfile::ExcludeWeakAlgorithms;
    for xml in [
        with_prefixes(31)?,
        signed_response(&inclusive, &declarations, 1)?,
        signed_response(&saml_signed_info(), &declarations, 2)?,
        signed_response(&implicit, &fewer_bindings, 2)?,
    ] {
        assert!(verified(&verify_response(&xml, profile)?)?.response_covered());
    }
    for xml in [
        with_prefixes(32)?,
        signed_response(&inclusive, &declarations, 2)?,
        signed_response(&implicit, &long_binding, 2)?,
    ] {
        let result = verify_response(&xml, profile);
        assert!(
            matches!(
                result,
                Err(SamlError::LimitExceeded {
                    limit: ResourceLimit::CanonicalizationWorkPerElement,
                    maximum: 32,
                })
            ),
            "{result:?}"
        );
    }
    Ok(())
}

fn algorithm_unsupported(result: &Result<(), SamlError>) -> bool {
    matches!(result, Err(SamlError::AlgorithmUnsupported))
}

fn reference_mismatch(result: &Result<(), SamlError>) -> bool {
    matches!(result, Err(SamlError::SignedReferenceMismatch))
}

fn unsupported_uri(result: &Result<(), SamlError>) -> bool {
    matches!(
        result,
        Err(SamlError::ReferenceResolution {
            reason: ReferenceResolutionReason::UnsupportedReferenceUri
        })
    )
}

fn external_uri(result: &Result<(), SamlError>) -> bool {
    matches!(
        result,
        Err(SamlError::ReferenceResolution {
            reason: ReferenceResolutionReason::ExternalReference
        })
    )
}

fn accepted(result: &Result<(), SamlError>) -> bool {
    result.is_ok()
}

#[test]
fn reference_targets_are_a_bare_same_document_name() {
    assert!(matches!(reference_target("#_assertion"), Ok("_assertion")));
    for uri in ["", "#", "#xpointer(/)", "#xpointer(id('_assertion'))"] {
        assert!(
            matches!(
                reference_target(uri),
                Err(SamlError::ReferenceResolution {
                    reason: ReferenceResolutionReason::UnsupportedReferenceUri
                })
            ),
            "{uri:?}"
        );
    }
    for uri in ["https://evil.example.com/x", "Cargo.toml", "cid:attachment"] {
        assert!(
            matches!(
                reference_target(uri),
                Err(SamlError::ReferenceResolution {
                    reason: ReferenceResolutionReason::ExternalReference
                })
            ),
            "{uri:?}"
        );
    }
}

#[test]
fn preflight_accepts_only_the_transform_lists_each_profile_allows() {
    let enveloped = transform(transform_algorithm::ENVELOPED_SIGNATURE);
    let with = |second: &str| format!("<ds:Transforms>{enveloped}{second}</ds:Transforms>");
    let foreign = format!(
        r#"<Transform xmlns="urn:example:other" Algorithm="{}"/>"#,
        transform_algorithm::EXC_C14N
    );
    let xpath =
        format!(r#"<ds:Transform Algorithm="{XPATH}"><ds:XPath>1</ds:XPath></ds:Transform>"#);
    type Check = fn(&Result<(), SamlError>) -> bool;
    let cases: [(&str, String, Check, Check); 14] = [
        ("enveloped only", with(""), accepted, accepted),
        (
            "exclusive",
            with(&transform(transform_algorithm::EXC_C14N)),
            accepted,
            accepted,
        ),
        (
            "exclusive with comments",
            with(&transform(transform_algorithm::EXC_C14N_WITH_COMMENTS)),
            accepted,
            accepted,
        ),
        (
            "Canonical XML 1.0",
            with(&transform(C14N_10)),
            accepted,
            algorithm_unsupported,
        ),
        (
            "Canonical XML 1.1 with comments",
            with(&transform(C14N_11_WITH_COMMENTS)),
            accepted,
            algorithm_unsupported,
        ),
        (
            "XPath filter",
            with(&xpath),
            algorithm_unsupported,
            algorithm_unsupported,
        ),
        (
            "XSLT",
            with(&transform(XSLT)),
            algorithm_unsupported,
            algorithm_unsupported,
        ),
        (
            "Transform outside the XML-DSig namespace",
            with(&foreign),
            algorithm_unsupported,
            algorithm_unsupported,
        ),
        (
            "two canonicalization transforms",
            with(&transform(transform_algorithm::EXC_C14N).repeat(2)),
            reference_mismatch,
            reference_mismatch,
        ),
        (
            "enveloped twice",
            with(&enveloped),
            reference_mismatch,
            reference_mismatch,
        ),
        (
            "canonicalization first",
            format!(
                "<ds:Transforms>{}{enveloped}</ds:Transforms>",
                transform(transform_algorithm::EXC_C14N)
            ),
            reference_mismatch,
            reference_mismatch,
        ),
        (
            "canonicalization only",
            format!(
                "<ds:Transforms>{}</ds:Transforms>",
                transform(transform_algorithm::EXC_C14N)
            ),
            reference_mismatch,
            reference_mismatch,
        ),
        (
            "empty Transforms",
            "<ds:Transforms/>".into(),
            reference_mismatch,
            reference_mismatch,
        ),
        (
            "no Transforms",
            String::new(),
            reference_mismatch,
            reference_mismatch,
        ),
    ];
    for (case, transforms, relaxed, strict) in cases {
        let signature = signature(&format!(
            "{}{SIGNATURE_VALUE}",
            signed_info(
                transform_algorithm::EXC_C14N,
                RSA_SHA256,
                &reference("#_response", &transforms)
            )
        ));
        for profile in PROFILES {
            let expected = match profile {
                XmlSignatureProfile::StrictRsaSha2 => strict,
                XmlSignatureProfile::ExcludeWeakAlgorithms
                | XmlSignatureProfile::AllowWeakAlgorithms => relaxed,
            };
            let result = preflight(&signature, profile);
            assert!(expected(&result), "{case}, {profile:?}: {result:?}");
        }
    }
}

#[test]
fn preflight_accepts_only_a_bare_same_document_reference_uri() {
    for (uri, expected) in [
        ("#_response", accepted as fn(&Result<(), SamlError>) -> bool),
        ("", unsupported_uri),
        ("#xpointer(/)", unsupported_uri),
        ("#xpointer(id('_response'))", unsupported_uri),
        ("Cargo.toml", external_uri),
    ] {
        let signature = signature(&format!(
            "{}{SIGNATURE_VALUE}",
            signed_info(
                transform_algorithm::EXC_C14N,
                RSA_SHA256,
                &reference(uri, &saml_transforms())
            )
        ));
        for profile in PROFILES {
            let result = preflight(&signature, profile);
            assert!(expected(&result), "{uri:?}, {profile:?}: {result:?}");
        }
    }
}

#[test]
fn preflight_refuses_a_signature_child_that_is_missing_or_repeated() {
    let methods = format!(
        "{}{}",
        method("CanonicalizationMethod", transform_algorithm::EXC_C14N),
        method("SignatureMethod", RSA_SHA256)
    );
    let one_reference = reference("#_response", &saml_transforms());
    let digest = method("DigestMethod", digest_algorithm::SHA256);
    let reference_with =
        |inner: &str| format!(r##"<ds:Reference URI="#_response">{inner}</ds:Reference>"##);
    let saml_signed_info = saml_signed_info();
    let cases = [
        ("SAML signature", format!("{saml_signed_info}{SIGNATURE_VALUE}"), true),
        (
            "SAML signature with KeyInfo",
            format!("{saml_signed_info}{SIGNATURE_VALUE}<ds:KeyInfo/>"),
            true,
        ),
        ("no SignedInfo", SIGNATURE_VALUE.into(), false),
        (
            "two SignedInfo",
            format!("{saml_signed_info}{saml_signed_info}{SIGNATURE_VALUE}"),
            false,
        ),
        ("no SignatureValue", saml_signed_info.clone(), false),
        (
            "two SignatureValue",
            format!("{saml_signed_info}{SIGNATURE_VALUE}{SIGNATURE_VALUE}"),
            false,
        ),
        (
            "two KeyInfo",
            format!("{saml_signed_info}{SIGNATURE_VALUE}<ds:KeyInfo/><ds:KeyInfo/>"),
            false,
        ),
        (
            "Object",
            format!("{saml_signed_info}{SIGNATURE_VALUE}<ds:Object/>"),
            false,
        ),
        (
            "two CanonicalizationMethod",
            format!(
                "<ds:SignedInfo>{}{methods}{one_reference}</ds:SignedInfo>{SIGNATURE_VALUE}",
                method("CanonicalizationMethod", transform_algorithm::EXC_C14N)
            ),
            false,
        ),
        (
            "two SignatureMethod",
            format!(
                "<ds:SignedInfo>{methods}{}{one_reference}</ds:SignedInfo>{SIGNATURE_VALUE}",
                method("SignatureMethod", RSA_SHA256)
            ),
            false,
        ),
        (
            "two HMACOutputLength",
            format!(
                r#"<ds:SignedInfo>{}<ds:SignatureMethod Algorithm="{}"><ds:HMACOutputLength>256</ds:HMACOutputLength><ds:HMACOutputLength>256</ds:HMACOutputLength></ds:SignatureMethod>{one_reference}</ds:SignedInfo>{SIGNATURE_VALUE}"#,
                method("CanonicalizationMethod", transform_algorithm::EXC_C14N),
                bergshamra::core::algorithm::HMAC_SHA256,
            ),
            false,
        ),
        (
            "no Reference",
            format!("<ds:SignedInfo>{methods}</ds:SignedInfo>{SIGNATURE_VALUE}"),
            false,
        ),
        (
            "two Reference",
            format!(
                "<ds:SignedInfo>{methods}{one_reference}{one_reference}</ds:SignedInfo>{SIGNATURE_VALUE}"
            ),
            false,
        ),
        (
            "two Transforms",
            format!(
                "<ds:SignedInfo>{methods}{}</ds:SignedInfo>{SIGNATURE_VALUE}",
                reference_with(&format!(
                    "{}{}{digest}<ds:DigestValue>AAAA</ds:DigestValue>",
                    saml_transforms(),
                    saml_transforms()
                ))
            ),
            false,
        ),
        (
            "two DigestMethod",
            format!(
                "<ds:SignedInfo>{methods}{}</ds:SignedInfo>{SIGNATURE_VALUE}",
                reference_with(&format!(
                    "{}{digest}{digest}<ds:DigestValue>AAAA</ds:DigestValue>",
                    saml_transforms()
                ))
            ),
            false,
        ),
        (
            "two DigestValue",
            format!(
                "<ds:SignedInfo>{methods}{}</ds:SignedInfo>{SIGNATURE_VALUE}",
                reference_with(&format!(
                    "{}{digest}<ds:DigestValue>AAAA</ds:DigestValue><ds:DigestValue>AAAA</ds:DigestValue>",
                    saml_transforms()
                ))
            ),
            false,
        ),
    ];
    for (case, children, shaped) in cases {
        for profile in PROFILES {
            let result = preflight(&signature(&children), profile);
            if shaped {
                assert!(result.is_ok(), "{case}, {profile:?}: {result:?}");
            } else {
                assert!(
                    reference_mismatch(&result),
                    "{case}, {profile:?}: {result:?}"
                );
            }
        }
    }
}

fn enforce_algorithms(signed_info: &str, profile: XmlSignatureProfile) -> Result<(), SamlError> {
    let xml = response(&signature(&format!("{signed_info}{SIGNATURE_VALUE}")));
    let document = parse_document(&xml)?;
    let signature = document_signatures(&document, 1)
        .into_iter()
        .next()
        .ok_or(SamlError::SignatureMissing)?;
    enforce_profile_algorithms(&document, signature, profile)
}

#[test]
fn strict_profile_accepts_only_rsa_sha2_and_exclusive_canonicalization() {
    let shaped = |canonicalization: &str, signature_method: &str, digest: &str| {
        signed_info(
            canonicalization,
            signature_method,
            &format!(
                r##"<ds:Reference URI="#_response">{}{}<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>"##,
                saml_transforms(),
                method("DigestMethod", digest)
            ),
        )
    };
    for (canonicalization, signature_method, digest) in [
        (
            transform_algorithm::EXC_C14N,
            RSA_SHA256,
            digest_algorithm::SHA256,
        ),
        (
            transform_algorithm::EXC_C14N,
            RSA_SHA384,
            digest_algorithm::SHA384,
        ),
        (
            transform_algorithm::EXC_C14N,
            RSA_SHA512,
            digest_algorithm::SHA512,
        ),
        (
            transform_algorithm::EXC_C14N_WITH_COMMENTS,
            RSA_SHA256,
            digest_algorithm::SHA256,
        ),
    ] {
        let result = enforce_algorithms(
            &shaped(canonicalization, signature_method, digest),
            XmlSignatureProfile::StrictRsaSha2,
        );
        assert!(
            result.is_ok(),
            "{canonicalization}, {signature_method}: {result:?}"
        );
    }
    for (canonicalization, signature_method, digest) in [
        (C14N_10, RSA_SHA256, digest_algorithm::SHA256),
        (
            transform_algorithm::EXC_C14N,
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            digest_algorithm::SHA256,
        ),
        (
            transform_algorithm::EXC_C14N,
            RSA_SHA256,
            "http://www.w3.org/2000/09/xmldsig#sha1",
        ),
    ] {
        let signed_info = shaped(canonicalization, signature_method, digest);
        let strict = enforce_algorithms(&signed_info, XmlSignatureProfile::StrictRsaSha2);
        assert!(
            algorithm_unsupported(&strict),
            "{canonicalization}, {signature_method}, {digest}: {strict:?}"
        );
        let default = enforce_algorithms(&signed_info, XmlSignatureProfile::ExcludeWeakAlgorithms);
        assert!(
            default.is_ok(),
            "{canonicalization}, {signature_method}, {digest}: {default:?}"
        );
    }
}

#[test]
fn preflight_refuses_a_comment_in_signed_info_canonicalized_with_comments() {
    let commented = |canonicalization: &str| {
        signature(&format!(
            "{}{SIGNATURE_VALUE}",
            signed_info(
                canonicalization,
                RSA_SHA256,
                &format!(
                    "<!-- unsigned -->{}",
                    reference("#_response", &saml_transforms())
                )
            )
        ))
    };
    for profile in PROFILES {
        let refused = preflight(
            &commented(transform_algorithm::EXC_C14N_WITH_COMMENTS),
            profile,
        );
        assert!(reference_mismatch(&refused), "{profile:?}: {refused:?}");
        let without_comments = preflight(&commented(transform_algorithm::EXC_C14N), profile);
        assert!(
            without_comments.is_ok(),
            "{profile:?}: {without_comments:?}"
        );
        let uncommented = preflight(
            &signature(&format!(
                "{}{SIGNATURE_VALUE}",
                signed_info(
                    transform_algorithm::EXC_C14N_WITH_COMMENTS,
                    RSA_SHA256,
                    &reference("#_response", &saml_transforms())
                )
            )),
            profile,
        );
        assert!(uncommented.is_ok(), "{profile:?}: {uncommented:?}");
    }
}
