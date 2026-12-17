use std::hint::black_box;
use std::time::{Duration, Instant};

use crate::binding::{
    decode_base64_with_limit, deflate_raw_decode, deflate_raw_encode, encode_base64,
};
use crate::constants::{
    data_encryption_algorithm::AES_256_GCM, key_encryption_algorithm::RSA_OAEP_MGF1P,
    signature_algorithm::RSA_SHA256, CertUse, ParserType,
};
use crate::crypto::{self, keys, verify::verify_signatures_detailed_with_profile};
use crate::metadata::IdpMetadata;
use crate::xml::{
    dom, extract_with_limits, fields::login_response_fields, validate_protocol_profile,
};
use crate::{SamlError, XmlLimits, XmlSignatureProfile};

const REQUEST: &[u8] = include_bytes!("../../tests/fixtures/misc/request.xml");
const CAPTURE: &str = include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/response.xml");
const BOTH: &str = include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/both.xml");
const IDP: &str = include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/idp.xml");
const KEY: &str =
    include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/sp-signing-key.pem");
const CERT: &str =
    include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/sp-signing-cert.pem");

fn measure<T>(name: &str, mut run: impl FnMut() -> Result<T, SamlError>) -> Result<(), SamlError> {
    let mut iterations = 1;
    let mut batch = |n| {
        let start = Instant::now();
        for _ in 0..n {
            drop(black_box(run()?));
        }
        Ok::<_, SamlError>(start.elapsed())
    };
    while batch(iterations)? < Duration::from_millis(50) {
        iterations *= 2;
    }
    for _ in 0..7 {
        let ns = batch(iterations)?.as_secs_f64() * 1e9 / f64::from(iterations);
        println!("internal,{name}/saml-rs,{ns}");
    }
    Ok(())
}

#[test]
#[ignore = "release benchmark of private SAML operations"]
fn components() -> Result<(), Box<dyn std::error::Error>> {
    let limits = XmlLimits::default();
    let encoded = encode_base64(CAPTURE.as_bytes());
    let decode = || decode_base64_with_limit(black_box(&encoded), limits.max_bytes);
    assert_eq!(decode()?, CAPTURE.as_bytes());
    measure("binding/base64", decode)?;
    let compressed = deflate_raw_encode(REQUEST)?;
    let inflate = || deflate_raw_decode(black_box(&compressed), limits.max_bytes);
    assert_eq!(inflate()?, REQUEST);
    measure("binding/deflate", || deflate_raw_encode(black_box(REQUEST)))?;
    measure("binding/inflate", inflate)?;

    let idp = IdpMetadata::from_xml(IDP)?;
    let certs = idp.as_metadata().x509_certificates(CertUse::Signing);
    for (count, xml) in [(1, CAPTURE), (2, BOTH)] {
        let verify = || {
            verify_signatures_detailed_with_profile(
                &mut 0,
                black_box(xml),
                certs,
                None,
                limits,
                XmlSignatureProfile::ExcludeWeakAlgorithms,
            )?
            .require_verified()
        };
        let verified = verify()?;
        assert!(verified.response_covered());
        assert_eq!(verified.assertion_directly_covered(), count == 2);
        assert_eq!(verified.signatures().len(), count);
        measure(&format!("parse/signatures-{count}"), || {
            dom::parse_document(black_box(xml), limits)
        })?;
        measure(&format!("verify/signatures-{count}"), verify)?;
        if count == 1 {
            let assertion = verified.into_content();
            measure("xml/profile", || {
                validate_protocol_profile(black_box(xml), ParserType::SamlResponse, limits)
            })?;
            measure("xml/status", || {
                crate::validator::check_status(black_box(xml), ParserType::SamlResponse, limits)
            })?;
            measure("xml/fields", || {
                Ok(login_response_fields(black_box(&assertion)))
            })?;
            let fields = login_response_fields(&assertion);
            measure("xml/extract", || {
                extract_with_limits(black_box(xml), &fields, limits)
            })?;
        }
    }
    let key = keys::read_private_key(KEY, None)?;
    let query = format!(
        "SAMLRequest={}&SigAlg={}",
        crate::binding::encode_percent(&encode_base64(&compressed)),
        crate::binding::encode_percent(RSA_SHA256)
    );
    let sign = || crypto::sign_octet_string(black_box(&query), &key, RSA_SHA256);
    let signature = sign()?;
    let verify =
        || crypto::verify_octet_string_signature(black_box(&query), &signature, CERT, RSA_SHA256);
    assert!(verify()?);
    measure("keys/private", || {
        keys::read_private_key(black_box(KEY), None)
    })?;
    measure("keys/cert", || keys::load_certificate(black_box(CERT)))?;
    measure("crypto/sign", sign)?;
    measure("crypto/verify", verify)?;
    let encrypt = || {
        crypto::encrypt_assertion(
            black_box(CAPTURE),
            CERT,
            AES_256_GCM,
            RSA_OAEP_MGF1P,
            "saml",
        )
    };
    let encrypted = encrypt()?;
    let decrypt = || {
        crypto::decrypt_assertion_with_limits(
            black_box(&encrypted),
            &key,
            crypto::AssertionDecryptionOptions::default(),
            limits,
        )
    };
    let (_, assertion) = decrypt()?;
    assert_eq!(
        dom::parse_fragment_with_limits(&assertion, limits)?
            .root
            .local_name,
        "Assertion"
    );
    measure("crypto/encrypt", encrypt)?;
    measure("crypto/decrypt", decrypt)?;
    Ok(())
}
