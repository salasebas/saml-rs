use std::hint::black_box;
#[cfg(not(saml_bench_allocations))]
use std::time::{Duration, Instant};

use crate::binding::{
    decode_base64_with_limit, deflate_raw_decode, deflate_raw_encode, encode_base64,
};
use crate::constants::{
    data_encryption_algorithm::AES_256_GCM, key_encryption_algorithm::RSA_OAEP_MGF1P,
    signature_algorithm::RSA_SHA256, ParserType,
};
use crate::crypto::verify::{
    metadata_verification_context, verify_signatures_detailed_with_profile,
    verify_signatures_in_document, SignatureSource,
};
use crate::crypto::{self, keys};
use crate::metadata::IdpMetadata;
use crate::xml::{
    dom, extract_with_limits, fields::login_response_fields, validate_protocol_profile,
};
use crate::{CertificatePem, SamlError, XmlLimits, XmlSignatureProfile};

const REQUEST: &[u8] = include_bytes!("../../tests/fixtures/misc/request.xml");
const CAPTURE: &str = include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/response.xml");
const BOTH: &str = include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/both.xml");
const IDP: &str = include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/idp.xml");
const KEY: &str =
    include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/sp-signing-key.pem");
const CERT: &str =
    include_str!("../../tests/fixtures/interop/simplesamlphp-2.5.2/sp-signing-cert.pem");

#[cfg(saml_bench_allocations)]
pub(crate) fn measure<T>(
    name: &str,
    mut run: impl FnMut() -> Result<T, SamlError>,
) -> Result<(), SamlError> {
    measure_with_setup(name, || (), |_| run())
}

#[cfg(saml_bench_allocations)]
fn measure_with_setup<I, T>(
    name: &str,
    setup: impl Fn() -> I,
    mut run: impl FnMut(&I) -> Result<T, SamlError>,
) -> Result<(), SamlError> {
    drop(black_box(run(&setup())?));
    for _ in 0..3 {
        let input = setup();
        let mut result = Ok(());
        let stats = allocation_counter::measure(|| {
            result = run(&input).map(|value| drop(black_box(value)));
        });
        result?;
        println!(
            "heap,{name}/saml-rs,{},{},{}",
            stats.count_total, stats.bytes_total, stats.bytes_max
        );
    }
    Ok(())
}

#[cfg(not(saml_bench_allocations))]
pub(crate) fn measure<T>(
    name: &str,
    mut run: impl FnMut() -> Result<T, SamlError>,
) -> Result<(), SamlError> {
    measure_batches(name, |n| {
        let start = Instant::now();
        for _ in 0..n {
            drop(black_box(run()?));
        }
        Ok(start.elapsed())
    })
}

#[cfg(not(saml_bench_allocations))]
fn measure_with_setup<I, T>(
    name: &str,
    setup: impl Fn() -> I,
    mut run: impl FnMut(&I) -> Result<T, SamlError>,
) -> Result<(), SamlError> {
    measure_batches(name, |n| {
        let mut elapsed = Duration::ZERO;
        for _ in 0..n {
            let input = setup();
            let start = Instant::now();
            drop(black_box(run(&input)?));
            elapsed += start.elapsed();
        }
        Ok(elapsed)
    })
}

#[cfg(not(saml_bench_allocations))]
fn measure_batches(
    name: &str,
    mut batch: impl FnMut(u32) -> Result<Duration, SamlError>,
) -> Result<(), SamlError> {
    let mut iterations = 1;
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
    let certs = idp.as_metadata().signing_key_certificates();
    let mut cases = vec![
        ("signatures-1", CAPTURE.to_owned(), certs, 1),
        ("signatures-2", BOTH.to_owned(), certs, 2),
    ];
    let generated = [CertificatePem::new(include_str!(
        "../../tests/fixtures/interop/keycloak-26.8.3/sp-cert.pem"
    ))];
    if let Some(directory) = std::env::var_os("SAML_BENCH_CORPUS") {
        for name in ["rsa", "groups-100", "groups-500"] {
            let path = std::path::Path::new(&directory).join(format!("{name}.xml"));
            cases.push((name, std::fs::read_to_string(path)?, &generated, 1));
        }
    }
    for (name, source, certs, count) in cases {
        let xml = source.as_str();
        let profile = XmlSignatureProfile::ExcludeWeakAlgorithms;
        let fresh = || {
            certs
                .iter()
                .map(|cert| CertificatePem::new(cert.as_str()))
                .collect::<Vec<_>>()
        };
        let verify = |certs: &[CertificatePem]| {
            verify_signatures_detailed_with_profile(
                &mut 0,
                black_box(xml),
                certs,
                None,
                limits,
                profile,
            )?
            .require_verified()
        };
        let verified = verify(certs)?;
        assert!(verified.response_covered());
        assert_eq!(verified.assertion_directly_covered(), count == 2);
        assert_eq!(verified.signatures().len(), count);
        measure(&format!("parse/{name}"), || {
            dom::parse_document(black_box(xml), limits)
        })?;
        measure(&format!("verify/{name}"), || verify(certs))?;
        measure_with_setup(&format!("verify-cold/{name}"), fresh, |keys| verify(keys))?;
        let read = || dom::parse_qualified_document(black_box(xml), limits);
        let root = read()?;
        measure(&format!("parse-qualified/{name}"), read)?;
        measure(&format!("verify-tree/{name}"), || {
            verify_signatures_in_document(
                &mut 0,
                &mut SignatureSource::new(black_box(xml)),
                black_box(&root),
                certs,
                None,
                profile,
            )?
            .require_verified()
        })?;
        let context = metadata_verification_context(certs, None, profile)?;
        let provider =
            || bergshamra::verify_all(&context, black_box(xml)).map_err(crate::error::crypto_err);
        let signatures = provider()?;
        assert_eq!(signatures.len(), count);
        for signature in signatures {
            assert!(signature.all_reference_digests_verified());
        }
        measure(&format!("verify-provider/{name}"), provider)?;
        measure_with_setup(&format!("verify-provider-keys/{name}"), fresh, |keys| {
            let context = metadata_verification_context(keys, None, profile)?;
            bergshamra::verify_all(&context, black_box(xml)).map_err(crate::error::crypto_err)
        })?;
        if count == 1 {
            let first = || {
                let document = uppsala::parse(black_box(xml)).map_err(crate::error::xml_err)?;
                bergshamra::dsig::verify::verify_document_with_source(
                    &context,
                    &document,
                    Some(xml),
                )
                .map_err(crate::error::crypto_err)
            };
            assert!(first()?.all_reference_digests_verified());
            measure(&format!("verify-provider-first/{name}"), first)?;
            let suffix = if name == "signatures-1" {
                String::new()
            } else {
                format!("-{name}")
            };
            let assertion = &xml[verified.into_content_range()];
            measure(&format!("xml/profile-tree{suffix}"), || {
                validate_protocol_profile(black_box(&root), ParserType::SamlResponse)
            })?;
            measure(&format!("xml/status-tree{suffix}"), || {
                crate::xml::status::status_from_root(black_box(&root))?.require_success()
            })?;
            measure(&format!("xml/fields{suffix}"), || {
                Ok(login_response_fields(black_box(assertion)))
            })?;
            let fields = login_response_fields(assertion);
            measure(&format!("xml/extract{suffix}"), || {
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

mod aggregate;
mod xml;
