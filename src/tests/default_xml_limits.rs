use saml_rs::constants::ParserType;
use saml_rs::validator::check_status;
use saml_rs::xml::dom::parse_document;
use saml_rs::xml::{extract, extract_with_limits};
use saml_rs::SamlError;
use saml_rs::XmlLimits;

#[test]
fn internal_parsers_enforce_xml_limits() -> Result<(), Box<dyn std::error::Error>> {
    let xml = format!(
        "<Response xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\"><Status><StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></Status>{}</Response>",
        " ".repeat(XmlLimits::default().max_bytes)
    );
    let raised = XmlLimits {
        max_bytes: xml.len(),
        ..XmlLimits::default()
    };
    let defaults = [
        parse_document(&xml, saml_rs::XmlLimits::default()).map(drop),
        check_status(&xml, ParserType::SamlResponse, XmlLimits::default()),
        extract(&xml, &[]).map(drop),
    ];
    for result in defaults {
        assert!(matches!(result, Err(SamlError::LimitExceeded { .. })));
    }
    parse_document(&xml, raised)?;
    check_status(&xml, ParserType::SamlResponse, raised)?;
    extract_with_limits(&xml, &[], raised)?;

    #[cfg(crypto)]
    {
        use saml_rs::crypto::{verify_signature, verify_signature_with_limits};

        assert!(matches!(
            verify_signature(&xml, &[]),
            Err(SamlError::LimitExceeded { .. })
        ));
        assert_eq!(
            verify_signature_with_limits(&xml, &[], raised)?,
            (false, None)
        );
    }
    Ok(())
}

#[test]
fn default_limits_are_the_documented_values() {
    assert_eq!(
        XmlLimits::default(),
        XmlLimits {
            max_bytes: 1_048_576,
            max_depth: 1_024,
            max_elements: 50_000,
            max_attributes_per_element: 64,
            max_attribute_value_bytes: 16_384,
            max_element_text_bytes: 1_048_576,
        }
    );
    assert_eq!(
        saml_rs::XmlPolicy::default().redirect_inflate_max_bytes,
        1_048_576
    );
}

#[test]
fn nesting_past_the_parser_depth_cap_is_a_depth_limit_even_without_limits() {
    let depth = usize::from(u16::MAX) + 1;
    let xml = format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
    let policy = saml_rs::XmlPolicy {
        limits: XmlLimits::unbounded(),
        ..saml_rs::XmlPolicy::default()
    };

    let result = saml_rs::metadata::IdpMetadata::from_xml_with_policy(&xml, &policy);

    assert!(
        matches!(
            result,
            Err(SamlError::LimitExceeded {
                limit: saml_rs::ResourceLimit::XmlDepth,
                maximum: 65_535,
            })
        ),
        "expected the XML depth limit of 65,535, got {:?}",
        result.map(drop)
    );
}

#[test]
fn a_document_at_the_parser_depth_cap_is_read_on_a_2_mib_thread(
) -> Result<(), Box<dyn std::error::Error>> {
    const IDP_METADATA: &str = include_str!("../../tests/fixtures/metadata/description-idp.xml");
    const SUPPORT_CONTACT: &str = "<ContactPerson contactType=\"support\">";
    const IDP: &str = "https://idp.example.com/metadata";
    const IDP_SSO: &str = "https://idp.example.com/sso";
    let extension_depth = 30_000;
    let entity_depth = "EntityDescriptor/ContactPerson/Extensions"
        .split('/')
        .count()
        + extension_depth;
    let wrappers = usize::from(u16::MAX) - entity_depth;
    let entity = IDP_METADATA.trim().replacen(
        SUPPORT_CONTACT,
        &format!(
            "{SUPPORT_CONTACT}<Extensions>{}{}</Extensions>",
            "<a>".repeat(extension_depth),
            "</a>".repeat(extension_depth),
        ),
        1,
    );
    let xml = format!(
        "<EntitiesDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\">{}{entity}{}",
        "<EntitiesDescriptor>".repeat(wrappers - 1),
        "</EntitiesDescriptor>".repeat(wrappers),
    );

    let read = move || -> Result<(), Box<dyn std::error::Error>> {
        let policy = saml_rs::XmlPolicy {
            limits: XmlLimits::unbounded(),
            ..saml_rs::XmlPolicy::default()
        };
        let metadata = saml_rs::metadata::IdpMetadata::from_xml_with_policy(&xml, &policy)?;
        assert_eq!(
            metadata
                .clone()
                .single_sign_on_location(saml_rs::constants::Binding::Post)
                .as_deref(),
            Some(IDP_SSO)
        );
        assert!(format!("{metadata:?}").contains(IDP_SSO));

        let aggregate = saml_rs::MetadataAggregate::from_xml(
            &xml,
            saml_rs::MetadataTrustPolicy::Unverified,
            XmlLimits::unbounded(),
        )?;
        assert!(format!("{aggregate:?}").contains(IDP));
        let idp = aggregate.idp_descriptor(&saml_rs::EntityId::try_new(IDP)?)?;
        assert_eq!(
            idp.single_sign_on_location(saml_rs::SsoRequestBinding::Post)?
                .as_ref()
                .map(saml_rs::EndpointUrl::as_str),
            Some(IDP_SSO)
        );

        #[cfg(crypto)]
        assert_eq!(
            saml_rs::crypto::verify_signature_with_limits(&xml, &[], XmlLimits::unbounded())?,
            (false, None)
        );
        Ok(())
    };
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || read().map_err(|error| error.to_string()))?
        .join()
        .map_err(|_| "reading the document panicked")??;
    Ok(())
}

#[cfg(crypto)]
fn nested_in_root(xml: &str, root_end: &str, levels: usize) -> String {
    xml.replacen(
        root_end,
        &format!(
            "{}{}{root_end}",
            "<a>".repeat(levels),
            "</a>".repeat(levels)
        ),
        1,
    )
}

#[cfg(crypto)]
fn assert_crypto_depth_limit<T>(result: Result<T, SamlError>) {
    assert!(
        matches!(
            result,
            Err(SamlError::LimitExceeded {
                limit: saml_rs::ResourceLimit::XmlDepth,
                maximum: 128,
            })
        ),
        "expected the signature and decryption depth limit of 128, got {:?}",
        result.map(drop)
    );
}

#[cfg(crypto)]
#[test]
fn signing_and_verification_read_128_levels_and_refuse_deeper_as_a_depth_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::crypto::{keys::read_private_key, sign_saml_xml, verify_signature_with_limits};
    const KEY: &str = include_str!("../../tests/fixtures/key/prime256v1/privkey.pkcs8.pem");
    const CERT: &str = include_str!("../../tests/fixtures/key/prime256v1/cert.pem");
    const ROOT_END: &str = "</samlp:Response>";
    let unsigned = nested_in_root(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"></samlp:Response>"#,
        ROOT_END,
        127,
    );
    let key = read_private_key(KEY, None)?;
    let sign = |xml: &str| {
        sign_saml_xml(
            xml,
            true,
            &key,
            CERT,
            saml_rs::constants::signature_algorithm::ECDSA_SHA256,
            &[],
            None,
        )
    };
    let signed = sign(&unsigned)?;
    assert_crypto_depth_limit(sign(&unsigned.replacen("</a>", "<a></a></a>", 1)));

    let certificate: String = CERT
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let certificates = [certificate];

    let (verified, _) = verify_signature_with_limits(&signed, &certificates, XmlLimits::default())?;
    assert!(verified, "a signed document 128 levels deep should verify");

    assert_crypto_depth_limit(verify_signature_with_limits(
        &signed.replacen("</a>", "<a></a></a>", 1),
        &certificates,
        XmlLimits::default(),
    ));
    Ok(())
}

#[cfg(all(
    any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"),
    not(feature = "crypto-fips")
))]
#[test]
fn decryption_refuses_nesting_past_128_levels_as_a_depth_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::{
        data_encryption_algorithm::AES_256_GCM, key_encryption_algorithm::RSA_OAEP_MGF1P,
    };
    use saml_rs::crypto::enc::{
        decrypt_assertion_with_limits, encrypt_assertion, AssertionDecryptionOptions,
    };
    use saml_rs::crypto::keys::read_private_key;
    const KEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    const RESPONSE: &str = include_str!("../../tests/fixtures/misc/response.xml");
    let encrypted = encrypt_assertion(RESPONSE, CERT, AES_256_GCM, RSA_OAEP_MGF1P, "saml")?;
    let key = read_private_key(KEY, None)?;

    assert_crypto_depth_limit(decrypt_assertion_with_limits(
        &nested_in_root(&encrypted, "</samlp:Response>", 128),
        &key,
        AssertionDecryptionOptions::default(),
        XmlLimits::default(),
    ));
    Ok(())
}
