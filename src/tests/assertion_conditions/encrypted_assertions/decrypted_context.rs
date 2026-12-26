use super::*;
use bergshamra::{encrypt, EncContext, KeysManager};
use saml_rs::config::{
    AssertionElementEncryption, AttributeEncryptionPolicy, IdentifierEncryptionPolicy,
};
use saml_rs::constants::transform_algorithm::{C14N, ENVELOPED_SIGNATURE};
use saml_rs::crypto::enc::{encrypt_assertion_elements, EncryptionRecipient};
use saml_rs::crypto::keys::load_certificate;

const ENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

const ASSERTION_NAMESPACE: &str = r#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#;

fn encrypt_assertion_as_written(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    encrypt_in_wrapper(
        xml,
        "saml:Assertion",
        "saml:EncryptedAssertion",
        RSA_OAEP_MGF1P,
        "",
    )
}

/// Replace the first `element` of `xml`, as written, with a `wrapper` that
/// carries it encrypted for the service provider.
fn encrypt_in_wrapper(
    xml: &str,
    element: &str,
    wrapper: &str,
    key_transport: &str,
    key_transport_parameters: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find(&format!("<{element}")).ok_or("missing element")?;
    let end_tag = format!("</{element}>");
    let end = xml[start..].find(&end_tag).ok_or("unterminated element")? + start + end_tag.len();
    let template = format!(
        r#"<xenc:EncryptedData xmlns:xenc="{ENC}" Type="{ENC}Element"><xenc:EncryptionMethod Algorithm="{AES_128_GCM}"/><ds:KeyInfo xmlns:ds="{DSIG}"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{key_transport}">{key_transport_parameters}</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
    );
    let mut keys = KeysManager::new();
    keys.add_key(load_certificate(CERT)?);
    let encrypted_data = encrypt(
        &EncContext::new(keys),
        &template,
        &xml.as_bytes()[start..end],
    )?;
    Ok(format!(
        "{}<{wrapper}>{encrypted_data}</{wrapper}>{}",
        &xml[..start],
        &xml[end..]
    ))
}

fn declare_on_wrapper(
    xml: &str,
    wrapper: &str,
    declarations: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let start_tag = format!("<{wrapper}>");
    if xml.matches(&start_tag).count() != 1 {
        return Err(format!("expected one {wrapper} start tag").into());
    }
    Ok(xml.replacen(&start_tag, &format!("<{wrapper}{declarations}>"), 1))
}

#[test]
fn a_decrypted_assertion_signature_verifies_with_the_namespaces_the_response_declares(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(require_signed())?;
    let unsigned = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let key = read_private_key(PRIVKEY, None)?;
    let inherited_prefix =
        drop_assertion_namespace_declaration(&sign_first_assertion(&unsigned, RSA_SHA256)?)?;
    let inclusive_transforms = [ENVELOPED_SIGNATURE.to_string(), C14N.to_string()];
    let inclusive_in_response = sign_saml_xml(
        &unsigned,
        false,
        &key,
        CERT,
        RSA_SHA256,
        &inclusive_transforms,
        None,
    )?;
    for signed_assertion in [inherited_prefix, inclusive_in_response] {
        let plaintext_response =
            sign_saml_xml(&signed_assertion, true, &key, CERT, RSA_SHA256, &[], None)?;
        accept(&exchange, &plaintext_response)?;

        let encrypted = encrypt_assertion_as_written(&signed_assertion)?;
        let session = accept(&exchange, &resign_response(&encrypted)?)?;
        assert_eq!(
            session.name_id().ok_or("missing NameID")?.value(),
            "alice@example.com"
        );
    }
    Ok(())
}

#[test]
fn a_decrypted_assertion_keeps_a_prefix_declared_only_on_its_encrypted_wrapper(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(require_signed())?;
    let unsigned = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?
        .replacen(ASSERTION_NAMESPACE, "", 1)
        .replacen(
            "<saml:Issuer>",
            &format!("<saml:Issuer{ASSERTION_NAMESPACE}>"),
            1,
        );
    let signed_assertion =
        drop_assertion_namespace_declaration(&sign_first_assertion(&unsigned, RSA_SHA256)?)?;
    let encrypted = declare_on_wrapper(
        &encrypt_assertion_as_written(&signed_assertion)?,
        "saml:EncryptedAssertion",
        ASSERTION_NAMESPACE,
    )?;

    let session = accept(&exchange, &resign_response(&encrypted)?)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

/// XML Encryption 1.1 §5.5.2 defines MGF1 with SHA-1 as the mask generation
/// function of RSA-OAEP without `xenc11:MGF`, whatever `ds:DigestMethod`
/// names. Only RustCrypto decrypts a digest and an MGF1 hash that differ.
#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn an_rsa_oaep_key_without_mgf_decrypts_with_mgf1_sha1_under_a_sha256_digest(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::digest_algorithm::SHA256;
    use saml_rs::constants::key_encryption_algorithm::RSA_OAEP;

    let exchange = post_exchange(SpValidationPolicy::default())?;
    let plaintext = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let encrypted = encrypt_in_wrapper(
        &plaintext,
        "saml:Assertion",
        "saml:EncryptedAssertion",
        RSA_OAEP,
        &format!(
            r#"<ds:DigestMethod Algorithm="{SHA256}"/><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/>"#
        ),
    )?;
    let mgf = encrypted.find("<xenc11:MGF").ok_or("missing MGF")?;
    let mgf_end = mgf + encrypted[mgf..].find("/>").ok_or("unterminated MGF")? + "/>".len();
    let without_mgf = format!("{}{}", &encrypted[..mgf], &encrypted[mgf_end..]);

    let session = accept(&exchange, &resign_response(&without_mgf)?)?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(())
}

/// The response of `exchange` with `encrypted` encrypted and signed in the
/// order of Core §6.2, then signed as a whole.
fn encrypted_and_signed(
    exchange: &Exchange,
    encrypted: EncryptedElement,
) -> Result<String, Box<dyn std::error::Error>> {
    let unsigned = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let assertion_protected = match encrypted {
        EncryptedElement::Assertion => encrypt_in_wrapper(
            &sign_first_assertion(&unsigned, RSA_SHA256)?,
            "saml:Assertion",
            encrypted.wrapper(),
            RSA_OAEP_MGF1P,
            "",
        )?,
        EncryptedElement::NameId => sign_first_assertion(
            &encrypt_in_wrapper(
                &unsigned,
                "saml:NameID",
                encrypted.wrapper(),
                RSA_OAEP_MGF1P,
                "",
            )?,
            RSA_SHA256,
        )?,
    };
    sign_response(&assertion_protected)
}

#[derive(Debug, Clone, Copy)]
enum EncryptedElement {
    Assertion,
    NameId,
}

impl EncryptedElement {
    fn wrapper(self) -> &'static str {
        match self {
            Self::Assertion => "saml:EncryptedAssertion",
            Self::NameId => "saml:EncryptedID",
        }
    }
}

fn accepted_values(
    exchange: &Exchange,
    xml: &str,
) -> Result<(String, Vec<String>), Box<dyn std::error::Error>> {
    let mut cache = RecordingReplayCache::default();
    let session = accept_with(
        exchange,
        xml,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache)),
    )?;
    let mut replay_keys: Vec<String> = cache.seen.into_keys().collect();
    replay_keys.sort();
    let values = format!(
        "response={:?} assertion={:?} issued={:?} in_response_to={:?} name_id={:?} \
         attributes={:?} statements={:?} not_before={:?} not_on_or_after={:?} \
         session_not_on_or_after={:?}",
        session.response_id(),
        session.assertion_id(),
        session.assertion_issue_instant(),
        session.in_response_to(),
        session.name_id(),
        session.attributes(),
        session.authn_statements(),
        session.not_before(),
        session.not_on_or_after(),
        session.session_not_on_or_after(),
    );
    Ok((values, replay_keys))
}

const WRAPPER_DECLARATIONS: &[(EncryptedElement, &[&str])] = &[
    (
        EncryptedElement::Assertion,
        &[
            r#" xmlns:ID="_other""#,
            r#" xmlns:IssueInstant="2026-07-15T11:00:00Z""#,
        ],
    ),
    (
        EncryptedElement::NameId,
        &[
            r#" xmlns:Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent""#,
            r#" xmlns:NameQualifier="https://other.example.com""#,
            r#" xmlns:SPNameQualifier="https://other.example.com""#,
            r#" xmlns:SPProvidedID="other""#,
        ],
    ),
];

/// Namespaces in XML 1.0 §3 makes `xmlns:<prefix>` a declaration, not an
/// attribute, and exclusive canonicalization leaves an unused one out of the
/// signed bytes. The decrypted element declares the bindings its wrapper
/// adds, so each declaration reaches it.
#[test]
fn declarations_on_an_encrypted_wrapper_change_no_value_the_service_provider_reads(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(require_signed())?;
    let mut failures = Vec::new();
    for (encrypted, declarations) in WRAPPER_DECLARATIONS {
        let xml = encrypted_and_signed(&exchange, *encrypted)?;
        let expected = accepted_values(&exchange, &xml)?;
        for declaration in *declarations {
            let tampered = declare_on_wrapper(&xml, encrypted.wrapper(), declaration)?;
            match accepted_values(&exchange, &tampered) {
                Ok(read) if read == expected => {}
                Ok(read) => failures.push(format!("{encrypted:?}{declaration}: read {read:?}")),
                Err(error) => {
                    failures.push(format!(
                        "{encrypted:?}{declaration}: refused with {error:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// XML Encryption 1.1 §4.5.2 decrypts `EncryptedData` in the context of its
/// parent, so a wrapper that binds a prefix again moves the elements the
/// plaintext writes with it. `AssertionType` admits no `Conditions` in
/// another namespace.
#[test]
fn a_wrapper_that_binds_a_prefix_of_the_plaintext_again_moves_its_elements(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let conditions_prefix = r#" xmlns:c="urn:oasis:names:tc:SAML:2.0:assertion""#;
    let mut plaintext = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    for (from, to) in [
        (
            "<samlp:Response ".to_owned(),
            format!("<samlp:Response{conditions_prefix} "),
        ),
        ("<saml:Conditions ".to_owned(), "<c:Conditions ".to_owned()),
        (
            "</saml:Conditions>".to_owned(),
            "</c:Conditions>".to_owned(),
        ),
    ] {
        if plaintext.matches(&from).count() != 1 {
            return Err(format!("expected one {from}").into());
        }
        plaintext = plaintext.replacen(&from, &to, 1);
    }
    let xml = sign_response(&encrypt_assertion_as_written(&plaintext)?)?;
    accept(&exchange, &xml)?;

    let moved = declare_on_wrapper(
        &xml,
        "saml:EncryptedAssertion",
        r#" xmlns:c="urn:example:other""#,
    )?;
    expect_error(
        accept(&exchange, &moved),
        |error| matches!(error, SamlError::ProtocolProfile(message) if message.contains("Conditions")),
    )
}

fn declarations(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!(r#" xmlns:{prefix}{index}="urn:example:{prefix}:{index}""#))
        .collect()
}

fn crowded_encrypted_response(
    exchange: &Exchange,
    response_declarations: usize,
    assertion_declarations: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let crowded = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?
        .replacen(
            r#" Version="2.0""#,
            &format!(
                r#"{} Version="2.0""#,
                declarations("r", response_declarations)
            ),
            1,
        )
        .replacen(
            "<saml:Assertion ",
            &format!(
                "<saml:Assertion{} ",
                declarations("a", assertion_declarations)
            ),
            1,
        );
    resign_response(&encrypt_assertion_as_written(&crowded)?)
}

#[test]
fn an_unsigned_decrypted_assertion_is_reported_unsigned_at_the_attribute_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    let allowing = post_exchange(SpValidationPolicy::default())?;
    accept(&allowing, &crowded_encrypted_response(&allowing, 30, 30)?)?;

    let requiring = post_exchange(require_signed())?;
    expect_error(
        accept(&requiring, &crowded_encrypted_response(&requiring, 30, 30)?),
        |error| matches!(error, SamlError::SignatureMissing),
    )
}

fn encrypt_first_assertion_as(
    xml: &str,
    plaintext: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let start = xml.find("<saml:Assertion").ok_or("missing assertion")?;
    let end_tag = "</saml:Assertion>";
    let end = xml[start..].find(end_tag).ok_or("unterminated assertion")? + start + end_tag.len();
    let template = format!(
        r#"<xenc:EncryptedData xmlns:xenc="{ENC}" Type="{ENC}Element"><xenc:EncryptionMethod Algorithm="{AES_128_GCM}"/><ds:KeyInfo xmlns:ds="{DSIG}"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{RSA_OAEP_MGF1P}"/><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
    );
    let mut keys = KeysManager::new();
    keys.add_key(load_certificate(CERT)?);
    let encrypted_data = encrypt(&EncContext::new(keys), &template, plaintext.as_bytes())?;
    resign_response(&format!(
        "{}<saml:EncryptedAssertion>{encrypted_data}</saml:EncryptedAssertion>{}",
        &xml[..start],
        &xml[end..]
    ))
}

#[test]
fn decrypted_plaintext_is_read_with_the_rules_of_the_received_document(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let unsigned = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let start = unsigned
        .find("<saml:Assertion")
        .ok_or("missing assertion")?;
    let end_tag = "</saml:Assertion>";
    let end = unsigned[start..]
        .find(end_tag)
        .ok_or("unterminated assertion")?
        + start
        + end_tag.len();
    let assertion = &unsigned[start..end];
    let start_tag_end = assertion
        .find('>')
        .ok_or("unterminated assertion start tag")?
        + 1;
    let with_child = |child: &str| {
        format!(
            "{}{child}{}",
            &assertion[..start_tag_end],
            &assertion[start_tag_end..]
        )
    };
    let entity_reference = assertion.replacen("alice@example.com", "&principal;", 1);

    for (plaintext, accepted) in [
        (assertion.to_owned(), true),
        (with_child("<?note data?>"), true),
        (
            format!(
                r#"<!DOCTYPE saml:Assertion [<!ENTITY principal "mallory@example.com">]>{entity_reference}"#
            ),
            false,
        ),
        (
            format!(
                r#"<!DOCTYPE saml:Assertion SYSTEM "https://example.com/assertion.dtd">{assertion}"#
            ),
            false,
        ),
        (entity_reference.clone(), false),
        (
            format!(r#"<?xml version="1.0" encoding="UTF-8"?>{assertion}"#),
            false,
        ),
        (
            with_child(r#"<?xml-stylesheet href="https://example.com/style.xsl"?>"#),
            false,
        ),
        (with_child("<?p:note data?>"), false),
    ] {
        let result = accept(
            &exchange,
            &encrypt_first_assertion_as(&unsigned, &plaintext)?,
        );
        if accepted {
            let session = result.map_err(|error| format!("{plaintext}: {error}"))?;
            assert_eq!(
                session.name_id().ok_or("missing NameID")?.value(),
                "alice@example.com"
            );
        } else {
            expect_error(result, |error| matches!(error, SamlError::Xml { .. }))
                .map_err(|error| format!("{plaintext}: {error}"))?;
        }
    }
    Ok(())
}

/// Exclusive C14N leaves an unused namespace declaration out of the signed
/// bytes, so anyone who holds the message can add one.
#[test]
fn a_declaration_outside_the_signature_does_not_change_a_decrypted_value(
) -> Result<(), Box<dyn std::error::Error>> {
    const STORED: &str = "jos\u{c3}\u{a9}@example.com";
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let plaintext = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?
        .replacen("alice@example.com", STORED, 1)
        .replacen(
            "</saml:AuthnStatement>",
            &format!(
                r#"</saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>{STORED}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#
            ),
            1,
        );
    let encrypt_elements = |selected| {
        sign_first_assertion(
            &encrypt_assertion_elements(
                &plaintext,
                &EncryptionRecipient::new([CERT], AES_128_GCM, RSA_OAEP_MGF1P.into()),
                selected,
            )?,
            RSA_SHA256,
        )
    };
    let encrypted_id = encrypt_elements(AssertionElementEncryption {
        identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
        ..AssertionElementEncryption::default()
    })?;
    let encrypted_attribute = encrypt_elements(AssertionElementEncryption {
        attributes: AttributeEncryptionPolicy::EncryptAttributes,
        ..AssertionElementEncryption::default()
    })?;
    for (layout, xml) in [
        (
            "assertion in a signed response",
            resign_response(&encrypt_assertion_as_written(&plaintext)?)?,
        ),
        (
            "identifier in an encrypted signed assertion",
            encrypt_assertion_as_written(&encrypted_id)?,
        ),
        ("identifier in a signed assertion", encrypted_id),
        ("attribute in a signed assertion", encrypted_attribute),
    ] {
        let altered = xml.replacen(
            "<samlp:Response ",
            r#"<samlp:Response xmlns:a="encoding='iso-8859-1'" "#,
            1,
        );
        assert_ne!(altered, xml, "{layout}");
        let session = accept(&exchange, &altered).map_err(|error| format!("{layout}: {error}"))?;
        assert_eq!(session.name_id_value(), Some(STORED), "{layout}");
        assert_eq!(
            session.attributes().first_value("mail"),
            Some(&saml_rs::AttributeValue::new(STORED)),
            "{layout}"
        );
    }
    Ok(())
}

#[test]
fn an_unsigned_response_cannot_make_the_provider_expand_entities(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(SpValidationPolicy::default())?;
    let unsigned = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let start = unsigned
        .find("<saml:Assertion")
        .ok_or("missing assertion")?;
    let end_tag = "</saml:Assertion>";
    let end = unsigned.rfind(end_tag).ok_or("unterminated assertion")? + end_tag.len();
    let plaintext = crate::tests::with_nested_entities(
        "saml:Assertion",
        &unsigned[start..end].replacen("alice@example.com", "alice@example.com&e40;", 1),
    );
    let response = strip_embedded_signatures(&encrypt_first_assertion_as(&unsigned, &plaintext)?)?;
    crate::tests::within_a_minute(move || {
        expect_error(
            accept(&exchange, &response),
            |error| matches!(error, SamlError::Xml { message, .. } if message == "DOCTYPE is not allowed"),
        )
        .map_err(|error| error.to_string())
    })??;
    Ok(())
}

const XML_SCHEMA: &str = r#" xmlns:xs="http://www.w3.org/2001/XMLSchema""#;
const REBOUND_XML_SCHEMA: &str = r#" xmlns:xs="urn:example:rebound""#;

/// The response of `exchange` with a typed attribute value in its assertion.
/// `AttributeValue` declares `xsi`, and declares `xs` too unless
/// `response_declares_xs`, in which case the `Response` declares it.
fn typed_attribute_response(
    exchange: &Exchange,
    response_declares_xs: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let value_declarations = if response_declares_xs { "" } else { XML_SCHEMA };
    let statement = format!(
        r#"<saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"{value_declarations} xsi:type="xs:string">alice@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#
    );
    let mut xml = strip_embedded_signatures(&response_xml(&exchange.response_fields)?)?;
    let mut edits = vec![(
        "</saml:AuthnStatement>".to_owned(),
        format!("</saml:AuthnStatement>{statement}"),
    )];
    if response_declares_xs {
        edits.push((
            "<samlp:Response ".to_owned(),
            format!("<samlp:Response{XML_SCHEMA} "),
        ));
    }
    for (from, to) in edits {
        if xml.matches(&from).count() != 1 {
            return Err(format!("expected one {from}").into());
        }
        xml = xml.replacen(&from, &to, 1);
    }
    Ok(xml)
}

/// Exclusive C14N §3 includes `xs` because the signer lists it for `xsi:type="xs:string"`.
/// Decryption inherits the wrapper's bindings (XML Encryption 1.1 §4.5.2).
/// Only the resulting binding of `xs` matters here, regardless of which ancestor supplies it.
#[test]
fn a_decrypted_assertion_signed_with_a_prefix_list_verifies_only_in_the_signed_context(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = post_exchange(require_signed())?;
    let mail = |session: &SsoSession| session.attributes().first_value("mail").cloned();
    let expected = Some(saml_rs::AttributeValue::new("alice@example.com"));
    let refused = |xml: &str| {
        expect_error(accept(&exchange, xml), |error| {
            matches!(
                error,
                SamlError::SignatureVerification {
                    reason: saml_rs::error::SignatureVerificationReason::ReferenceDigest,
                }
            )
        })
    };

    for response_declares_xs in [false, true] {
        let signed = sign_first_assertion(
            &typed_attribute_response(&exchange, response_declares_xs)?,
            RSA_SHA256,
        )?;
        if !signed.contains(r#"PrefixList="xs""#) {
            return Err("the signer wrote no PrefixList".into());
        }
        let encrypted = resign_response(&encrypt_assertion_as_written(&signed)?)?;
        let mut verifying = vec![
            "",
            r#" xmlns:xsi="urn:example:rebound""#,
            r#" xmlns:other="urn:example:other""#,
        ];
        let mut breaking = vec![REBOUND_XML_SCHEMA];
        if response_declares_xs {
            verifying.push(XML_SCHEMA);
        } else {
            breaking.push(XML_SCHEMA);
        }
        for declarations in verifying {
            let declared = declare_on_wrapper(&encrypted, "saml:EncryptedAssertion", declarations)?;
            let session = accept(&exchange, &declared).map_err(|error| {
                format!(
                    "Response declares xs: {response_declares_xs}, wrapper{declarations}: {error}"
                )
            })?;
            assert_eq!(mail(&session), expected, "wrapper{declarations}");
        }
        for declarations in breaking {
            refused(&declare_on_wrapper(
                &encrypted,
                "saml:EncryptedAssertion",
                declarations,
            )?)
            .map_err(|error| {
                format!(
                    "Response declares xs: {response_declares_xs}, wrapper{declarations}: {error}"
                )
            })?;
        }

        if response_declares_xs {
            let response_start = format!("<samlp:Response{XML_SCHEMA} ");
            if !encrypted.contains(&response_start) {
                return Err("the Response does not declare xs".into());
            }
            let moved = encrypted.replacen(&response_start, "<samlp:Response ", 1);
            refused(&moved).map_err(|error| format!("xs declared nowhere: {error}"))?;
            let restored = declare_on_wrapper(&moved, "saml:EncryptedAssertion", XML_SCHEMA)?;
            let session = accept(&exchange, &restored)
                .map_err(|error| format!("xs moved to the wrapper: {error}"))?;
            assert_eq!(mail(&session), expected, "xs moved to the wrapper");
        }
    }
    Ok(())
}

#[test]
fn simple_sign_covers_the_key_before_the_inner_signature_is_checked(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = Exchange {
        sp: decrypting_sp(
            AcsEndpoint::simple_sign(SP_ACS_SIMPLE)?.with_default(),
            require_signed(),
            XmlPolicy::default(),
        )?,
        ..exchange_simple_sign(SpValidationPolicy::default())?
    };
    let encrypted = encrypt_first(&assertion_signed(&exchange)?, AES_128_GCM, CERT)?;
    let (key, xml) = crate::tests::typed_sso::with_extension_key(&encrypted)?;
    let xml = xml.replacen(
        "<samlp:Status>",
        &format!("<samlp:Extensions>{key}</samlp:Extensions><samlp:Status>"),
        1,
    );
    let session = accept_simple_sign(&exchange, &xml)?;
    assert_eq!(session.name_id(), Some(&principal()));
    Ok(())
}
