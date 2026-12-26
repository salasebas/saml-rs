use saml_rs::{
    EndpointUrl, EntityId, IdentityProvider, IdpConfig, MetadataTrustPolicy, ReplayPolicy,
    SamlError, SamlValidationContext, SoapChannel, SoapRequest, SpDescriptor, SsoEndpoint,
    TimeWindowField,
};
use std::time::{Duration, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const REQUESTER: &str = "https://shop.example.org";
const TARGET: &str = "https://carrier.example.org";
const ENDPOINT: &str = "https://idp.example.org/map";
const REQUEST: &str = r#"<p:NameIDMappingRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_map" Version="2.0"
    IssueInstant="1970-01-01T00:00:00Z" Destination="https://idp.example.org/map">
    <a:Issuer>https://shop.example.org</a:Issuer>
    <a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
        NameQualifier="https://idp.example.org" SPNameQualifier="https://shop.example.org">abc</a:NameID>
    <p:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
        SPNameQualifier="https://carrier.example.org"/>
</p:NameIDMappingRequest>"#;

fn idp() -> Result<IdentityProvider, SamlError> {
    Ok(IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.org")?,
            SsoEndpoint::redirect("https://idp.example.org/sso")?,
        )
        .build()?,
    )
    .with_clock(|| UNIX_EPOCH))
}

fn peer(entity: &str, attributes: &str) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(entity)?,
        &format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}" {attributes}>
        <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{entity}/acs" index="0"/>
        </SPSSODescriptor></EntityDescriptor>"#
        ),
        MetadataTrustPolicy::Unverified,
    )
}

fn validation() -> Result<SamlValidationContext<'static>, SamlError> {
    Ok(
        SamlValidationContext::new(UNIX_EPOCH + Duration::from_secs(1), ReplayPolicy::NoCache)
            .with_recipient_endpoint(EndpointUrl::try_new(ENDPOINT)?),
    )
}

#[test]
fn expired_mapping_metadata_blocks_lookup_at_validation_or_issuance() -> TestResult {
    let expires = r#"validUntil="1970-01-01T00:00:01Z""#;
    let expires_at_issuance = r#"validUntil="1970-01-01T00:00:02Z""#;
    let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, REQUEST)?;
    for (from, to, issued_at) in [
        (expires, "", UNIX_EPOCH),
        ("", expires, UNIX_EPOCH),
        ("", expires_at_issuance, UNIX_EPOCH + Duration::from_secs(2)),
    ] {
        let result = idp()?.with_clock(move || issued_at).answer_name_id_mapping(
            &peer(REQUESTER, from)?,
            &peer(TARGET, to)?,
            request.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            validation()?,
            |_| unreachable!(),
        );
        assert!(matches!(
            result,
            Err(SamlError::TimeWindowInvalid {
                field: TimeWindowField::MetadataValidUntil
            })
        ));
    }
    Ok(())
}

#[test]
fn mapping_authenticates_the_issuer_and_receiving_endpoint_before_lookup() -> TestResult {
    let idp = idp()?;
    let requester = peer(REQUESTER, "")?;
    let target = peer(TARGET, "")?;
    let receive = |xml: &str, validation| {
        let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, xml)?;
        idp.answer_name_id_mapping(
            &requester,
            &target,
            request.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            validation,
            |_| unreachable!(),
        )
    };
    for xml in [
        REQUEST.replace("<a:Issuer>https://shop.example.org</a:Issuer>", ""),
        REQUEST.replacen(REQUESTER, TARGET, 1),
        REQUEST.replace("<a:Issuer>", r#"<a:Issuer Format="urn:other">"#),
    ] {
        assert!(matches!(
            receive(&xml, validation()?),
            Err(SamlError::IssuerMismatch { .. })
        ));
    }
    assert!(matches!(
        receive(&REQUEST.replace(ENDPOINT, TARGET), validation()?),
        Err(SamlError::DestinationMismatch { .. })
    ));
    assert!(matches!(
        receive(
            REQUEST,
            SamlValidationContext::new(UNIX_EPOCH, ReplayPolicy::NoCache)
        ),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn mapping_refuses_unsupported_sources_before_lookup() -> TestResult {
    let idp = idp()?;
    let requester = peer(REQUESTER, "")?;
    let target = peer(TARGET, "")?;
    let qualifier = r#"NameQualifier="https://idp.example.org""#;
    let sp_qualifier = r#"SPNameQualifier="https://shop.example.org""#;
    for xml in [
        REQUEST.replace(qualifier, ""),
        REQUEST.replace(qualifier, r#"NameQualifier="urn:other""#),
        REQUEST.replace(sp_qualifier, ""),
        REQUEST.replace(sp_qualifier, r#"SPNameQualifier="urn:other""#),
        REQUEST.replace(qualifier, &format!(r#"{qualifier} SPProvidedID="alias""#)),
        REQUEST.replacen(":persistent", ":transient", 1),
        REQUEST.replace("abc", &"a".repeat(257)),
        REQUEST.replace("a:NameID", "a:BaseID"),
        REQUEST.replace("a:NameID", "a:EncryptedID"),
    ] {
        let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, &xml)?;
        let reply = idp.answer_name_id_mapping(
            &requester,
            &target,
            request.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            validation()?,
            |_| unreachable!(),
        )?;
        assert!(reply.envelope().contains("status:InvalidNameIDPolicy"));
    }
    Ok(())
}

#[test]
fn mapping_refuses_missing_grants_and_never_falls_back_to_plaintext() -> TestResult {
    use saml_rs::constants::{namespace::PROTOCOL, status_code};

    let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, REQUEST)?;
    let idp = idp()?;
    let requester = peer(REQUESTER, "")?;
    let target = peer(TARGET, "")?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let refusal = |subject: &str| -> Result<String, Box<dyn std::error::Error>> {
        let mut looked_up = None;
        let reply = idp.answer_name_id_mapping(
            &requester,
            &target,
            &request.envelope().replace(">abc<", &format!(">{subject}<")),
            channel,
            validation()?,
            |mapping| {
                looked_up = Some(mapping.source_id.to_owned());
                None
            },
        )?;
        assert_eq!(looked_up.as_deref(), Some(subject));
        let body = saml_rs::SoapBodyElement::from_envelope(reply.envelope())?;
        let doc = roxmltree::Document::parse(body.xml())?;
        let root = doc.root_element();
        assert_eq!(body.local_name(), "NameIDMappingResponse");
        assert_eq!(root.attribute("InResponseTo"), Some("_map"));
        let status = root
            .children()
            .find(|node| node.has_tag_name((PROTOCOL, "Status")))
            .ok_or("missing Status")?;
        let code = status.first_element_child().ok_or("missing StatusCode")?;
        assert!(code.has_tag_name((PROTOCOL, "StatusCode")));
        assert_eq!(code.attribute("Value"), Some(status_code::RESPONDER));
        let subcode = code
            .first_element_child()
            .ok_or("missing nested StatusCode")?;
        assert!(subcode.has_tag_name((PROTOCOL, "StatusCode")));
        assert_eq!(
            subcode.attribute("Value"),
            Some(status_code::INVALID_NAME_ID_POLICY)
        );
        assert!(!root
            .descendants()
            .any(|node| matches!(node.tag_name().name(), "NameID" | "EncryptedID")));
        let id = root.attribute("ID").ok_or("missing response ID")?;
        Ok(body.xml().replace(id, "_response"))
    };
    assert_eq!(refusal("abc")?, refusal("unknown")?);
    let authorized = idp.answer_name_id_mapping(
        &requester,
        &target,
        request.envelope(),
        channel,
        validation()?,
        |_| Some("xyz".into()),
    );
    #[cfg(not(crypto))]
    assert!(matches!(authorized, Err(SamlError::Unsupported(_))));
    #[cfg(crypto)]
    assert!(matches!(authorized, Err(SamlError::MissingMetadata(_))));
    assert!(matches!(
        idp.answer_name_id_mapping(
            &requester,
            &requester,
            request.envelope(),
            channel,
            validation()?,
            |_| unreachable!()
        ),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[cfg(crypto)]
#[test]
fn mapping_verifies_a_present_signature_before_lookup() -> TestResult {
    use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
    use saml_rs::{
        AcsEndpoint, CertificatePem, Credentials, PrivateKeyPem, ServiceProvider, SpConfig,
        X509Credential,
    };
    let key = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    let cert = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    let entity = EntityId::try_new(REQUESTER)?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            entity.clone(),
            AcsEndpoint::post("https://shop.example.org/acs")?,
        )
        .credentials(
            Credentials::default().with_signing_credential(X509Credential::new(
                CertificatePem::new(cert),
                PrivateKeyPem::new(key),
            )),
        )
        .build()?,
    );
    let requester = SpDescriptor::from_metadata_xml(
        entity,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let signed = sign_saml_xml(
        REQUEST,
        true,
        &read_private_key(key, None)?,
        cert,
        saml_rs::constants::signature_algorithm::RSA_SHA256,
        &[],
        None,
    )?;
    let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, &signed)?;
    let target = peer(TARGET, "")?;
    let idp = idp()?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let mut lookup = None;
    let denied = idp.answer_name_id_mapping(
        &requester,
        &target,
        request.envelope(),
        channel,
        validation()?,
        |mapping| {
            lookup = Some(format!("{mapping:?}"));
            None
        },
    )?;
    let debug = lookup.ok_or("valid signed request did not reach the store")?;
    assert!(!debug.contains("abc"));
    assert!(denied.envelope().contains("status:InvalidNameIDPolicy"));
    let encrypted = sign_saml_xml(
        ENCRYPTED,
        true,
        &read_private_key(key, None)?,
        cert,
        saml_rs::constants::signature_algorithm::RSA_SHA256,
        &[],
        None,
    )?;
    let encrypted = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, &encrypted)?;
    for tampered in [
        request.envelope().replace(">abc<", ">xyz<"),
        encrypted.envelope().replace("aes128-gcm", "unknown"),
    ] {
        assert!(matches!(
            idp.answer_name_id_mapping(
                &requester,
                &target,
                &tampered,
                channel,
                validation()?,
                |_| unreachable!()
            ),
            Err(SamlError::SignatureVerification { .. })
        ));
    }
    Ok(())
}

#[test]
fn mapping_checks_version_before_consulting_the_store() -> TestResult {
    let receive = |version: &str| {
        let xml = REQUEST.replace(r#"Version="2.0""#, &format!(r#"Version="{version}""#));
        let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, &xml)?;
        idp()?.answer_name_id_mapping(
            &peer(REQUESTER, "")?,
            &peer(TARGET, "")?,
            request.envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            validation()?,
            |_| unreachable!(),
        )
    };
    assert!(matches!(receive("1.1"), Err(SamlError::ProtocolProfile(_))));
    for (version, major) in [("2.1", false), ("3.0", true)] {
        let response = receive(version)?;
        assert!(response.envelope().contains("status:VersionMismatch"));
        assert_eq!(
            response.envelope().contains("status:RequestVersionTooHigh"),
            major
        );
    }
    Ok(())
}

const ENCRYPTED: &str = include_str!("../../tests/fixtures/interop/xmlsec1-mapping.xml");

#[cfg(not(crypto))]
#[test]
fn mapping_cannot_resolve_encrypted_input_without_crypto() -> TestResult {
    let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, ENCRYPTED)?;
    let reply = idp()?.answer_name_id_mapping(
        &peer(REQUESTER, "")?,
        &peer(TARGET, "")?,
        request.envelope(),
        SoapChannel::mutually_authenticated_confidential(),
        validation()?,
        |_| unreachable!(),
    )?;
    assert!(reply.envelope().contains("status:InvalidNameIDPolicy"));
    Ok(())
}

#[cfg(all(crypto, not(feature = "crypto-fips")))]
#[test]
fn mapping_validates_the_encrypted_source_before_lookup() -> TestResult {
    use saml_rs::{CertificatePem, Credentials, PrivateKeyPem, X509Credential, XmlPolicy};
    let configured =
        |cert: &str, key: &str, xml| -> Result<_, SamlError> {
            Ok(IdentityProvider::new(
                IdpConfig::builder(
                    EntityId::try_new("https://idp.example.org")?,
                    SsoEndpoint::redirect("https://idp.example.org/sso")?,
                )
                .credentials(Credentials::default().with_decryption_credential(
                    X509Credential::new(CertificatePem::new(cert), PrivateKeyPem::new(key)),
                ))
                .xml(xml)
                .build()?,
            ))
        };
    let cert = include_str!("../../tests/fixtures/key/idp/cert.cer");
    let key = include_str!("../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
    let receiver = configured(cert, key, XmlPolicy::default())?;
    let sp_cert = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    let sp_key = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    let wrong = configured(sp_cert, sp_key, XmlPolicy::default())?;

    let strict = configured(
        cert,
        key,
        XmlPolicy {
            schema_validator: Some(|xml| {
                if xml.contains("source-alice") {
                    Err("rejected source".into())
                } else {
                    Ok(())
                }
            }),
            ..XmlPolicy::default()
        },
    )?;
    let xml = ENCRYPTED;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, xml)?;
    let entity = EntityId::try_new(TARGET)?;
    let carrier = saml_rs::ServiceProvider::new(
        saml_rs::SpConfig::builder(
            entity.clone(),
            saml_rs::AcsEndpoint::post("https://carrier.example.org/acs")?,
        )
        .credentials(
            Credentials::default().with_decryption_credential(X509Credential::new(
                CertificatePem::new(sp_cert),
                PrivateKeyPem::new(sp_key),
            )),
        )
        .build()?,
    );
    let target = SpDescriptor::from_metadata_xml(
        entity,
        carrier.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let mut limited = XmlPolicy::default();
    limited.encryption.max_decryption_work = 0;
    assert!(matches!(
        configured(cert, key, limited)?.answer_name_id_mapping(
            &peer(REQUESTER, "")?,
            &target,
            request.envelope(),
            channel,
            validation()?,
            |_| unreachable!()
        ),
        Err(SamlError::LimitExceeded {
            limit: saml_rs::ResourceLimit::DecryptionWork,
            ..
        })
    ));
    let reply = receiver.answer_name_id_mapping(
        &peer(REQUESTER, "")?,
        &target,
        request.envelope(),
        channel,
        validation()?,
        |mapping| {
            assert_eq!(mapping.source_id, "source-alice");
            Some("target-alice".into())
        },
    )?;
    assert!(reply.envelope().contains("status:Success"));
    assert!(reply.envelope().contains("EncryptedID"));
    assert!(!reply.envelope().contains("target-alice"));
    assert!(!reply.envelope().contains("source-alice"));
    let requester = peer(REQUESTER, "")?;
    for idp in [&receiver, &wrong] {
        let mut cache = saml_rs::InMemoryReplayCache::with_clock(|| UNIX_EPOCH);
        let mut deny = |envelope: &str| {
            idp.answer_name_id_mapping(
                &requester,
                &target,
                envelope,
                channel,
                SamlValidationContext::with_cache(UNIX_EPOCH, &mut cache)
                    .with_recipient_endpoint(EndpointUrl::try_new(ENDPOINT)?)
                    .with_replay_retention(Duration::from_secs(300)),
                |_| None,
            )
        };
        assert!(matches!(
            deny(&request.envelope().replace(ENDPOINT, TARGET)),
            Err(SamlError::DestinationMismatch { .. })
        ));
        assert!(deny(request.envelope())?
            .envelope()
            .contains("status:InvalidNameIDPolicy"));
        assert!(matches!(
            deny(request.envelope()),
            Err(SamlError::ReplayDetected { .. })
        ));
    }
    let other = "https://other.example.org";
    for (idp, from, input) in [
        (&wrong, REQUESTER, xml.to_owned()),
        (&strict, REQUESTER, xml.to_owned()),
        (&receiver, other, xml.replace(REQUESTER, other)),
        (&receiver, REQUESTER, xml.replace("aes128-gcm", "unknown")),
        (
            &receiver,
            REQUESTER,
            xml.replace(
                "</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>",
                "</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAA",
            ),
        ),
    ] {
        let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, &input)?;
        let denied = idp.answer_name_id_mapping(
            &peer(from, "")?,
            &target,
            request.envelope(),
            channel,
            validation()?,
            |_| unreachable!(),
        )?;
        assert!(denied.envelope().contains("status:InvalidNameIDPolicy"));
        assert!(!denied.envelope().contains("source-alice"));
    }
    Ok(())
}

fn mapping_sp() -> Result<saml_rs::ServiceProvider, SamlError> {
    use saml_rs::{AcsEndpoint, ServiceProvider, SpConfig};
    Ok(ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(REQUESTER)?,
            AcsEndpoint::post("https://shop.example.org/acs")?,
        )
        .validation(saml_rs::tests::policies_without_crypto::sp_validation_without_crypto())
        .build()?,
    ))
}

fn mapping_idp() -> Result<saml_rs::IdpConfigBuilder, SamlError> {
    Ok(IdpConfig::builder(
        EntityId::try_new("https://idp.example.org")?,
        SsoEndpoint::redirect("https://idp.example.org/sso")?,
    )
    .name_id_mapping_service(EndpointUrl::try_new(ENDPOINT)?))
}

fn mapping_descriptor(idp: &IdentityProvider) -> Result<saml_rs::IdpDescriptor, SamlError> {
    saml_rs::IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.org")?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )
}

#[test]
fn mapping_requires_current_idp_metadata_at_both_ends_of_the_exchange() -> TestResult {
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };
    let seconds = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&seconds);
    let sp = mapping_sp()?
        .with_clock(move || UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::Relaxed)));
    let idp = IdentityProvider::new(
        mapping_idp()?
            .metadata_lifetime(saml_rs::metadata::MetadataLifetime::ValidUntil(
                UNIX_EPOCH + Duration::from_secs(1),
            ))
            .build()?,
    );
    let descriptor = mapping_descriptor(&idp)?;
    let target = EntityId::try_new(TARGET)?;
    let start = || {
        sp.identity_provider(&descriptor)
            .start_name_id_mapping("abc", &target)
    };
    let pending = start()?;
    seconds.store(1, Ordering::Relaxed);
    assert!(matches!(
        start(),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil
        })
    ));
    assert!(matches!(
        pending.finish("", SoapChannel::mutually_authenticated_confidential()),
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil
        })
    ));
    Ok(())
}

fn denied_mapping<'a>(
    provider: saml_rs::IdentityProviderPeer<'a>,
    idp: &IdentityProvider,
) -> Result<(saml_rs::StartedNameIdMapping<'a>, saml_rs::SoapResponse), SamlError> {
    let target = peer(TARGET, "")?;
    let pending = provider.start_name_id_mapping("a<&b", target.entity_id())?;
    assert_eq!(pending.request().endpoint().as_str(), ENDPOINT);
    let response = idp
        .service_provider(&peer(REQUESTER, "")?)
        .answer_name_id_mapping(
            &target,
            pending.request().envelope(),
            SoapChannel::mutually_authenticated_confidential(),
            validation()?,
            |mapping| {
                assert_eq!(mapping.source_id, "a<&b");
                None
            },
        )?;
    Ok((pending, response))
}

#[cfg(crypto)]
#[test]
fn mapping_checks_the_idp_signature_before_reporting_a_refusal() -> TestResult {
    let sp = mapping_sp()?;
    let config = mapping_idp()?;
    let key = include_str!("../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
    let cert = include_str!("../../tests/fixtures/key/idp/cert.cer");
    let config = config.credentials(saml_rs::Credentials::default().with_signing_credential(
        saml_rs::X509Credential::new(
            saml_rs::CertificatePem::new(cert),
            saml_rs::PrivateKeyPem::new(key),
        ),
    ));
    let idp = IdentityProvider::new(config.build()?);
    let descriptor = mapping_descriptor(&idp)?;
    let provider = sp.identity_provider(&descriptor);
    let channel = SoapChannel::mutually_authenticated_confidential();
    use saml_rs::crypto::{keys::read_private_key, sign_saml_xml};
    let signed = || -> Result<_, SamlError> {
        let (pending, denied) = denied_mapping(provider, &idp)?;
        let body = saml_rs::SoapBodyElement::from_envelope(denied.envelope())?;
        let xml = sign_saml_xml(
            body.xml(),
            true,
            &read_private_key(key, None)?,
            cert,
            saml_rs::constants::signature_algorithm::RSA_SHA256,
            &[],
            None,
        )?;
        Ok((pending, saml_rs::SoapResponse::try_new(&xml)?))
    };
    let (pending, response) = signed()?;
    assert!(matches!(
        pending.finish(response.envelope(), channel),
        Err(SamlError::StatusNotSuccess { .. })
    ));
    let (pending, response) = signed()?;
    let altered = response
        .envelope()
        .replace("InvalidNameIDPolicy", "UnknownPrincipal");
    assert!(matches!(
        pending.finish(&altered, channel),
        Err(SamlError::SignatureVerification { .. })
    ));
    Ok(())
}

#[test]
fn mapping_binds_even_a_refusal_to_one_authenticated_exchange() -> TestResult {
    use saml_rs::{Status, SubordinateStatusCode};
    let sp = mapping_sp()?;
    let idp = IdentityProvider::new(mapping_idp()?.build()?);
    let descriptor = mapping_descriptor(&idp)?;
    let provider = sp.identity_provider(&descriptor);
    let requester = peer(REQUESTER, "")?;
    let target = peer(TARGET, "")?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let start = || provider.start_name_id_mapping("a<&b", target.entity_id());
    let exchange = || denied_mapping(provider, &idp);
    let (pending, denied) = exchange()?;
    let addressed = denied.envelope().replacen(
        "InResponseTo=",
        r#"Destination="https://shop.example.org" InResponseTo="#,
        1,
    );
    assert!(matches!(
        pending.finish(&addressed, channel),
        Err(SamlError::ProtocolProfile(_))
    ));
    #[cfg(not(crypto))]
    {
        let (pending, denied) = exchange()?;
        let signed = denied.envelope().replacen(
            ":Issuer><",
            r##":Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/><"##,
            1,
        );
        assert!(matches!(
            pending.finish(&signed, channel),
            Err(SamlError::Unsupported(_))
        ));
    }
    let (pending, denied) = exchange()?;
    let body = saml_rs::SoapBodyElement::from_envelope(pending.request().envelope())?;
    let request = crate::xml::protocol_element::parse_saml(body.xml())?;
    let policy = crate::xml::protocol_element::at_most_one_child(
        &request,
        crate::constants::namespace::PROTOCOL,
        "NameIDPolicy",
    )?
    .ok_or("missing mapping policy")?;
    assert_eq!(
        crate::xml::xs_boolean(policy.attr("AllowCreate")),
        Some(false)
    );
    assert!(matches!(
        start()?.finish(denied.envelope(), channel),
        Err(SamlError::InResponseToMismatch { .. })
    ));
    assert!(matches!(pending.finish(denied.envelope(), channel),
        Err(SamlError::StatusNotSuccess { status, .. }) if status == Status::responder().with_subordinate(SubordinateStatusCode::invalid_name_id_policy())));
    let (pending, denied) = exchange()?;
    assert!(matches!(
        pending.finish(
            &denied.envelope().replace("https://idp.example.org", TARGET),
            channel
        ),
        Err(SamlError::IssuerMismatch { .. })
    ));
    let (pending, denied) = exchange()?;
    assert!(matches!(
        pending.finish(denied.envelope(), SoapChannel::unattested()),
        Err(SamlError::SoapChannelProtection)
    ));
    assert!(matches!(
        provider.start_name_id_mapping("abc", requester.entity_id()),
        Err(SamlError::Invalid(_))
    ));
    for payload in ["<a:NameID>clear</a:NameID>", "<a:EncryptedID/>",
        "<a:EncryptedID><x:EncryptedData/></a:EncryptedID>",
        r#"<a:EncryptedID><x:EncryptedData><x:CipherData><x:CipherValue>YQ==</x:CipherValue></x:CipherData></x:EncryptedData><x:EncryptedKey><x:CipherData><x:CipherReference URI="https://other.example.org/key"/></x:CipherData></x:EncryptedKey></a:EncryptedID>"#,
        r#"<a:EncryptedID><x:EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Content"><x:CipherData><x:CipherValue>YQ==</x:CipherValue></x:CipherData></x:EncryptedData></a:EncryptedID>"#,
        "<a:EncryptedID><x:EncryptedData><x:CipherData><x:CipherValue> </x:CipherValue></x:CipherData></x:EncryptedData></a:EncryptedID>",
    ] {
        let pending = start()?;
        let body = saml_rs::SoapBodyElement::from_envelope(pending.request().envelope())?;
        let id = crate::xml::protocol_element::parse_saml(body.xml())?.required_attr("ID")?;
        let response = saml_rs::SoapResponse::try_new(&format!(
            r#"<p:NameIDMappingResponse xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"
              xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:x="http://www.w3.org/2001/04/xmlenc#" ID="_response" Version="2.0"
              IssueInstant="1970-01-01T00:00:00Z" InResponseTo="{id}">
              <a:Issuer>https://idp.example.org</a:Issuer>
              <p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
              {payload}</p:NameIDMappingResponse>"#
        ))?;
        assert!(matches!(
            pending.finish(response.envelope(), channel),
            Err(SamlError::ProtocolProfile(_))
        ));
    }
    Ok(())
}
