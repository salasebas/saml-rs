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
    let request = SoapRequest::try_new(EndpointUrl::try_new(ENDPOINT)?, REQUEST)?;
    let idp = idp()?;
    let requester = peer(REQUESTER, "")?;
    let target = peer(TARGET, "")?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let denied = idp.answer_name_id_mapping(
        &requester,
        &target,
        request.envelope(),
        channel,
        validation()?,
        |_| None,
    )?;
    assert!(denied.envelope().contains("status:InvalidNameIDPolicy"));
    assert!(!denied.envelope().contains("EncryptedID"));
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
    let tampered = request.envelope().replace(">abc<", ">xyz<");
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
