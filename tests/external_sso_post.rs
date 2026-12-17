#![cfg(crypto)]

use std::time::{Duration, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::signature_algorithm::RSA_SHA256;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, EntityId, FormField, IdpDescriptor, InMemoryReplayCache,
    Inbound, MetadataTrustPolicy, ReplayPolicy, ResponseSignaturePolicy, SamlValidationContext,
    ServiceProvider, SpConfig, SpValidationPolicy, VerifiedXmlSignatureCoverage,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn shibboleth_post_signatures() -> TestResult {
    check_posts(
        "https://localhost:8447/idp",
        include_str!("fixtures/interop/shibboleth-5.3.0/idp.xml"),
        "http://localhost:3047/saml",
        "YOMDXWUCEQQXIYD2CZKJAQPTWOLANORF",
        include_bytes!("fixtures/interop/shibboleth-5.3.0/response.xml"),
        include_bytes!("fixtures/interop/shibboleth-5.3.0/both.xml"),
    )
}

#[test]
fn simplesamlphp_post_signatures() -> TestResult {
    check_posts(
        "urn:example:simplesamlphp",
        include_str!("fixtures/interop/simplesamlphp-2.5.2/idp.xml"),
        "http://localhost:3499/saml",
        "alice@example.com",
        include_bytes!("fixtures/interop/simplesamlphp-2.5.2/response.xml"),
        include_bytes!("fixtures/interop/simplesamlphp-2.5.2/both.xml"),
    )
}

fn check_posts(
    issuer: &str,
    metadata: &str,
    sp_base: &str,
    name_id: &str,
    response_only: &[u8],
    both: &[u8],
) -> TestResult {
    use VerifiedXmlSignatureCoverage::{ConsumedAssertion, ResponseRoot};

    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(issuer)?,
        metadata,
        MetadataTrustPolicy::Unverified,
    )?;
    let now = UNIX_EPOCH + Duration::from_secs(1_797_465_880);
    let mut cache = InMemoryReplayCache::with_clock(move || now);
    for (xml, policy, expected) in [
        (
            response_only,
            AssertionSignaturePolicy::AllowUnsigned,
            &[ResponseRoot][..],
        ),
        (
            both,
            AssertionSignaturePolicy::RequireSigned,
            &[ResponseRoot, ConsumedAssertion][..],
        ),
    ] {
        let mut validation = SpValidationPolicy::default();
        validation.response_signatures = ResponseSignaturePolicy::RequireSigned;
        validation.assertion_signatures = policy;
        let sp = ServiceProvider::new(
            SpConfig::builder(
                EntityId::try_new(format!("{sp_base}/metadata"))?,
                AcsEndpoint::post(format!("{sp_base}/acs"))?,
            )
            .validation(validation)
            .build()?,
        );
        let session = sp.accept_unsolicited_sso(
            &idp,
            Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
            SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
        )?;
        assert_eq!(session.issuer().as_str(), issuer);
        assert_eq!(session.name_id().ok_or("missing NameID")?.value(), name_id);
        assert_eq!(
            session
                .attributes()
                .first_value("urn:oid:0.9.2342.19200300.100.1.3")
                .and_then(|value| value.as_str()),
            Some("alice@example.org")
        );
        let signatures = session.verified_xml_signatures();
        assert_eq!(signatures.len(), expected.len());
        for coverage in expected {
            assert!(
                signatures
                    .iter()
                    .any(|signature| signature.coverage() == *coverage
                        && signature.algorithm_uri() == RSA_SHA256),
                "missing {coverage:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn shibboleth_post_recovers_qualified_name_id_from_encrypted_id() -> TestResult {
    use saml_rs::{CertificatePem, Credentials, NameId, PrivateKeyPem, X509Credential};

    let issuer = "https://localhost:8447/idp";
    let entity = "http://localhost:3047/saml/metadata";
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(issuer)?,
        include_str!("fixtures/interop/shibboleth-5.3.0/idp.xml"),
        MetadataTrustPolicy::Unverified,
    )?;
    let key = X509Credential::new(
        CertificatePem::new(include_str!("fixtures/interop/keycloak-26.8.3/sp-cert.pem")),
        PrivateKeyPem::new(include_str!("fixtures/interop/keycloak-26.8.3/sp-key.pem")),
    );
    let sp = ServiceProvider::builder(entity)
        .acs_post("http://localhost:3047/saml/acs")
        .credentials(Credentials::default().with_decryption_credential(key))
        .build()?;
    let xml = include_str!("fixtures/interop/shibboleth-5.3.0/encrypted-id.xml");
    let document = roxmltree::Document::parse(xml)?;
    assert!(document
        .descendants()
        .any(|node| node.has_tag_name("EncryptedID")));
    assert!(!document
        .descendants()
        .any(|node| node.has_tag_name("EncryptedAssertion")));
    let now = UNIX_EPOCH + Duration::from_secs(1_797_478_423);
    let mut cache = InMemoryReplayCache::with_clock(move || now);
    let session = sp.accept_unsolicited_sso(
        &idp,
        Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?;
    let expected = NameId::persistent("YOMDXWUCEQQXIYD2CZKJAQPTWOLANORF")?
        .with_name_qualifier(issuer)
        .with_sp_name_qualifier(entity);
    assert_eq!(session.name_id(), Some(&expected));
    Ok(())
}
