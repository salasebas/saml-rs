use super::{encryption_methods, method, DSIG, RSA_CERT, RSA_KEY, XENC11};
use base64::{engine::general_purpose::STANDARD, Engine};
use saml_rs::{
    AcsEndpoint, CertificatePem, Credentials, EntityId, FormField, IdpDescriptor,
    InMemoryReplayCache, Inbound, MetadataTrustPolicy, PrivateKeyPem, ReplayPolicy, SamlError,
    SamlValidationContext, ServiceProvider, SpConfig, X509Credential,
};
use std::time::SystemTime;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

fn provider(credentials: Credentials) -> Result<ServiceProvider, SamlError> {
    Ok(ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("http://localhost:3000/saml/metadata")?,
            AcsEndpoint::post("http://localhost:3000/saml/acs")?,
        )
        .credentials(credentials)
        .build()?,
    ))
}

#[test]
fn encrypted_posts_survive_certificate_rollover() -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("http://127.0.0.1:8080/realms/saml-rs")?,
        include_str!("../fixtures/interop/keycloak-26.8.3/idp-metadata.xml"),
        MetadataTrustPolicy::Unverified,
    )?;
    let old = X509Credential::new(CertificatePem::new(RSA_CERT), PrivateKeyPem::new(RSA_KEY));
    let new = X509Credential::new(
        CertificatePem::new(include_str!(
            "../fixtures/interop/keycloak-26.8.3/sp-cert.pem"
        )),
        PrivateKeyPem::new(include_str!(
            "../fixtures/interop/keycloak-26.8.3/sp-key.pem"
        )),
    );
    let current = Credentials::default().with_decryption_credential(new);
    let overlap = provider(current.clone().with_local_decryption_credential(old))?;
    let retired = provider(current)?;

    for (bits, previous, replacement) in [
        (
            256,
            include_str!("../fixtures/interop/keycloak-26.8.3/default-old.xml"),
            include_str!("../fixtures/interop/keycloak-26.8.3/default-new.xml"),
        ),
        (
            512,
            include_str!("../fixtures/interop/keycloak-26.8.3/sha512-old.xml"),
            include_str!("../fixtures/interop/keycloak-26.8.3/sha512-new.xml"),
        ),
    ] {
        for (xml, uses_old_key) in [(previous, true), (replacement, false)] {
            assert_eq!(
                encryption_methods(xml)?,
                [
                    method("http://www.w3.org/2009/xmlenc11#aes256-gcm", &[]),
                    method(
                        "http://www.w3.org/2009/xmlenc11#rsa-oaep",
                        &[
                            (
                                DSIG,
                                "DigestMethod",
                                &format!("http://www.w3.org/2001/04/xmlenc#sha{bits}")
                            ),
                            (XENC11, "MGF", &format!("{XENC11}mgf1sha{bits}")),
                        ]
                    ),
                ]
            );
            let document = roxmltree::Document::parse(xml)?;
            let instant = document
                .root_element()
                .attribute("IssueInstant")
                .ok_or("missing IssueInstant")?;
            let now = SystemTime::from(OffsetDateTime::parse(instant, &Rfc3339)?);
            let accept = |sp: &ServiceProvider| {
                let mut cache = InMemoryReplayCache::with_clock(move || now);
                sp.accept_unsolicited_sso(
                    &idp,
                    Inbound::post(vec![FormField::new("SAMLResponse", STANDARD.encode(xml))]),
                    SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
                )
            };
            let session = accept(&overlap)?;
            assert_eq!(
                session.name_id().ok_or("missing NameID")?.value(),
                "alice@example.com"
            );
            if uses_old_key {
                assert!(matches!(accept(&retired), Err(SamlError::Crypto { .. })));
            } else {
                assert_eq!(accept(&retired)?.name_id(), session.name_id());
            }
        }
    }
    Ok(())
}
