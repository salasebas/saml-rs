//! One `ds:X509Data` of a metadata `KeyDescriptor` gives one key.
//!
//! XML Signature §4.4.4: every certificate in an `X509Data` relates to the
//! validation key by containing it or by being part of a chain that ends in a
//! certificate containing it. The key of an issuer in the chain neither
//! verifies the entity's signatures nor receives content encrypted for it.
#![cfg(crypto)]

use std::time::SystemTime;

use saml_rs::error::SignatureVerificationReason;
use saml_rs::{
    AcsEndpoint, AuthnRequest, BrowserInput, CertificatePem, Credentials, EntityId, Idp, IdpConfig,
    IdpDescriptor, LogoutRequest, LogoutSubject, MetadataTrustPolicy, NameId, NameIdFormat,
    Outbound, PrivateKeyPem, ReplayPolicy, RespondSso, Saml, SamlError, SamlValidationContext,
    SessionIndex, SloEndpoint, Sp, SpConfig, SpDescriptor, SsoEndpoint, SsoResponse, SsoSession,
    StartSlo, StartSso, Subject,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const SP_SLO: &str = "https://sp.example.com/slo";
const IDP_SSO: &str = "https://idp.example.com/sso";
const IDP_SLO: &str = "https://idp.example.com/slo";

const ENTITY_KEY: &str = include_str!("fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
const ENTITY_CERT: &str = include_str!("fixtures/key/idp-chain/cert.pem");
const CA_KEY: &str = include_str!("fixtures/key/idp-chain/ca.key.pem");
const CA_CERT: &str = include_str!("fixtures/key/idp-chain/ca.pem");
const RENAMED_CA_CERT: &str = include_str!("fixtures/key/idp-chain/renamed-ca.pem");
const RENAMED_CA_ENTITY_CERT: &str = include_str!("fixtures/key/idp-chain/renamed-ca-cert.pem");
const CYCLE_A_CERT: &str = include_str!("fixtures/key/certificate-cycle/a.pem");
const CYCLE_B_CERT: &str = include_str!("fixtures/key/certificate-cycle/b.pem");
const OTHER_KEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const OTHER_CERT: &str = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const OTHER_REISSUED_CERT: &str =
    include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.reissued.cer");

fn credentials(key: &str, cert: &str) -> Credentials {
    Credentials {
        signing_key: Some(PrivateKeyPem::new(key)),
        signing_certificate: Some(CertificatePem::new(cert)),
        ..Credentials::default()
    }
}

fn certificate_base64(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .flat_map(str::split_whitespace)
        .collect()
}

fn x509_data(certificates: &[&str]) -> String {
    let certificates: String = certificates
        .iter()
        .map(|certificate| {
            format!(
                "<ds:X509Certificate>{}</ds:X509Certificate>",
                certificate_base64(certificate)
            )
        })
        .collect();
    format!("<ds:X509Data>{certificates}</ds:X509Data>")
}

fn replacing_x509_data(metadata: &str, published: &str, replacement: &str) -> TestResult<String> {
    let current = x509_data(&[published]);
    if metadata.matches(&current).count() != 1 {
        return Err(format!("metadata does not publish {current} once: {metadata}").into());
    }
    Ok(metadata.replace(&current, replacement))
}

fn entity_and_ca_in_either_order() -> [String; 2] {
    [
        x509_data(&[ENTITY_CERT, CA_CERT]),
        x509_data(&[CA_CERT, ENTITY_CERT]),
    ]
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility)
}

fn identity_provider(key: &str, cert: &str) -> Result<Saml<Idp>, SamlError> {
    Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP_ENTITY_ID)?)
            .sso_endpoint(SsoEndpoint::post(IDP_SSO)?)
            .slo_endpoint(SloEndpoint::redirect(IDP_SLO)?)
            .credentials(credentials(key, cert))
            .build()?,
    )
}

fn service_provider(key: &str, cert: &str) -> Result<Saml<Sp>, SamlError> {
    Saml::sp(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?)
            .acs_endpoint(AcsEndpoint::post(SP_ACS)?.mark_default())
            .slo_endpoint(SloEndpoint::redirect(SP_SLO)?)
            .credentials(credentials(key, cert))
            .build()?,
    )
}

fn idp_descriptor(metadata: &str) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP_ENTITY_ID)?,
        metadata,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )
}

fn sp_descriptor(metadata: &str) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SP_ENTITY_ID)?,
        metadata,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )
}

fn subject() -> Subject {
    Subject::new(
        NameId::new("alice@example.com", Some(NameIdFormat::EmailAddress)),
        Vec::new(),
    )
}

fn sso_with(
    signer: &Saml<Idp>,
    published_idp: &IdpDescriptor,
) -> TestResult<Result<SsoSession, SamlError>> {
    let sp = service_provider(OTHER_KEY, OTHER_CERT)?;
    let sp_metadata = sp_descriptor(sp.metadata_xml())?;
    let started = sp.start_sso(published_idp, StartSso::post())?;
    let received = signer.receive_sso(
        &sp_metadata,
        BrowserInput::<AuthnRequest>::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let response = signer.respond_sso(&sp_metadata, &received, subject(), RespondSso::post())?;
    Ok(sp.finish_sso(
        published_idp,
        &started.pending,
        BrowserInput::<SsoResponse>::post(response.post_form()?.fields().to_vec()),
        validation(),
    ))
}

fn redirect_query<Message>(outbound: &Outbound<Message>) -> TestResult<String> {
    let url = url::Url::parse(outbound.redirect_url()?)?;
    Ok(url.query().unwrap_or_default().to_string())
}

fn logout_request_with(
    signer: &Saml<Sp>,
    published_sp: &SpDescriptor,
) -> TestResult<Result<(), SamlError>> {
    let idp = identity_provider(ENTITY_KEY, ENTITY_CERT)?;
    let idp_metadata = idp_descriptor(idp.metadata_xml())?;
    let started = signer.start_slo(
        &idp_metadata,
        LogoutSubject::with_session_index(
            NameId::new("alice@example.com", None),
            SessionIndex::try_new("_session")?,
        ),
        StartSlo::redirect(),
    )?;
    Ok(idp
        .receive_slo(
            published_sp,
            BrowserInput::<LogoutRequest>::redirect(redirect_query(&started.outbound)?),
            validation(),
        )
        .map(|_| ()))
}

#[test]
fn service_provider_does_not_accept_an_sso_response_signed_by_the_ca_in_the_idp_x509data(
) -> TestResult {
    let entity = identity_provider(ENTITY_KEY, ENTITY_CERT)?;
    let certificate_authority = identity_provider(CA_KEY, CA_CERT)?;
    for chain in entity_and_ca_in_either_order() {
        let published = idp_descriptor(&replacing_x509_data(
            entity.metadata_xml(),
            ENTITY_CERT,
            &chain,
        )?)?;

        let session = sso_with(&entity, &published)??;
        assert_eq!(session.issuer().as_str(), IDP_ENTITY_ID);

        let signed_by_ca = sso_with(&certificate_authority, &published)?;
        assert!(
            matches!(
                signed_by_ca,
                Err(SamlError::SignatureVerification {
                    reason: SignatureVerificationReason::XmlSignature
                })
            ),
            "{chain}: {signed_by_ca:?}"
        );
    }
    Ok(())
}

#[test]
fn identity_provider_does_not_accept_a_logout_request_signed_by_the_ca_in_the_sp_x509data(
) -> TestResult {
    let entity = service_provider(ENTITY_KEY, ENTITY_CERT)?;
    let certificate_authority = service_provider(CA_KEY, CA_CERT)?;
    for chain in entity_and_ca_in_either_order() {
        let published = sp_descriptor(&replacing_x509_data(
            entity.metadata_xml(),
            ENTITY_CERT,
            &chain,
        )?)?;

        logout_request_with(&entity, &published)??;

        let signed_by_ca = logout_request_with(&certificate_authority, &published)?;
        assert!(
            matches!(
                signed_by_ca,
                Err(SamlError::SignatureVerification {
                    reason: SignatureVerificationReason::DetachedMessageSignature
                })
            ),
            "{chain}: {signed_by_ca:?}"
        );
    }
    Ok(())
}

#[cfg(not(feature = "crypto-fips"))]
#[test]
fn identity_provider_encrypts_for_the_entity_key_of_a_chain_in_either_order() -> TestResult {
    use saml_rs::{XmlEncryptionPolicy, XmlPolicy};

    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(IDP_ENTITY_ID)?)
            .sso_endpoint(SsoEndpoint::post(IDP_SSO)?)
            .credentials(credentials(OTHER_KEY, OTHER_CERT))
            .xml(XmlPolicy {
                encryption: XmlEncryptionPolicy::encrypt_assertions(),
                ..XmlPolicy::default()
            })
            .build()?,
    )?;
    let idp_metadata = idp_descriptor(idp.metadata_xml())?;
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?)
            .acs_endpoint(AcsEndpoint::post(SP_ACS)?.mark_default())
            .credentials(Credentials {
                encryption_certificate: Some(CertificatePem::new(ENTITY_CERT)),
                decryption_key: Some(PrivateKeyPem::new(ENTITY_KEY)),
                ..credentials(OTHER_KEY, OTHER_CERT)
            })
            .xml(XmlPolicy {
                encryption: XmlEncryptionPolicy::encrypt_assertions(),
                ..XmlPolicy::default()
            })
            .build()?,
    )?;
    for chain in entity_and_ca_in_either_order() {
        let published = sp_descriptor(&replacing_x509_data(
            sp.metadata_xml(),
            ENTITY_CERT,
            &chain,
        )?)?;
        let started = sp.start_sso(&idp_metadata, StartSso::post())?;
        let received = idp.receive_sso(
            &published,
            BrowserInput::<AuthnRequest>::post(started.outbound.post_form()?.fields().to_vec()),
            validation(),
        )?;
        let response = idp.respond_sso(&published, &received, subject(), RespondSso::post())?;

        let session = sp.finish_sso(
            &idp_metadata,
            &started.pending,
            BrowserInput::<SsoResponse>::post(response.post_form()?.fields().to_vec()),
            validation(),
        )?;

        assert_eq!(session.name_id().value(), "alice@example.com", "{chain}");
    }
    Ok(())
}

#[test]
fn a_chain_through_one_ca_key_under_two_names_gives_the_entity_key() -> TestResult {
    let entity = identity_provider(ENTITY_KEY, RENAMED_CA_ENTITY_CERT)?;
    let certificate_authority = identity_provider(CA_KEY, RENAMED_CA_CERT)?;
    let published = idp_descriptor(&replacing_x509_data(
        entity.metadata_xml(),
        RENAMED_CA_ENTITY_CERT,
        &x509_data(&[CA_CERT, RENAMED_CA_CERT, RENAMED_CA_ENTITY_CERT]),
    )?)?;

    assert_eq!(
        sso_with(&entity, &published)??.issuer().as_str(),
        IDP_ENTITY_ID
    );
    let signed_by_ca = sso_with(&certificate_authority, &published)?;
    assert!(
        matches!(
            signed_by_ca,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::XmlSignature
            })
        ),
        "{signed_by_ca:?}"
    );
    Ok(())
}

#[test]
fn each_x509data_of_a_signing_key_info_gives_a_key() -> TestResult {
    let entity = identity_provider(ENTITY_KEY, ENTITY_CERT)?;
    let other = identity_provider(OTHER_KEY, OTHER_CERT)?;
    let published = idp_descriptor(&replacing_x509_data(
        entity.metadata_xml(),
        ENTITY_CERT,
        &(x509_data(&[ENTITY_CERT]) + &x509_data(&[OTHER_CERT])),
    )?)?;
    for signer in [&entity, &other] {
        assert_eq!(
            sso_with(signer, &published)??.issuer().as_str(),
            IDP_ENTITY_ID
        );
    }
    Ok(())
}

#[test]
fn certificates_of_one_key_in_one_x509data_give_that_key() -> TestResult {
    let signer = identity_provider(OTHER_KEY, OTHER_CERT)?;
    let published = idp_descriptor(&replacing_x509_data(
        signer.metadata_xml(),
        OTHER_CERT,
        &x509_data(&[OTHER_CERT, OTHER_REISSUED_CERT]),
    )?)?;
    assert_eq!(
        sso_with(&signer, &published)??.issuer().as_str(),
        IDP_ENTITY_ID
    );
    Ok(())
}

#[test]
fn metadata_import_refuses_an_x509data_whose_certificates_do_not_give_one_key() -> TestResult {
    let published = identity_provider(ENTITY_KEY, ENTITY_CERT)?
        .metadata_xml()
        .to_string();
    let with_use = |use_attribute: &str, content: &str| {
        replacing_x509_data(&published, ENTITY_CERT, content).map(|metadata| {
            metadata.replace(
                r#"<KeyDescriptor use="signing">"#,
                &format!("<KeyDescriptor{use_attribute}>"),
            )
        })
    };
    let two_keys = x509_data(&[ENTITY_CERT, OTHER_CERT]);
    let unreadable_beside_ca = x509_data(&[CA_CERT, "AAAA"]);
    for use_attribute in [r#" use="signing""#, r#" use="encryption""#, ""] {
        let metadata = with_use(use_attribute, &two_keys)?;
        let typed = idp_descriptor(&metadata);
        assert!(
            matches!(typed, Err(SamlError::Invalid(_))),
            "{use_attribute}: {typed:?}"
        );
        let any_role = saml_rs::metadata::Metadata::parse(&metadata, Vec::new());
        assert!(
            matches!(any_role, Err(SamlError::Invalid(_))),
            "{use_attribute}: {any_role:?}"
        );

        let unreadable = idp_descriptor(&with_use(use_attribute, &unreadable_beside_ca)?);
        assert!(
            matches!(unreadable, Err(SamlError::Crypto(_))),
            "{use_attribute}: {unreadable:?}"
        );
    }
    idp_descriptor(&with_use(r#" use="other""#, &two_keys)?)?;

    let signing = r#" use="signing""#;
    let cycle = idp_descriptor(&with_use(
        signing,
        &x509_data(&[CYCLE_A_CERT, CYCLE_B_CERT]),
    )?);
    assert!(matches!(cycle, Err(SamlError::Invalid(_))), "{cycle:?}");
    let outside_the_chain = idp_descriptor(&with_use(
        signing,
        &x509_data(&[ENTITY_CERT, CYCLE_A_CERT, CYCLE_B_CERT]),
    )?);
    assert!(
        matches!(outside_the_chain, Err(SamlError::Invalid(_))),
        "{outside_the_chain:?}"
    );

    idp_descriptor(&with_use(signing, &x509_data(&[ENTITY_CERT; 8]))?)?;
    let nine = idp_descriptor(&with_use(signing, &x509_data(&[ENTITY_CERT; 9]))?);
    assert!(matches!(nine, Err(SamlError::Invalid(_))), "{nine:?}");
    Ok(())
}

#[test]
fn metadata_that_requires_a_signature_is_authenticated_before_its_x509data_is_read() -> TestResult {
    let published = identity_provider(ENTITY_KEY, ENTITY_CERT)?
        .metadata_xml()
        .to_string();
    let trusted = [CertificatePem::new(ENTITY_CERT)];
    let require_signature = |metadata: &str| {
        IdpDescriptor::from_metadata_xml_for(
            EntityId::try_new(IDP_ENTITY_ID)?,
            metadata,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates: &trusted,
            },
        )
    };
    let unsigned = require_signature(&published).map(drop);
    let unsigned_with_two_keys = require_signature(&replacing_x509_data(
        &published,
        ENTITY_CERT,
        &x509_data(&[ENTITY_CERT, OTHER_CERT]),
    )?)
    .map(drop);
    assert!(
        matches!(unsigned, Err(SamlError::SignatureVerification { .. })),
        "{unsigned:?}"
    );
    assert_eq!(
        format!("{unsigned_with_two_keys:?}"),
        format!("{unsigned:?}")
    );
    Ok(())
}

#[test]
fn metadata_import_bounds_distinct_chains_across_key_descriptors() -> TestResult {
    let published = identity_provider(ENTITY_KEY, ENTITY_CERT)?
        .metadata_xml()
        .to_string();
    let mut chains = String::new();
    for issuers in 1..=4 {
        let mut certificates = [ENTITY_CERT; 8];
        certificates[..issuers].fill(CA_CERT);
        chains.push_str(&x509_data(&certificates));
    }
    let at_limit = replacing_x509_data(&published, ENTITY_CERT, &chains)?;
    let with_more_keys = |data: &str| {
        at_limit.replace(
            "</KeyDescriptor>",
            &format!(r#"</KeyDescriptor><KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{data}</ds:KeyInfo></KeyDescriptor>"#),
        )
    };
    chains.push_str(&x509_data(&[OTHER_CERT]));
    idp_descriptor(&with_more_keys(&chains))?;
    let over_limit = with_more_keys(&x509_data(&[ENTITY_CERT, CA_CERT]));
    assert!(matches!(
        idp_descriptor(&over_limit),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}
