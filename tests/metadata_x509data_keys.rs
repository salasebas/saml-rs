#![cfg(crypto)]

#[path = "common/post_validation.rs"]
mod post_validation;

use std::time::{Duration, SystemTime};

use bergshamra::dsig::sign::{sign_enveloped_document, EnvelopedSignatureOptions};
use bergshamra::keys::loader::load_rsa_private_pem;
use bergshamra::{DsigContext, KeysManager};
use saml_rs::constants::CertUse;
use saml_rs::error::SignatureVerificationReason;
use saml_rs::metadata::SpMetadata;
use saml_rs::ResourceLimit;
use saml_rs::{
    AcsEndpoint, ArtifactRelease, ArtifactResolutionService, CertificatePem, Credentials,
    EndpointUrl, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, Inbound, IssuedArtifacts,
    LogoutRequestRefusalReason, LogoutSubject, MetadataTrustPolicy, NameId, NameIdFormat, Outbound,
    PrivateKeyPem, ReplayPolicy, RespondSso, SamlError, SamlValidationContext, ServiceProvider,
    SessionIndex, SloEndpoint, SoapChannel, SpConfig, SpDescriptor, SsoAssertion, SsoEndpoint,
    StartSlo, StartSso, X509Credential,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const SP_SLO: &str = "https://sp.example.com/slo";
const IDP_SSO: &str = "https://idp.example.com/sso";
const IDP_SLO: &str = "https://idp.example.com/slo";
const IDP_ARTIFACT: &str = "https://idp.example.com/artifact";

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
    Credentials::default().with_signing_credential(X509Credential::new(
        CertificatePem::new(cert),
        PrivateKeyPem::new(key),
    ))
}

fn certificate_base64(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .flat_map(str::split_whitespace)
        .collect()
}

#[test]
fn itfoxtec_sp_certificates_follow_descriptor_use_even_with_swapped_key_names(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = include_str!("fixtures/interop/itfoxtec-4.23.1/sp.xml");
    let signing = "<KeyName>6dxPF3TU/UrUOiai1p8OpEdxK+s=</KeyName>";
    let encryption = "<KeyName>kOSt2HXuEPTaAq+coUmyYxeTjjc=</KeyName>";
    let swapped = xml
        .replace(signing, "<KeyName/>")
        .replace(encryption, signing)
        .replace("<KeyName/>", encryption);
    assert_ne!(xml, swapped);

    for input in [xml, &swapped] {
        let sp = SpMetadata::from_xml(input)?;
        let metadata = sp.as_metadata();
        assert_eq!(
            metadata.x509_certificates(CertUse::Signing),
            [certificate_base64(OTHER_CERT)]
        );
        assert_eq!(
            metadata.x509_certificates(CertUse::Encryption),
            [certificate_base64(ENTITY_CERT)]
        );
    }
    Ok(())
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

fn replacing_x509_data(
    metadata: &str,
    published: &str,
    replacement: &str,
) -> Result<String, Box<dyn std::error::Error>> {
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
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

fn identity_provider(key: &str, cert: &str) -> Result<IdentityProvider, SamlError> {
    Ok(IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO)?,
        )
        .slo_endpoint(SloEndpoint::redirect(IDP_SLO)?)
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new(IDP_ARTIFACT)?,
        ))
        .credentials(credentials(key, cert))
        .build()?,
    ))
}

fn service_provider(key: &str, cert: &str) -> Result<ServiceProvider, SamlError> {
    Ok(ServiceProvider::new(
        SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?, AcsEndpoint::post(SP_ACS)?)
            .slo_endpoint(SloEndpoint::redirect(SP_SLO)?)
            .credentials(credentials(key, cert))
            .build()?,
    ))
}

fn idp_descriptor(metadata: &str) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        metadata,
        MetadataTrustPolicy::Unverified,
    )
}

fn sp_descriptor(metadata: &str) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        metadata,
        MetadataTrustPolicy::Unverified,
    )
}

fn sso_with(
    signer: &IdentityProvider,
    published_idp: &IdpDescriptor,
) -> Result<Result<saml_rs::SsoSession, SamlError>, Box<dyn std::error::Error>> {
    let sp = service_provider(OTHER_KEY, OTHER_CERT)?;
    let sp_metadata = sp_descriptor(sp.metadata_xml())?;
    let started = sp.start_sso(published_idp, StartSso::post())?;
    let received = signer.receive_sso(
        &sp_metadata,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let response = signer.respond_sso(
        &sp_metadata,
        &received,
        SsoAssertion::new(
            NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
            SystemTime::now(),
        ),
        RespondSso::post(),
    )?;
    Ok(sp.finish_sso(
        published_idp,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        post_validation::post_validation(&mut Default::default()),
    ))
}

fn redirect_query<Message>(
    outbound: &Outbound<Message>,
) -> Result<String, Box<dyn std::error::Error>> {
    let url = url::Url::parse(outbound.redirect_url()?)?;
    Ok(url.query().unwrap_or_default().to_string())
}

fn logout_request_with(
    signer: &ServiceProvider,
    published_sp: &SpDescriptor,
) -> Result<Result<(), SamlError>, Box<dyn std::error::Error>> {
    let idp = identity_provider(ENTITY_KEY, ENTITY_CERT)?;
    let idp_metadata = idp_descriptor(idp.metadata_xml())?;
    let started = signer.start_slo(
        &idp_metadata,
        &LogoutSubject::new(NameId::new("alice@example.com"))
            .with_session_index(SessionIndex::try_new("_session")?),
        StartSlo::redirect(),
    )?;
    Ok(idp
        .receive_slo(
            published_sp,
            Inbound::redirect(redirect_query(&started.outbound)?),
            validation(),
        )
        .map(|_| ()))
}

fn soap_logout_request_with(
    signer: &ServiceProvider,
    published_sp: &SpDescriptor,
) -> Result<Result<(), SamlError>, Box<dyn std::error::Error>> {
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO)?,
        )
        .slo_endpoint(SloEndpoint::soap(IDP_SLO)?)
        .credentials(credentials(ENTITY_KEY, ENTITY_CERT))
        .build()?,
    );
    let idp_metadata = idp_descriptor(idp.metadata_xml())?;
    let started = signer.start_slo(
        &idp_metadata,
        &LogoutSubject::new(NameId::new("alice@example.com"))
            .with_session_index(SessionIndex::try_new("_session")?),
        StartSlo::soap(),
    )?;
    Ok(idp
        .receive_slo(
            published_sp,
            Inbound::soap(
                started.outbound.soap_request()?.envelope().to_owned(),
                SoapChannel::mutually_authenticated_confidential(),
            ),
            validation(),
        )
        .map(|_| ()))
}

fn artifact_resolve_with(
    signer: &ServiceProvider,
    published_sp: &SpDescriptor,
) -> Result<ArtifactRelease, Box<dyn std::error::Error>> {
    let idp = identity_provider(ENTITY_KEY, ENTITY_CERT)?;
    let idp_metadata = idp_descriptor(idp.metadata_xml())?;
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
    let message = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">artifact-message</samlp:LogoutRequest>"#;
    let artifact = idp.issue_artifact(published_sp, message, 0, &mut issued)?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let resolution = signer.resolve_artifact_with_signed_request(
        &idp_metadata,
        &artifact,
        channel,
        validation(),
    )?;
    let answer = idp.answer_artifact_resolve(
        published_sp,
        resolution.request().envelope(),
        &EndpointUrl::try_new(IDP_ARTIFACT)?,
        &mut issued,
        channel,
    )?;
    Ok(answer.release())
}

#[test]
fn service_provider_does_not_accept_an_sso_response_signed_by_the_ca_in_the_idp_x509data(
) -> Result<(), Box<dyn std::error::Error>> {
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
                    reason: SignatureVerificationReason::XmlSignature,
                    ..
                })
            ),
            "{chain}: {signed_by_ca:?}"
        );
    }
    Ok(())
}

#[test]
fn identity_provider_does_not_accept_a_logout_request_signed_by_the_ca_in_the_sp_x509data(
) -> Result<(), Box<dyn std::error::Error>> {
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
                    reason: SignatureVerificationReason::BindingSignature,
                    ..
                })
            ),
            "{chain}: {signed_by_ca:?}"
        );
    }
    Ok(())
}

#[test]
fn identity_provider_denies_a_soap_logout_request_signed_by_the_ca_in_the_sp_x509data(
) -> Result<(), Box<dyn std::error::Error>> {
    let entity = service_provider(ENTITY_KEY, ENTITY_CERT)?;
    let certificate_authority = service_provider(CA_KEY, CA_CERT)?;
    for chain in entity_and_ca_in_either_order() {
        let published = sp_descriptor(&replacing_x509_data(
            entity.metadata_xml(),
            ENTITY_CERT,
            &chain,
        )?)?;

        soap_logout_request_with(&entity, &published)??;

        let signed_by_ca = soap_logout_request_with(&certificate_authority, &published)?;
        assert!(
            matches!(
                &signed_by_ca,
                Err(SamlError::LogoutRequestRefused { refusal, .. })
                    if refusal.reason() == LogoutRequestRefusalReason::RequestDenied
            ),
            "{chain}: {signed_by_ca:?}"
        );
    }
    Ok(())
}

#[test]
fn identity_provider_does_not_return_an_artifact_to_a_request_signed_by_the_ca_in_the_sp_x509data(
) -> Result<(), Box<dyn std::error::Error>> {
    let entity = service_provider(ENTITY_KEY, ENTITY_CERT)?;
    let certificate_authority = service_provider(CA_KEY, CA_CERT)?;
    for chain in entity_and_ca_in_either_order() {
        let published = sp_descriptor(&replacing_x509_data(
            entity.metadata_xml(),
            ENTITY_CERT,
            &chain,
        )?)?;

        assert_eq!(
            artifact_resolve_with(&entity, &published)?,
            ArtifactRelease::Returned,
            "{chain}"
        );
        assert_eq!(
            artifact_resolve_with(&certificate_authority, &published)?,
            ArtifactRelease::RequestDenied,
            "{chain}"
        );
    }
    Ok(())
}

#[test]
fn a_chain_through_one_ca_key_under_two_names_gives_the_entity_key(
) -> Result<(), Box<dyn std::error::Error>> {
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
                reason: SignatureVerificationReason::XmlSignature,
                ..
            })
        ),
        "{signed_by_ca:?}"
    );
    Ok(())
}

#[test]
fn each_x509data_of_a_signing_key_info_gives_a_key() -> Result<(), Box<dyn std::error::Error>> {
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

    let rotated = idp_descriptor(other.metadata_xml())?;
    assert_eq!(
        sso_with(&other, &rotated)??.issuer().as_str(),
        IDP_ENTITY_ID
    );
    assert!(matches!(
        sso_with(&entity, &rotated)?,
        Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::XmlSignature,
            ..
        })
    ));
    assert_eq!(
        sso_with(&entity, &published)??.issuer().as_str(),
        IDP_ENTITY_ID
    );
    Ok(())
}

#[test]
fn certificates_of_one_key_in_one_x509data_give_that_key() -> Result<(), Box<dyn std::error::Error>>
{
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
fn required_metadata_signature_precedes_role_key_selection(
) -> Result<(), Box<dyn std::error::Error>> {
    let trusted = [CertificatePem::new(ENTITY_CERT)];
    let trust = MetadataTrustPolicy::RequireSignature {
        trusted_certificates: &trusted,
    };
    let two_keys = x509_data(&[ENTITY_CERT, OTHER_CERT]);
    let idp = identity_provider(ENTITY_KEY, ENTITY_CERT)?;
    let sp = service_provider(ENTITY_KEY, ENTITY_CERT)?;
    let idp_xml = replacing_x509_data(idp.metadata_xml(), ENTITY_CERT, &two_keys)?;
    let sp_xml = replacing_x509_data(sp.metadata_xml(), ENTITY_CERT, &two_keys)?;

    let idp = IdpDescriptor::from_metadata_xml(EntityId::try_new(IDP_ENTITY_ID)?, &idp_xml, trust);
    let sp = SpDescriptor::from_metadata_xml(EntityId::try_new(SP_ENTITY_ID)?, &sp_xml, trust);
    assert!(matches!(idp, Err(SamlError::SignatureMissing)), "{idp:?}");
    assert!(matches!(sp, Err(SamlError::SignatureMissing)), "{sp:?}");
    Ok(())
}

#[test]
fn signed_group_import_checks_the_pin_before_the_role_certificate_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = service_provider(ENTITY_KEY, ENTITY_CERT)?;
    let member = replacing_x509_data(
        sp.metadata_xml(),
        ENTITY_CERT,
        &x509_data(&[ENTITY_CERT; 9]),
    )?;
    let xml = format!(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="_group">{member}</EntitiesDescriptor>"#
    );
    let mut document = uppsala::parse(&xml)?;
    let mut keys = KeysManager::new();
    keys.add_key(load_rsa_private_pem(OTHER_KEY.as_bytes())?);
    let mut options = EnvelopedSignatureOptions::default();
    options.reference_id = Some("_group");
    sign_enveloped_document(&DsigContext::new(keys), &mut document, options)?;
    let signed = document.to_xml();
    let import = |pin: &str| {
        SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            &signed,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates: &[CertificatePem::new(pin)],
            },
        )
    };

    let untrusted = import(ENTITY_CERT);
    assert!(
        matches!(
            untrusted,
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::XmlSignature,
                ..
            })
        ),
        "{untrusted:?}"
    );
    let trusted = import(OTHER_CERT);
    assert!(
        matches!(
            trusted,
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::X509DataCertificates,
                maximum: 8,
                ..
            })
        ),
        "{trusted:?}"
    );
    Ok(())
}

#[test]
fn metadata_import_refuses_an_x509data_whose_certificates_do_not_give_one_key(
) -> Result<(), Box<dyn std::error::Error>> {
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
        let any_role = saml_rs::metadata::Metadata::parse(&metadata);
        assert!(
            matches!(any_role, Err(SamlError::Invalid(_))),
            "{use_attribute}: {any_role:?}"
        );

        let unreadable = idp_descriptor(&with_use(use_attribute, &unreadable_beside_ca)?);
        assert!(
            matches!(unreadable, Err(SamlError::Crypto { .. })),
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
    assert!(
        matches!(
            nine,
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::X509DataCertificates,
                maximum: 8,
                ..
            })
        ),
        "{nine:?}"
    );
    Ok(())
}

#[test]
fn metadata_import_bounds_distinct_chains_across_key_descriptors(
) -> Result<(), Box<dyn std::error::Error>> {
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
            &format!(r##"</KeyDescriptor><KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{data}</ds:KeyInfo></KeyDescriptor>"##),
        )
    };
    chains.push_str(&x509_data(&[OTHER_CERT]));
    idp_descriptor(&with_more_keys(&chains))?;
    let over_limit = with_more_keys(&x509_data(&[ENTITY_CERT, CA_CERT]));
    let aggregate = saml_rs::MetadataAggregate::from_xml(
        &format!(
            r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">{over_limit}</EntitiesDescriptor>"#
        ),
        MetadataTrustPolicy::Unverified,
        saml_rs::XmlLimits::default(),
    )?;
    for result in [
        idp_descriptor(&over_limit),
        aggregate.idp_descriptor(&EntityId::try_new(IDP_ENTITY_ID)?),
    ] {
        assert!(matches!(
            result,
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::X509ChainCertificates,
                maximum: 32,
                ..
            })
        ));
    }
    Ok(())
}
