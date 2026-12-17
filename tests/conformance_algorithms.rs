#![cfg(crypto)]

#[path = "conformance_algorithms/crewjam.rs"]
mod crewjam;
#[path = "conformance_algorithms/keycloak.rs"]
mod keycloak;
#[path = "conformance_algorithms/peer_methods.rs"]
mod peer_methods;
#[path = "common/post_validation.rs"]
mod post_validation;
use post_validation::post_validation;
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::constants::{signature_algorithm, transform_algorithm};
#[cfg(feature = "crypto-rustcrypto")]
use saml_rs::error::SignatureVerificationReason;
#[cfg(feature = "crypto-rustcrypto")]
use saml_rs::AuthnRequest;
#[cfg(all(
    feature = "crypto-legacy-algorithms",
    any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc")
))]
use saml_rs::Rsa15KeyTransportPolicy;
use saml_rs::{
    AcsEndpoint, AlgorithmPolicy, AuthnRequestSigningPolicy, AuthnRequestValidationPolicy,
    CertificatePem, Credentials, EntityId, FormField, HmacSecret, IdentityProvider, IdpConfig,
    IdpDescriptor, IdpValidationPolicy, Inbound, LogoutSubject, MetadataTrustPolicy, NameId,
    NameIdFormat, Outbound, PrivateKeyPem, ReplayPolicy, RespondSso, SamlError,
    SamlValidationContext, ServiceProvider, SessionIndex, SignatureAlgorithm, SloEndpoint,
    SoapChannel, SpConfig, SpDescriptor, SpValidationPolicy, SsoAssertion, SsoEndpoint, SsoSession,
    StartSlo, StartSso, TransformAlgorithm, X509Credential, XmlPolicy, XmlSignatureProfile,
};
use saml_rs::{
    AssertionEncryptionPolicy, Attribute, AttributeEncryptionPolicy, AttributeValue, Attributes,
    DataEncryptionAlgorithm, DigestAlgorithm, IdentifierEncryptionPolicy, KeyEncryptionAlgorithm,
    MaskGenerationFunction, XmlEncryptionPolicy,
};
use url::Url;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS_POST: &str = "https://sp.example.com/acs/post";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const IDP_SSO_REDIRECT: &str = "https://idp.example.com/sso/redirect";
const SP_SLO_REDIRECT: &str = "https://sp.example.com/slo/redirect";
const IDP_SLO_REDIRECT: &str = "https://idp.example.com/slo/redirect";
const SP_SLO_SOAP: &str = "https://sp.example.com/slo/soap";
const IDP_SLO_SOAP: &str = "https://idp.example.com/slo/soap";

const RSA_KEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const RSA_CERT: &str = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer");
#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
const DSA_KEY: &str = include_str!("fixtures/key/dsa/privkey.pkcs8.pem");
#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
const DSA_CERT: &str = include_str!("fixtures/key/dsa/cert.pem");
#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
const RSA_1024_KEY: &str = include_str!("fixtures/key/rsa1024/privkey.pkcs8.pem");
#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
const RSA_1024_CERT: &str = include_str!("fixtures/key/rsa1024/cert.pem");

struct Side {
    algorithms: AlgorithmPolicy,
    credentials: Credentials,
}

fn signed_with(algorithms: AlgorithmPolicy, key: &str, cert: &str) -> Side {
    Side {
        algorithms,
        credentials: Credentials::default()
            .with_signing_credential(X509Credential::new(
                CertificatePem::new(cert),
                PrivateKeyPem::new(key),
            ))
            .with_decryption_credential(saml_rs::X509Credential::new(
                CertificatePem::new(RSA_CERT),
                PrivateKeyPem::new(RSA_KEY),
            )),
    }
}

fn rsa(algorithms: AlgorithmPolicy) -> Side {
    signed_with(algorithms, RSA_KEY, RSA_CERT)
}

fn signing(signature: SignatureAlgorithm) -> AlgorithmPolicy {
    let mut algorithms = AlgorithmPolicy::default();
    algorithms.signature = signature;
    algorithms
}

fn encrypted_assertions() -> XmlPolicy {
    let mut xml = XmlPolicy::default();
    xml.encryption.assertions = AssertionEncryptionPolicy::EncryptAssertions;
    xml
}

struct Peers {
    sp: saml_rs::ServiceProvider,
    idp: saml_rs::IdentityProvider,
    sp_descriptor: SpDescriptor,
    idp_descriptor: IdpDescriptor,
}

fn peers(sp: Side, idp: Side, xml: XmlPolicy) -> Result<Peers, SamlError> {
    peers_with_profiles(
        sp,
        idp,
        xml,
        SpValidationPolicy::default().xml_signatures,
        IdpValidationPolicy::default().xml_signatures,
    )
}

fn peers_with_profiles(
    sp: Side,
    idp: Side,
    xml: XmlPolicy,
    sp_xml_signatures: XmlSignatureProfile,
    idp_xml_signatures: XmlSignatureProfile,
) -> Result<Peers, SamlError> {
    let mut sp_validation = SpValidationPolicy::default();
    sp_validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    sp_validation.xml_signatures = sp_xml_signatures;
    let mut idp_validation = IdpValidationPolicy::default();
    idp_validation.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    idp_validation.xml_signatures = idp_xml_signatures;
    let sp = SpConfig::builder(
        EntityId::try_new(SP_ENTITY_ID)?,
        AcsEndpoint::post(SP_ACS_POST)?.with_default(),
    )
    .slo_endpoint(SloEndpoint::redirect(SP_SLO_REDIRECT)?)
    .slo_endpoint(SloEndpoint::soap(SP_SLO_SOAP)?)
    .credentials(sp.credentials)
    .validation(sp_validation)
    .algorithms(sp.algorithms)
    .xml(xml)
    .build()?;
    let idp = IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::post(IDP_SSO_POST)?,
    )
    .sso_endpoint(SsoEndpoint::redirect(IDP_SSO_REDIRECT)?)
    .slo_endpoint(SloEndpoint::redirect(IDP_SLO_REDIRECT)?)
    .slo_endpoint(SloEndpoint::soap(IDP_SLO_SOAP)?)
    .credentials(idp.credentials)
    .validation(idp_validation)
    .algorithms(idp.algorithms)
    .xml(xml)
    .build()?;
    let sp = ServiceProvider::new(sp);
    let idp = IdentityProvider::new(idp);
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(Peers {
        sp,
        idp,
        sp_descriptor,
        idp_descriptor,
    })
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

fn post_fields<Message>(outbound: &Outbound<Message>) -> Result<Vec<FormField>, SamlError> {
    Ok(outbound.post_form()?.fields().to_vec())
}

struct Exchange {
    redirect_sig_alg: String,
    response_xml: String,
    session: SsoSession,
}

fn alice() -> SsoAssertion {
    SsoAssertion::new(
        NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
        SystemTime::now(),
    )
}

fn signed_redirect_request_then_post_response(
    peers: &Peers,
    assertion: SsoAssertion,
) -> Result<Exchange, Box<dyn std::error::Error>> {
    let started = peers
        .sp
        .start_sso(&peers.idp_descriptor, StartSso::redirect())?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let query = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .ok_or(format!("missing {name}"))
    };
    let redirect_sig_alg = query("SigAlg")?;

    let received = peers.idp.receive_sso(
        &peers.sp_descriptor,
        Inbound::redirect(url.query().unwrap_or_default()),
        validation(),
    )?;
    let response = peers.idp.respond_sso(
        &peers.sp_descriptor,
        &received,
        assertion,
        RespondSso::post(),
    )?;
    let fields = post_fields(&response)?;
    let encoded = fields
        .iter()
        .find(|field| field.name() == "SAMLResponse")
        .map(FormField::value)
        .ok_or("missing SAMLResponse")?;
    let response_xml = String::from_utf8(STANDARD.decode(encoded)?)?;

    let session = peers.sp.finish_sso(
        &peers.idp_descriptor,
        &started.pending,
        Inbound::post(fields),
        post_validation(&mut Default::default()),
    )?;
    assert_eq!(
        session.name_id().ok_or("missing NameID")?.value(),
        "alice@example.com"
    );
    Ok(Exchange {
        redirect_sig_alg,
        response_xml,
        session,
    })
}

fn algorithm_attributes(xml: &str, element: &str) -> Vec<String> {
    xml.match_indices(&format!(":{element} "))
        .filter_map(|(start, _)| {
            let tag = &xml[start..];
            let (_, value) = tag[..tag.find('>')?].split_once(" Algorithm=\"")?;
            value.split_once('"').map(|(uri, _)| uri.to_string())
        })
        .collect()
}

fn verified_algorithms(session: &SsoSession) -> Vec<&str> {
    session
        .verified_xml_signatures()
        .iter()
        .map(saml_rs::VerifiedXmlSignature::algorithm_uri)
        .collect()
}

#[test]
fn custom_rsa_pss_signs_a_post_response_with_a_sha256_reference_digest(
) -> Result<(), Box<dyn std::error::Error>> {
    let algorithm = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
    let peers = peers(
        rsa(AlgorithmPolicy::default()),
        rsa(signing(SignatureAlgorithm::Custom(algorithm.into()))),
        XmlPolicy::default(),
    )?;
    let exchange = signed_redirect_request_then_post_response(&peers, alice())?;
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "SignatureMethod"),
        [algorithm]
    );
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "DigestMethod"),
        [saml_rs::constants::digest_algorithm::SHA256]
    );
    assert_eq!(verified_algorithms(&exchange.session), [algorithm]);
    Ok(())
}

#[test]
fn xmlenc11_algorithms_round_trip_each_encrypted_element() -> Result<(), Box<dyn std::error::Error>>
{
    let mut encrypted_assertion = XmlEncryptionPolicy::default();
    encrypted_assertion.assertions = AssertionEncryptionPolicy::EncryptAssertions;
    let mut encrypted_id = XmlEncryptionPolicy::default();
    encrypted_id.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers;
    let mut encrypted_attribute = XmlEncryptionPolicy::default();
    encrypted_attribute.attributes = AttributeEncryptionPolicy::EncryptAttributes;
    for (encryption, wrapper) in [
        (encrypted_assertion, "EncryptedAssertion"),
        (encrypted_id, "EncryptedID"),
        (encrypted_attribute, "EncryptedAttribute"),
    ] {
        for (digest, mgf) in [
            (DigestAlgorithm::Sha256, MaskGenerationFunction::Mgf1Sha256),
            (DigestAlgorithm::Sha384, MaskGenerationFunction::Mgf1Sha384),
            (DigestAlgorithm::Sha512, MaskGenerationFunction::Mgf1Sha512),
            #[cfg(feature = "crypto-rustcrypto")]
            (DigestAlgorithm::Sha256, MaskGenerationFunction::Mgf1Sha384),
        ] {
            let mut idp_algorithms = AlgorithmPolicy::default();
            idp_algorithms.data_encryption = DataEncryptionAlgorithm::Aes256Gcm;
            idp_algorithms.key_encryption = KeyEncryptionAlgorithm::RsaOaep {
                digest: digest.clone(),
                mgf,
            };
            let mut xml = XmlPolicy::default();
            xml.encryption = encryption;
            let peers = peers(rsa(AlgorithmPolicy::default()), rsa(idp_algorithms), xml)?;
            let attributes = Attributes::new(vec![Attribute::new(
                "mail",
                vec![AttributeValue::new("alice@example.com")],
            )]);
            let exchange = signed_redirect_request_then_post_response(
                &peers,
                alice().attributes(attributes.clone()),
            )?;
            assert!(exchange.response_xml.contains(&format!("<saml:{wrapper}")));
            assert_eq!(exchange.session.attributes(), &attributes);
            assert_eq!(
                encryption_methods(&exchange.response_xml)?,
                [
                    method("http://www.w3.org/2009/xmlenc11#aes256-gcm", &[]),
                    method(
                        "http://www.w3.org/2009/xmlenc11#rsa-oaep",
                        &[
                            (DSIG, "DigestMethod", digest.as_uri()),
                            (XENC11, "MGF", mgf.as_uri()),
                        ]
                    ),
                ]
            );
        }
    }
    Ok(())
}

#[cfg(not(feature = "crypto-fips"))]
#[test]
fn rsa_oaep_key_transport_without_parameters_states_the_sha1_digest(
) -> Result<(), Box<dyn std::error::Error>> {
    for key_encryption in [
        KeyEncryptionAlgorithm::RsaOaepMgf1p,
        KeyEncryptionAlgorithm::Custom(
            saml_rs::constants::key_encryption_algorithm::RSA_OAEP_MGF1P.into(),
        ),
        KeyEncryptionAlgorithm::Custom(
            saml_rs::constants::key_encryption_algorithm::RSA_OAEP.into(),
        ),
    ] {
        let mut idp_algorithms = AlgorithmPolicy::default();
        idp_algorithms.key_encryption = key_encryption.clone();
        let peers = peers(
            rsa(AlgorithmPolicy::default()),
            rsa(idp_algorithms),
            encrypted_assertions(),
        )?;
        let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

        assert_eq!(
            encryption_methods(&exchange.response_xml)?,
            [
                method(DataEncryptionAlgorithm::default().as_uri(), &[]),
                method(
                    key_encryption.as_uri(),
                    &[(
                        DSIG,
                        "DigestMethod",
                        "http://www.w3.org/2000/09/xmldsig#sha1"
                    )]
                ),
            ],
            "{key_encryption:?}"
        );
    }
    Ok(())
}

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const XENC11: &str = "http://www.w3.org/2009/xmlenc11#";

type EncryptionMethod = (String, Vec<(String, String, String)>);

fn method(algorithm: &str, parameters: &[(&str, &str, &str)]) -> EncryptionMethod {
    (
        algorithm.to_string(),
        parameters
            .iter()
            .map(|&(namespace, name, algorithm)| {
                (
                    namespace.to_string(),
                    name.to_string(),
                    algorithm.to_string(),
                )
            })
            .collect(),
    )
}

fn encryption_methods(xml: &str) -> Result<Vec<EncryptionMethod>, Box<dyn std::error::Error>> {
    let document = uppsala::parse(xml)?;
    let algorithm = |node| -> Result<String, Box<dyn std::error::Error>> {
        let element = document.element(node).ok_or("missing element")?;
        Ok(element
            .get_attribute("Algorithm")
            .ok_or("missing Algorithm")?
            .to_string())
    };
    document
        .descendants(document.root())
        .into_iter()
        .filter(|&node| {
            document.element(node).is_some_and(|element| {
                element.matches_name_ns("http://www.w3.org/2001/04/xmlenc#", "EncryptionMethod")
            })
        })
        .map(|method| {
            let parameters = document
                .children(method)
                .into_iter()
                .filter_map(|node| document.element(node).map(|element| (node, element)))
                .map(|(node, element)| {
                    Ok((
                        element
                            .name
                            .namespace_uri
                            .as_deref()
                            .ok_or("parameter without a namespace")?
                            .to_string(),
                        element.name.local_name.to_string(),
                        algorithm(node)?,
                    ))
                })
                .collect::<Result<_, Box<dyn std::error::Error>>>()?;
            Ok((algorithm(method)?, parameters))
        })
        .collect()
}

#[test]
fn recommended_generation_uses_rsa_sha256_aes256_and_rsa_oaep(
) -> Result<(), Box<dyn std::error::Error>> {
    let peers = peers(
        rsa(AlgorithmPolicy::default()),
        rsa(AlgorithmPolicy::default()),
        encrypted_assertions(),
    )?;
    let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

    assert_eq!(exchange.redirect_sig_alg, signature_algorithm::RSA_SHA256);
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "SignatureMethod"),
        [signature_algorithm::RSA_SHA256]
    );
    let oaep_digest = if cfg!(feature = "crypto-fips") {
        saml_rs::constants::digest_algorithm::SHA256
    } else {
        saml_rs::constants::digest_algorithm::SHA1
    };
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "DigestMethod"),
        [saml_rs::constants::digest_algorithm::SHA256, oaep_digest]
    );
    let oaep_mgf: &[&str] = if cfg!(feature = "crypto-fips") {
        &["http://www.w3.org/2009/xmlenc11#mgf1sha256"]
    } else {
        &[]
    };
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "MGF"),
        oaep_mgf
    );
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "Transform"),
        [
            transform_algorithm::ENVELOPED_SIGNATURE,
            transform_algorithm::EXC_C14N
        ]
    );
    let key_transport = if cfg!(feature = "crypto-fips") {
        saml_rs::constants::key_encryption_algorithm::RSA_OAEP
    } else {
        saml_rs::constants::key_encryption_algorithm::RSA_OAEP_MGF1P
    };
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "EncryptionMethod"),
        [
            saml_rs::constants::data_encryption_algorithm::AES_256,
            key_transport
        ]
    );
    for legacy in [
        signature_algorithm::RSA_SHA1,
        signature_algorithm::DSA_SHA1,
        saml_rs::constants::data_encryption_algorithm::TRIPLE_DES,
        saml_rs::constants::key_encryption_algorithm::RSA_1_5,
    ] {
        assert!(!exchange.response_xml.contains(legacy), "{legacy}");
    }
    assert_eq!(
        verified_algorithms(&exchange.session),
        [signature_algorithm::RSA_SHA256]
    );
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn selected_rsa_sha1_signs_the_authn_request_and_the_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let rsa_sha1 = || signing(SignatureAlgorithm::RsaSha1);
    let peers = peers(rsa(rsa_sha1()), rsa(rsa_sha1()), XmlPolicy::default())?;
    let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

    assert_eq!(exchange.redirect_sig_alg, signature_algorithm::RSA_SHA1);
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "SignatureMethod"),
        [signature_algorithm::RSA_SHA1]
    );
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "DigestMethod"),
        [saml_rs::constants::digest_algorithm::SHA1]
    );
    assert_eq!(
        verified_algorithms(&exchange.session),
        [signature_algorithm::RSA_SHA1]
    );
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
fn rsa_sha1_peers(
    sp_xml_signatures: XmlSignatureProfile,
    idp_xml_signatures: XmlSignatureProfile,
) -> Result<Peers, SamlError> {
    let rsa_sha1 = || signing(SignatureAlgorithm::RsaSha1);
    peers_with_profiles(
        rsa(rsa_sha1()),
        rsa(rsa_sha1()),
        XmlPolicy::default(),
        sp_xml_signatures,
        idp_xml_signatures,
    )
}

#[cfg(feature = "crypto-rustcrypto")]
fn redirect_authn_request(
    peers: &Peers,
) -> Result<Inbound<AuthnRequest>, Box<dyn std::error::Error>> {
    let redirect = peers
        .sp
        .start_sso(&peers.idp_descriptor, StartSso::redirect())?;
    let url = Url::parse(redirect.outbound.redirect_url()?)?;
    Ok(Inbound::redirect(url.query().unwrap_or_default()))
}

#[cfg(feature = "crypto-rustcrypto")]
fn redirect_and_post_authn_requests(
    peers: &Peers,
) -> Result<[Inbound<AuthnRequest>; 2], Box<dyn std::error::Error>> {
    let post = peers
        .sp
        .start_sso(&peers.idp_descriptor, StartSso::post())?;
    Ok([
        redirect_authn_request(peers)?,
        Inbound::post(post_fields(&post.outbound)?),
    ])
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn strict_rsa_sha2_at_the_identity_provider_rejects_an_rsa_sha1_authn_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let strict = rsa_sha1_peers(
        XmlSignatureProfile::AllowWeakAlgorithms,
        XmlSignatureProfile::StrictRsaSha2,
    )?;
    for input in redirect_and_post_authn_requests(&strict)? {
        assert!(matches!(
            strict
                .idp
                .receive_sso(&strict.sp_descriptor, input, validation()),
            Err(SamlError::AlgorithmUnsupported)
        ));
    }

    let provider_supported = rsa_sha1_peers(
        XmlSignatureProfile::AllowWeakAlgorithms,
        XmlSignatureProfile::AllowWeakAlgorithms,
    )?;
    for input in redirect_and_post_authn_requests(&provider_supported)? {
        provider_supported.idp.receive_sso(
            &provider_supported.sp_descriptor,
            input,
            validation(),
        )?;
    }
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn strict_rsa_sha2_at_the_service_provider_rejects_an_rsa_sha1_sig_alg(
) -> Result<(), Box<dyn std::error::Error>> {
    for (sp_xml_signatures, accepted) in [
        (XmlSignatureProfile::StrictRsaSha2, false),
        (XmlSignatureProfile::AllowWeakAlgorithms, true),
    ] {
        let peers = rsa_sha1_peers(sp_xml_signatures, XmlSignatureProfile::AllowWeakAlgorithms)?;
        let started = peers.idp.start_slo(
            &peers.sp_descriptor,
            &LogoutSubject::new(NameId::new("alice@example.com"))
                .with_session_index(SessionIndex::try_new("_session")?),
            StartSlo::redirect(),
        )?;
        let url = Url::parse(started.outbound.redirect_url()?)?;
        assert!(url
            .query_pairs()
            .any(|(key, value)| key == "SigAlg" && value == signature_algorithm::RSA_SHA1));
        let received = peers.sp.receive_slo(
            &peers.idp_descriptor,
            Inbound::redirect(url.query().unwrap_or_default()),
            validation(),
        );
        if accepted {
            received?;
        } else {
            assert!(matches!(received, Err(SamlError::AlgorithmUnsupported)));
        }
    }
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn recommended_identity_provider_rejects_an_md5_or_ripemd160_sig_alg(
) -> Result<(), Box<dyn std::error::Error>> {
    for algorithm in [
        "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160",
    ] {
        let signer = || rsa(signing(SignatureAlgorithm::Custom(algorithm.into())));
        let recommended = peers(
            signer(),
            rsa(AlgorithmPolicy::default()),
            XmlPolicy::default(),
        )?;
        let input = redirect_authn_request(&recommended)?;
        assert!(
            matches!(
                recommended
                    .idp
                    .receive_sso(&recommended.sp_descriptor, input, validation()),
                Err(SamlError::AlgorithmUnsupported)
            ),
            "{algorithm}"
        );

        let compatible = peers_with_profiles(
            signer(),
            rsa(AlgorithmPolicy::default()),
            XmlPolicy::default(),
            XmlSignatureProfile::AllowWeakAlgorithms,
            XmlSignatureProfile::AllowWeakAlgorithms,
        )?;
        let input = redirect_authn_request(&compatible)?;
        compatible
            .idp
            .receive_sso(&compatible.sp_descriptor, input, validation())?;
    }
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
fn rsa_1024() -> Side {
    signed_with(AlgorithmPolicy::default(), RSA_1024_KEY, RSA_1024_CERT)
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
fn is_short_rsa_key_error(error: &SamlError) -> bool {
    matches!(error, SamlError::Crypto { message, .. } if message.contains("1024-bit RSA key"))
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn recommended_identity_provider_does_not_verify_with_a_1024_bit_rsa_key(
) -> Result<(), Box<dyn std::error::Error>> {
    for idp_xml_signatures in [
        IdpValidationPolicy::default().xml_signatures,
        XmlSignatureProfile::StrictRsaSha2,
    ] {
        let peers = peers_with_profiles(
            rsa_1024(),
            rsa(AlgorithmPolicy::default()),
            XmlPolicy::default(),
            SpValidationPolicy::default().xml_signatures,
            idp_xml_signatures,
        )?;
        for input in redirect_and_post_authn_requests(&peers)? {
            match peers
                .idp
                .receive_sso(&peers.sp_descriptor, input, validation())
            {
                Err(error) if is_short_rsa_key_error(&error) => {}
                other => return Err(format!("{idp_xml_signatures:?}: {other:?}").into()),
            }
        }
    }

    let compatible = peers_with_profiles(
        rsa_1024(),
        rsa(AlgorithmPolicy::default()),
        XmlPolicy::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
        XmlSignatureProfile::AllowWeakAlgorithms,
    )?;
    for input in redirect_and_post_authn_requests(&compatible)? {
        compatible
            .idp
            .receive_sso(&compatible.sp_descriptor, input, validation())?;
    }
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn recommended_service_provider_does_not_verify_with_a_1024_bit_rsa_key(
) -> Result<(), Box<dyn std::error::Error>> {
    let recommended = peers(
        rsa(AlgorithmPolicy::default()),
        rsa_1024(),
        XmlPolicy::default(),
    )?;
    let error = signed_redirect_request_then_post_response(&recommended, alice())
        .err()
        .ok_or("accepted a response signed with a 1024-bit RSA key")?;
    assert!(
        error
            .downcast_ref::<SamlError>()
            .is_some_and(is_short_rsa_key_error),
        "{error:?}"
    );

    let compatible = peers_with_profiles(
        rsa(AlgorithmPolicy::default()),
        rsa_1024(),
        XmlPolicy::default(),
        XmlSignatureProfile::AllowWeakAlgorithms,
        IdpValidationPolicy::default().xml_signatures,
    )?;
    signed_redirect_request_then_post_response(&compatible, alice())?;
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn selected_dsa_sha1_signs_the_authn_request_and_the_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let dsa_sha1 = || signed_with(signing(SignatureAlgorithm::DsaSha1), DSA_KEY, DSA_CERT);
    let peers = peers(dsa_sha1(), dsa_sha1(), XmlPolicy::default())?;
    let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

    assert_eq!(exchange.redirect_sig_alg, signature_algorithm::DSA_SHA1);
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "SignatureMethod"),
        [signature_algorithm::DSA_SHA1]
    );
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "DigestMethod"),
        [saml_rs::constants::digest_algorithm::SHA1]
    );
    assert_eq!(
        verified_algorithms(&exchange.session),
        [signature_algorithm::DSA_SHA1]
    );
    assert_eq!(signature_value_lengths(&exchange.response_xml)?, [40]);
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
fn signature_value_lengths(xml: &str) -> Result<Vec<usize>, base64::DecodeError> {
    xml.split(":SignatureValue>")
        .skip(1)
        .step_by(2)
        .map(|value| {
            let value: String = value[..value.find('<').unwrap_or(value.len())]
                .split_whitespace()
                .collect();
            STANDARD.decode(value).map(|bytes| bytes.len())
        })
        .collect()
}

#[test]
fn selected_canonical_xml_transform_signs_the_response() -> Result<(), Box<dyn std::error::Error>> {
    let mut idp_algorithms = AlgorithmPolicy::default();
    idp_algorithms.signed_reference_transforms = vec![
        TransformAlgorithm::EnvelopedSignature,
        TransformAlgorithm::CanonicalXml,
    ];
    let peers = peers(
        rsa(AlgorithmPolicy::default()),
        rsa(idp_algorithms),
        XmlPolicy::default(),
    )?;
    let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

    assert_eq!(exchange.redirect_sig_alg, signature_algorithm::RSA_SHA256);

    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "Transform"),
        [
            transform_algorithm::ENVELOPED_SIGNATURE,
            transform_algorithm::C14N
        ]
    );
    assert_eq!(
        verified_algorithms(&exchange.session),
        [signature_algorithm::RSA_SHA256]
    );

    let started = peers.idp.start_slo(
        &peers.sp_descriptor,
        &LogoutSubject::new(NameId::new("alice@example.com"))
            .with_session_index(SessionIndex::try_new("_session")?),
        StartSlo::soap(),
    )?;
    let envelope = started.outbound.soap_request()?.envelope();
    assert_eq!(
        algorithm_attributes(envelope, "Transform"),
        [
            transform_algorithm::ENVELOPED_SIGNATURE,
            transform_algorithm::EXC_C14N
        ]
    );
    peers.sp.receive_slo(
        &peers.idp_descriptor,
        Inbound::soap(envelope, SoapChannel::unattested()),
        validation(),
    )?;
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn selected_block_encryption_and_key_transport_round_trip() -> Result<(), Box<dyn std::error::Error>>
{
    for data_encryption in [
        DataEncryptionAlgorithm::TripleDesCbc,
        DataEncryptionAlgorithm::Aes128Cbc,
        DataEncryptionAlgorithm::Aes256Cbc,
    ] {
        for key_encryption in [
            KeyEncryptionAlgorithm::Rsa15,
            KeyEncryptionAlgorithm::RsaOaepMgf1p,
        ] {
            let key_parameters: &[_] = match key_encryption {
                KeyEncryptionAlgorithm::RsaOaepMgf1p => &[(
                    DSIG,
                    "DigestMethod",
                    "http://www.w3.org/2000/09/xmldsig#sha1",
                )],
                _ => &[],
            };
            let expected = [
                method(data_encryption.as_uri(), &[]),
                method(key_encryption.as_uri(), key_parameters),
            ];
            let mut idp_algorithms = AlgorithmPolicy::default();
            idp_algorithms.data_encryption = data_encryption.clone();
            idp_algorithms.key_encryption = key_encryption.clone();
            let mut xml = encrypted_assertions();
            xml.encryption.rsa15_key_transport = Rsa15KeyTransportPolicy::AllowDecryption;
            let peers = peers(rsa(AlgorithmPolicy::default()), rsa(idp_algorithms), xml)?;
            let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

            assert_eq!(encryption_methods(&exchange.response_xml)?, expected);
        }
    }
    Ok(())
}

#[cfg(all(
    feature = "crypto-legacy-algorithms",
    any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc")
))]
#[test]
fn rsa15_key_transport_is_decrypted_only_when_selected() -> Result<(), Box<dyn std::error::Error>> {
    let mut rsa15 = AlgorithmPolicy::default();
    rsa15.key_encryption = KeyEncryptionAlgorithm::Rsa15;
    let mut encrypted_assertion = XmlEncryptionPolicy::default();
    encrypted_assertion.assertions = AssertionEncryptionPolicy::EncryptAssertions;
    let mut encrypted_id = XmlEncryptionPolicy::default();
    encrypted_id.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers;
    for encryption in [encrypted_assertion, encrypted_id] {
        let mut default_xml = XmlPolicy::default();
        default_xml.encryption = encryption;
        let default = peers(
            rsa(AlgorithmPolicy::default()),
            rsa(rsa15.clone()),
            default_xml,
        )?;
        let refused = signed_redirect_request_then_post_response(&default, alice())
            .err()
            .ok_or("RSA-v1.5 accepted without the opt-in")?;
        assert!(
            matches!(
                refused.downcast_ref::<SamlError>(),
                Some(SamlError::Unsupported(message)) if message.contains("rsa-1_5")
            ),
            "{refused:?}"
        );

        let mut selected_xml = default_xml;
        selected_xml.encryption.rsa15_key_transport = Rsa15KeyTransportPolicy::AllowDecryption;
        let selected = peers(
            rsa(AlgorithmPolicy::default()),
            rsa(rsa15.clone()),
            selected_xml,
        )?;
        let exchange = signed_redirect_request_then_post_response(&selected, alice())?;
        assert!(exchange
            .response_xml
            .contains(saml_rs::constants::key_encryption_algorithm::RSA_1_5));
    }
    Ok(())
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"))]
#[test]
fn cbc_data_encryption_is_refused_only_when_selected() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::CbcDecryptionPolicy;

    let mut gcm = AlgorithmPolicy::default();
    gcm.data_encryption = DataEncryptionAlgorithm::Aes256Gcm;
    let mut encrypted_assertion = XmlEncryptionPolicy::default();
    encrypted_assertion.assertions = AssertionEncryptionPolicy::EncryptAssertions;
    let mut encrypted_id = XmlEncryptionPolicy::default();
    encrypted_id.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers;
    for encryption in [encrypted_assertion, encrypted_id] {
        let mut xml = XmlPolicy::default();
        xml.encryption = encryption;
        xml.encryption.cbc_decryption = CbcDecryptionPolicy::Reject;
        let cbc = peers(
            rsa(AlgorithmPolicy::default()),
            rsa(AlgorithmPolicy::default()),
            xml,
        )?;
        let refused = signed_redirect_request_then_post_response(&cbc, alice())
            .err()
            .ok_or("CBC accepted with CbcDecryptionPolicy::Reject")?;
        assert!(
            matches!(
                refused.downcast_ref::<SamlError>(),
                Some(SamlError::Unsupported(message)) if message.contains("CBC")
            ),
            "{refused:?}"
        );

        let gcm = peers(rsa(AlgorithmPolicy::default()), rsa(gcm.clone()), xml)?;
        signed_redirect_request_then_post_response(&gcm, alice())?;
    }
    Ok(())
}

#[cfg(not(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms")))]
#[test]
fn builds_accept_an_algorithm_the_provider_cannot_encrypt_with_and_fail_when_encrypting(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut triple_des = AlgorithmPolicy::default();
    triple_des.data_encryption = DataEncryptionAlgorithm::TripleDesCbc;
    let mut unavailable = vec![triple_des];
    if cfg!(any(
        not(feature = "crypto-legacy-algorithms"),
        feature = "crypto-fips"
    )) {
        let mut rsa15 = AlgorithmPolicy::default();
        rsa15.key_encryption = KeyEncryptionAlgorithm::Rsa15;
        unavailable.push(rsa15);
    }
    if cfg!(feature = "crypto-fips") {
        for key_encryption in [
            KeyEncryptionAlgorithm::RsaOaepMgf1p,
            KeyEncryptionAlgorithm::Custom(
                saml_rs::constants::key_encryption_algorithm::RSA_OAEP_MGF1P.into(),
            ),
            KeyEncryptionAlgorithm::Custom(
                saml_rs::constants::key_encryption_algorithm::RSA_OAEP.into(),
            ),
        ] {
            let mut sha1_oaep = AlgorithmPolicy::default();
            sha1_oaep.key_encryption = key_encryption;
            unavailable.push(sha1_oaep);
        }
    }
    for idp_algorithms in unavailable {
        let peers = peers(
            rsa(AlgorithmPolicy::default()),
            rsa(idp_algorithms.clone()),
            encrypted_assertions(),
        )?;
        let started = peers
            .sp
            .start_sso(&peers.idp_descriptor, StartSso::redirect())?;
        let url = Url::parse(started.outbound.redirect_url()?)?;
        let received = peers.idp.receive_sso(
            &peers.sp_descriptor,
            Inbound::redirect(url.query().unwrap_or_default()),
            validation(),
        )?;
        let refused =
            peers
                .idp
                .respond_sso(&peers.sp_descriptor, &received, alice(), RespondSso::post());
        assert!(
            matches!(refused, Err(SamlError::Crypto { .. })),
            "{idp_algorithms:?}: {refused:?}"
        );
    }
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
const SP_HMAC_SECRET: &[u8] = b"service-provider-hmac-sha1-secret";
#[cfg(feature = "crypto-rustcrypto")]
const IDP_HMAC_SECRET: &[u8] = b"identity-provider-hmac-sha1-secret";

#[test]
fn custom_hmac_sha256_signs_a_post_authn_request_with_only_a_secret(
) -> Result<(), Box<dyn std::error::Error>> {
    let algorithm = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
    let secret = HmacSecret::try_new(b"service-provider-hmac-sha256-secret")?;
    let peers = peers(
        Side {
            algorithms: signing(SignatureAlgorithm::Custom(algorithm.into())),
            credentials: Credentials::default().with_hmac_secret(secret.clone()),
        },
        rsa(AlgorithmPolicy::default()),
        XmlPolicy::default(),
    )?;
    let started = peers
        .sp
        .start_sso(&peers.idp_descriptor, StartSso::post())?;
    peers.idp.receive_sso(
        &peers.sp_descriptor.with_hmac_secret(secret),
        Inbound::post(post_fields(&started.outbound)?),
        validation(),
    )?;
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
fn hmac_sha1(secret: &[u8]) -> Result<Side, SamlError> {
    Ok(Side {
        algorithms: signing(SignatureAlgorithm::HmacSha1),
        credentials: Credentials::default().with_hmac_secret(HmacSecret::try_new(secret)?),
    })
}

#[cfg(feature = "crypto-rustcrypto")]
fn hmac_sha1_peers(
    sp_secret_at_idp: Option<&[u8]>,
    idp_secret_at_sp: Option<&[u8]>,
) -> Result<Peers, SamlError> {
    let mut peers = peers(
        hmac_sha1(SP_HMAC_SECRET)?,
        hmac_sha1(IDP_HMAC_SECRET)?,
        XmlPolicy::default(),
    )?;
    if let Some(secret) = sp_secret_at_idp {
        peers.sp_descriptor = peers
            .sp_descriptor
            .with_hmac_secret(HmacSecret::try_new(secret)?);
    }
    if let Some(secret) = idp_secret_at_sp {
        peers.idp_descriptor = peers
            .idp_descriptor
            .with_hmac_secret(HmacSecret::try_new(secret)?);
    }
    Ok(peers)
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn selected_hmac_sha1_signs_with_the_shared_secrets() -> Result<(), Box<dyn std::error::Error>> {
    let peers = hmac_sha1_peers(Some(SP_HMAC_SECRET), Some(IDP_HMAC_SECRET))?;
    let exchange = signed_redirect_request_then_post_response(&peers, alice())?;

    assert_eq!(exchange.redirect_sig_alg, signature_algorithm::HMAC_SHA1);
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "SignatureMethod"),
        [signature_algorithm::HMAC_SHA1]
    );
    assert_eq!(
        algorithm_attributes(&exchange.response_xml, "DigestMethod"),
        [saml_rs::constants::digest_algorithm::SHA1]
    );
    assert!(!exchange.response_xml.contains("KeyInfo"));
    assert_eq!(
        verified_algorithms(&exchange.session),
        [signature_algorithm::HMAC_SHA1]
    );

    let started = peers.sp.start_slo(
        &peers.idp_descriptor,
        &LogoutSubject::new(NameId::new("alice@example.com"))
            .with_session_index(SessionIndex::try_new("_session")?),
        StartSlo::redirect(),
    )?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let received = peers.idp.receive_slo(
        &peers.sp_descriptor,
        Inbound::redirect(url.query().unwrap_or_default()),
        validation(),
    )?;
    assert_eq!(received.message().issuer().as_str(), SP_ENTITY_ID);
    assert!(url
        .query_pairs()
        .any(|(key, value)| key == "SigAlg" && value == signature_algorithm::HMAC_SHA1));

    let started = peers.sp.start_slo(
        &peers.idp_descriptor,
        &LogoutSubject::new(NameId::new("alice@example.com"))
            .with_session_index(SessionIndex::try_new("_session")?),
        StartSlo::soap(),
    )?;
    let envelope = started.outbound.soap_request()?.envelope();
    assert_eq!(
        algorithm_attributes(envelope, "SignatureMethod"),
        [signature_algorithm::HMAC_SHA1]
    );
    peers.idp.receive_slo(
        &peers.sp_descriptor,
        Inbound::soap(envelope, SoapChannel::unattested()),
        validation(),
    )?;
    Ok(())
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn hmac_sha1_signature_needs_the_signers_secret() -> Result<(), Box<dyn std::error::Error>> {
    fn detached(error: &SamlError) -> bool {
        matches!(
            error,
            SamlError::SignatureVerification {
                reason: SignatureVerificationReason::BindingSignature,
                ..
            }
        )
    }
    fn no_trusted_certificate(error: &SamlError) -> bool {
        matches!(error, SamlError::NoTrustedCertificate)
    }
    fn xml_signature(error: &SamlError) -> bool {
        matches!(
            error,
            SamlError::SignatureVerification {
                reason: SignatureVerificationReason::XmlSignature,
                ..
            }
        )
    }
    type Expected = fn(&SamlError) -> bool;
    let cases = [
        (None, Some(IDP_HMAC_SECRET), detached as Expected),
        (Some(IDP_HMAC_SECRET), Some(IDP_HMAC_SECRET), detached),
        (Some(SP_HMAC_SECRET), None, no_trusted_certificate),
        (Some(SP_HMAC_SECRET), Some(SP_HMAC_SECRET), xml_signature),
    ];
    for (sp_secret_at_idp, idp_secret_at_sp, expected) in cases {
        let peers = hmac_sha1_peers(sp_secret_at_idp, idp_secret_at_sp)?;
        let error = match signed_redirect_request_then_post_response(&peers, alice()) {
            Ok(_) => return Err("verified without the signer's secret".into()),
            Err(error) => error,
        };
        let error = error.downcast_ref::<SamlError>().ok_or("not a SamlError")?;
        assert!(expected(error), "{error:?}");
    }
    Ok(())
}
