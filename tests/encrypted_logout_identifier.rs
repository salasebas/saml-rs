//! `<EncryptedID>` in a Single Logout `LogoutRequest`, through the typed
//! identity-provider and service-provider flows.
//!
//! Conformance Requirements §3.4: an operational mode processes and generates
//! `<EncryptedID>` wherever it processes or generates `<NameID>`, and Core
//! §3.7.1 allows it in `LogoutRequest`. Generation stays off until
//! `StartSlo::identifier_encryption` selects it.
//!
//! FIPS rejects the SHA-1 RSA-OAEP key transport these tests use.
#![cfg(any(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"))]

use std::time::{Duration, SystemTime};

use bergshamra::{encrypt, EncContext, KeysManager};
use saml_rs::binding::{base64_decode, base64_encode, deflate_raw_decode};
use saml_rs::constants::status_code;
use saml_rs::crypto::{
    construct_saml_signature,
    keys::{load_certificate, load_private_key},
};
use saml_rs::raw::Binding;
use saml_rs::{
    AcsEndpoint, AuthnRequest, BrowserInput, CbcDecryptionPolicy, CertificatePem, Credentials,
    DecryptionCredential, EntityId, FormField, IdentifierEncryptionPolicy, IdpConfig,
    IdpDescriptor, IdpValidationPolicy, InMemoryReplayCache, LogoutBinding, LogoutPolicy,
    LogoutRequest, LogoutResponse, LogoutSigning, LogoutSubject, MetadataTrustPolicy, NameId,
    NameIdFormat, Outbound, OutstandingLogout, PrivateKeyPem, Received, ReplayPolicy, RespondSlo,
    RespondSso, Saml, SamlError, SamlValidationContext, SessionIndex, SloEndpoint, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoEndpoint, SsoResponse, StartSlo, StartSso, Status,
    Subject, SubordinateStatusCode, XmlEncryptionPolicy, XmlPolicy,
};
use url::Url;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS: &str = "https://sp.example.com/acs";
const IDP_SSO: &str = "https://idp.example.com/sso";
const PRINCIPAL: &str = "alice-persistent-id";
const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
const AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

const PRIVKEY: &str = include_str!("fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer");
const NEXT_PRIVKEY: &str = include_str!("fixtures/key/idp/provider_matrix_privkey.pkcs8.pem");
const NEXT_CERT: &str = include_str!("fixtures/key/idp/cert.cer");

const BINDINGS: [LogoutBinding; 4] = [
    LogoutBinding::Post,
    LogoutBinding::Redirect,
    LogoutBinding::SimpleSign,
    LogoutBinding::Soap,
];

#[derive(Debug, Clone, Copy)]
enum Initiator {
    Sp,
    Idp,
}

const INITIATORS: [Initiator; 2] = [Initiator::Sp, Initiator::Idp];

fn credentials() -> Credentials {
    Credentials {
        signing_key: Some(PrivateKeyPem::new(PRIVKEY)),
        signing_certificate: Some(CertificatePem::new(CERT)),
        encryption_certificate: Some(CertificatePem::new(CERT)),
        decryption_key: Some(PrivateKeyPem::new(PRIVKEY)),
        ..Credentials::default()
    }
}

fn xml(encryption: XmlEncryptionPolicy) -> XmlPolicy {
    XmlPolicy {
        encryption,
        ..XmlPolicy::default()
    }
}

fn slo_endpoints(host: &str) -> Result<Vec<SloEndpoint>, SamlError> {
    Ok(vec![
        SloEndpoint::post(format!("https://{host}/slo/post"))?,
        SloEndpoint::redirect(format!("https://{host}/slo/redirect"))?,
        SloEndpoint::simple_sign(format!("https://{host}/slo/simple-sign"))?,
        SloEndpoint::soap(format!("https://{host}/slo/soap"))?,
    ])
}

fn sp_with(
    logout: LogoutPolicy,
    encryption: XmlEncryptionPolicy,
) -> Result<Saml<saml_rs::Sp>, SamlError> {
    let mut builder = SpConfig::builder(EntityId::try_new(SP_ENTITY_ID)?)
        .acs_endpoint(AcsEndpoint::post(SP_ACS)?.mark_default());
    for endpoint in slo_endpoints("sp.example.com")? {
        builder = builder.slo_endpoint(endpoint);
    }
    Saml::sp(
        builder
            .credentials(credentials())
            .validation(SpValidationPolicy {
                logout,
                ..SpValidationPolicy::recommended()
            })
            .xml(xml(encryption))
            .build()?,
    )
}

fn idp_with(
    logout: LogoutPolicy,
    encryption: XmlEncryptionPolicy,
) -> Result<Saml<saml_rs::Idp>, SamlError> {
    idp_with_credentials(logout, encryption, credentials())
}

fn idp_with_credentials(
    logout: LogoutPolicy,
    encryption: XmlEncryptionPolicy,
    credentials: Credentials,
) -> Result<Saml<saml_rs::Idp>, SamlError> {
    let mut builder = IdpConfig::builder(EntityId::try_new(IDP_ENTITY_ID)?)
        .sso_endpoint(SsoEndpoint::post(IDP_SSO)?);
    for endpoint in slo_endpoints("idp.example.com")? {
        builder = builder.slo_endpoint(endpoint);
    }
    Saml::idp(
        builder
            .credentials(credentials)
            .validation(IdpValidationPolicy {
                logout,
                ..IdpValidationPolicy::recommended()
            })
            .xml(xml(encryption))
            .build()?,
    )
}

struct Parties {
    sp: Saml<saml_rs::Sp>,
    idp: Saml<saml_rs::Idp>,
    sp_descriptor: SpDescriptor,
    idp_descriptor: IdpDescriptor,
}

fn parties_with(
    sp: Saml<saml_rs::Sp>,
    idp: Saml<saml_rs::Idp>,
) -> Result<Parties, Box<dyn std::error::Error>> {
    let sp_descriptor = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    Ok(Parties {
        sp,
        idp,
        sp_descriptor,
        idp_descriptor,
    })
}

fn parties() -> Result<Parties, Box<dyn std::error::Error>> {
    parties_with(
        sp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
        idp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
    )
}

fn principal() -> NameId {
    NameId::new(PRINCIPAL, Some(NameIdFormat::Persistent))
}

fn subject() -> Result<LogoutSubject, SamlError> {
    Ok(LogoutSubject::with_session_index(
        principal(),
        SessionIndex::try_new("_session")?,
    ))
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility)
}

fn start_options(binding: LogoutBinding) -> Result<StartSlo, SamlError> {
    Ok(match binding {
        LogoutBinding::Post => StartSlo::post(),
        LogoutBinding::Redirect => StartSlo::redirect(),
        LogoutBinding::SimpleSign => StartSlo::simple_sign(),
        LogoutBinding::Soap => StartSlo::soap(),
        _ => return Err(SamlError::UndefinedBinding),
    })
}

fn respond_options(binding: LogoutBinding) -> Result<RespondSlo, SamlError> {
    Ok(match binding {
        LogoutBinding::Post => RespondSlo::post(),
        LogoutBinding::Redirect => RespondSlo::redirect(),
        LogoutBinding::SimpleSign => RespondSlo::simple_sign(),
        LogoutBinding::Soap => RespondSlo::soap(),
        _ => return Err(SamlError::UndefinedBinding),
    })
}

fn post_fields<Message>(outbound: &Outbound<Message>) -> Result<Vec<FormField>, SamlError> {
    Ok(outbound.post_form()?.fields().to_vec())
}

fn redirect_query<Message>(outbound: &Outbound<Message>) -> Result<String, SamlError> {
    let url = outbound.redirect_url()?;
    let (_, query) = url
        .split_once('?')
        .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
    Ok(query.to_string())
}

fn request_input(
    outbound: &Outbound<LogoutRequest>,
    binding: LogoutBinding,
) -> Result<BrowserInput<LogoutRequest>, SamlError> {
    Ok(match binding {
        LogoutBinding::Post => BrowserInput::<LogoutRequest>::post(post_fields(outbound)?),
        LogoutBinding::Redirect => {
            BrowserInput::<LogoutRequest>::redirect(redirect_query(outbound)?)
        }
        LogoutBinding::SimpleSign => {
            BrowserInput::<LogoutRequest>::simple_sign(post_fields(outbound)?)
        }
        LogoutBinding::Soap => {
            BrowserInput::<LogoutRequest>::soap(outbound.soap_request()?.envelope())
        }
        _ => return Err(SamlError::UndefinedBinding),
    })
}

fn response_input(
    outbound: &Outbound<LogoutResponse>,
    binding: LogoutBinding,
) -> Result<BrowserInput<LogoutResponse>, SamlError> {
    Ok(match binding {
        LogoutBinding::Post => BrowserInput::<LogoutResponse>::post(post_fields(outbound)?),
        LogoutBinding::Redirect => {
            BrowserInput::<LogoutResponse>::redirect(redirect_query(outbound)?)
        }
        LogoutBinding::SimpleSign => {
            BrowserInput::<LogoutResponse>::simple_sign(post_fields(outbound)?)
        }
        LogoutBinding::Soap => {
            BrowserInput::<LogoutResponse>::soap(outbound.soap_response()?.envelope())
        }
        _ => return Err(SamlError::UndefinedBinding),
    })
}

/// The `LogoutRequest` XML that `outbound` carries.
fn request_xml(outbound: &Outbound<LogoutRequest>) -> Result<String, Box<dyn std::error::Error>> {
    let context = outbound.raw_context();
    match context.binding {
        Binding::Redirect => {
            let url = Url::parse(outbound.redirect_url()?)?;
            let (_, encoded) = url
                .query_pairs()
                .find(|(key, _)| key == "SAMLRequest")
                .ok_or("missing SAMLRequest")?;
            Ok(String::from_utf8(deflate_raw_decode(&base64_decode(
                encoded.as_ref(),
            )?)?)?)
        }
        Binding::Post | Binding::SimpleSign => {
            Ok(String::from_utf8(base64_decode(&context.context)?)?)
        }
        Binding::Soap => Ok(context.context.clone()),
        _ => Err("binding is unsupported".into()),
    }
}

struct Sent {
    outbound: Outbound<LogoutRequest>,
    pending: saml_rs::PendingLogoutRequest,
}

fn start(parties: &Parties, initiator: Initiator, options: StartSlo) -> Result<Sent, SamlError> {
    let started = match initiator {
        Initiator::Sp => parties
            .sp
            .start_slo(&parties.idp_descriptor, subject()?, options)?,
        Initiator::Idp => parties
            .idp
            .start_slo(&parties.sp_descriptor, subject()?, options)?,
    };
    Ok(Sent {
        outbound: started.outbound,
        pending: started.pending,
    })
}

fn receive(
    parties: &Parties,
    initiator: Initiator,
    input: BrowserInput<LogoutRequest>,
) -> Result<Received<LogoutRequest>, SamlError> {
    match initiator {
        Initiator::Sp => parties
            .idp
            .receive_slo(&parties.sp_descriptor, input, validation()),
        Initiator::Idp => parties
            .sp
            .receive_slo(&parties.idp_descriptor, input, validation()),
    }
}

#[test]
fn encrypted_id_round_trips_on_every_binding_in_both_directions(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    for initiator in INITIATORS {
        for binding in BINDINGS {
            let options = start_options(binding)?
                .identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
            let sent = start(&parties, initiator, options)?;

            let xml = request_xml(&sent.outbound)?;
            assert!(
                xml.contains("<saml:EncryptedID>"),
                "{initiator:?} {binding:?}: {xml}"
            );
            assert!(!xml.contains("NameID"), "{initiator:?} {binding:?}: {xml}");
            assert!(!xml.contains(PRINCIPAL), "{initiator:?} {binding:?}");

            let received = receive(&parties, initiator, request_input(&sent.outbound, binding)?)?;
            assert_eq!(
                received.message().name_id(),
                Some(&principal()),
                "{initiator:?} {binding:?}"
            );
            assert_eq!(
                received.message().session_indexes(),
                &[SessionIndex::try_new("_session")?],
                "{initiator:?} {binding:?}"
            );

            let completed = match initiator {
                Initiator::Sp => {
                    let response = parties.idp.respond_slo(
                        &parties.sp_descriptor,
                        &received,
                        respond_options(binding)?,
                    )?;
                    parties.sp.finish_slo(
                        &parties.idp_descriptor,
                        &sent.pending,
                        response_input(&response, binding)?,
                        validation(),
                    )?
                }
                Initiator::Idp => {
                    let response = parties.sp.respond_slo(
                        &parties.idp_descriptor,
                        &received,
                        respond_options(binding)?,
                    )?;
                    parties.idp.finish_slo(
                        &parties.sp_descriptor,
                        &sent.pending,
                        response_input(&response, binding)?,
                        validation(),
                    )?
                }
            };
            assert!(completed.response().is_some(), "{initiator:?} {binding:?}");
        }
    }
    Ok(())
}

#[test]
fn identity_provider_decrypts_an_encrypted_id_made_for_either_published_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    let rolling = Credentials {
        additional_decryption_keys: vec![DecryptionCredential {
            certificate: CertificatePem::new(NEXT_CERT),
            key: PrivateKeyPem::new(NEXT_PRIVKEY),
            passphrase: None,
        }],
        ..credentials()
    };
    for encryption_cert in [CERT, NEXT_CERT] {
        let published = idp_with_credentials(
            LogoutPolicy::recommended(),
            XmlEncryptionPolicy::default(),
            Credentials {
                encryption_certificate: Some(CertificatePem::new(encryption_cert)),
                ..credentials()
            },
        )?;
        let parties = Parties {
            idp: idp_with_credentials(
                LogoutPolicy::recommended(),
                XmlEncryptionPolicy::default(),
                rolling.clone(),
            )?,
            ..parties_with(
                sp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
                published,
            )?
        };
        let options =
            StartSlo::post().identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
        let sent = start(&parties, Initiator::Sp, options)?;
        assert!(request_xml(&sent.outbound)?.contains("<saml:EncryptedID>"));

        let received = receive(
            &parties,
            Initiator::Sp,
            request_input(&sent.outbound, LogoutBinding::Post)?,
        )?;
        assert_eq!(received.message().name_id(), Some(&principal()));
    }
    Ok(())
}

#[test]
fn identity_provider_answers_an_encrypted_id_that_no_decryption_key_decrypts(
) -> Result<(), Box<dyn std::error::Error>> {
    let published = idp_with_credentials(
        LogoutPolicy::recommended(),
        XmlEncryptionPolicy::default(),
        Credentials {
            encryption_certificate: Some(CertificatePem::new(NEXT_CERT)),
            ..credentials()
        },
    )?;
    let parties = Parties {
        idp: idp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
        ..parties_with(
            sp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
            published,
        )?
    };
    let unknown_principal =
        Status::requester().with_subordinate(SubordinateStatusCode::unknown_principal());
    for binding in BINDINGS {
        let options = start_options(binding)?
            .identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
        let sent = start(&parties, Initiator::Sp, options)?;
        assert!(request_xml(&sent.outbound)?.contains("<saml:EncryptedID>"));

        let received = receive(
            &parties,
            Initiator::Sp,
            request_input(&sent.outbound, binding)?,
        )?;
        assert_eq!(received.message().name_id(), None, "{binding:?}");
        assert_eq!(
            received.message().session_indexes(),
            &[SessionIndex::try_new("_session")?],
            "{binding:?}"
        );

        let response = parties.idp.respond_slo(
            &parties.sp_descriptor,
            &received,
            respond_options(binding)?.status(unknown_principal.clone()),
        )?;
        match parties.sp.finish_slo(
            &parties.idp_descriptor,
            &sent.pending,
            response_input(&response, binding)?,
            validation(),
        ) {
            Err(SamlError::StatusNotSuccess { top, second }) => {
                assert_eq!(top, status_code::REQUESTER, "{binding:?}");
                assert_eq!(
                    second.as_deref(),
                    Some(status_code::UNKNOWN_PRINCIPAL),
                    "{binding:?}"
                );
            }
            other => return Err(format!("{binding:?}: unexpected {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn logout_request_name_id_stays_plaintext_unless_encryption_is_selected(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    for initiator in INITIATORS {
        for binding in BINDINGS {
            let sent = start(&parties, initiator, start_options(binding)?)?;
            let xml = request_xml(&sent.outbound)?;
            assert!(
                !xml.contains("EncryptedID"),
                "{initiator:?} {binding:?}: {xml}"
            );
            assert!(
                xml.contains(&format!(">{PRINCIPAL}</saml:NameID>")),
                "{initiator:?} {binding:?}: {xml}"
            );
        }
    }
    Ok(())
}

/// `metadata` without its `KeyDescriptor` elements.
fn without_key_descriptors(metadata: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut stripped = metadata.to_string();
    while let Some(start) = stripped.find("<KeyDescriptor") {
        let end_tag = "</KeyDescriptor>";
        let end = stripped[start..]
            .find(end_tag)
            .ok_or("unterminated KeyDescriptor")?
            + start
            + end_tag.len();
        stripped.replace_range(start..end, "");
    }
    Ok(stripped)
}

#[test]
fn encrypted_id_requires_the_peer_encryption_key() -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let options =
        || StartSlo::post().identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
    let idp_without_keys = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP_ENTITY_ID)?,
        &without_key_descriptors(parties.idp.metadata_xml())?,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let sp_without_keys = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SP_ENTITY_ID)?,
        &without_key_descriptors(parties.sp.metadata_xml())?,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    for started in [
        parties
            .sp
            .start_slo(&idp_without_keys, subject()?, options()),
        parties
            .idp
            .start_slo(&sp_without_keys, subject()?, options()),
    ] {
        match started {
            Err(SamlError::MissingMetadata(what)) => assert_eq!(what, "encryption certificate"),
            other => return Err(format!("unexpected {:?}", other.err()).into()),
        }
    }
    Ok(())
}

#[test]
fn unsigned_encrypted_id_stays_unread() -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties_with(
        sp_with(
            LogoutPolicy::compatibility(),
            XmlEncryptionPolicy::default(),
        )?,
        idp_with(
            LogoutPolicy::compatibility(),
            XmlEncryptionPolicy::default(),
        )?,
    )?;
    for initiator in INITIATORS {
        for binding in [LogoutBinding::Post, LogoutBinding::Redirect] {
            let options = start_options(binding)?
                .signing(LogoutSigning::DoNotSignForCompatibility)
                .identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
            let sent = start(&parties, initiator, options)?;
            assert!(request_xml(&sent.outbound)?.contains("<saml:EncryptedID>"));
            let input = request_input(&sent.outbound, binding)?;
            let received = receive(&parties, initiator, input)?;
            assert_eq!(
                received.message().name_id(),
                None,
                "{initiator:?} {binding:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn outstanding_logout_from_a_decrypted_name_id_rejects_a_later_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties_with(
        sp_with(
            LogoutPolicy::recommended(),
            XmlEncryptionPolicy::encrypt_ids(),
        )?,
        idp_with(
            LogoutPolicy::recommended(),
            XmlEncryptionPolicy::encrypt_ids(),
        )?,
    )?;
    let started_sso = parties
        .sp
        .start_sso(&parties.idp_descriptor, StartSso::post())?;
    let authn_request = parties.idp.receive_sso(
        &parties.sp_descriptor,
        BrowserInput::<AuthnRequest>::post(started_sso.outbound.post_form()?.fields().to_vec()),
        validation(),
    )?;
    let sso_response = parties.idp.respond_sso(
        &parties.sp_descriptor,
        &authn_request,
        Subject::new(principal(), Vec::new()),
        RespondSso::post(),
    )?;

    let started_slo = parties.idp.start_slo(
        &parties.sp_descriptor,
        LogoutSubject::from_name_id(principal()),
        StartSlo::redirect().identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers),
    )?;
    let received = parties.sp.receive_slo(
        &parties.idp_descriptor,
        request_input(&started_slo.outbound, LogoutBinding::Redirect)?,
        validation(),
    )?;
    let logout = received.message();
    let outstanding = OutstandingLogout::try_new(
        logout
            .name_id()
            .ok_or("decrypted LogoutRequest has no NameID")?
            .clone(),
        logout.session_indexes().to_vec(),
        logout
            .not_on_or_after()
            .ok_or("session authority LogoutRequest has no NotOnOrAfter")?
            .clone(),
    )?;

    match parties.sp.finish_sso_with_outstanding_logout(
        &parties.idp_descriptor,
        &started_sso.pending,
        BrowserInput::<SsoResponse>::post(sso_response.post_form()?.fields().to_vec()),
        validation(),
        &outstanding,
    ) {
        Err(SamlError::AssertionMatchesOutstandingLogout) => Ok(()),
        other => Err(format!("unexpected {:?}", other.err()).into()),
    }
}

#[test]
fn a_replayed_encrypted_id_is_rejected_before_it_is_decrypted(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    // Any attempt to decrypt fails, because this decryption key does not load.
    let unloadable_key = idp_with_credentials(
        LogoutPolicy::recommended(),
        XmlEncryptionPolicy::default(),
        Credentials {
            decryption_key: Some(PrivateKeyPem::new("not a private key")),
            ..credentials()
        },
    )?;
    let options =
        StartSlo::post().identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
    let sent = start(&parties, Initiator::Sp, options)?;
    let mut cache = InMemoryReplayCache::with_clock(|| SystemTime::UNIX_EPOCH);
    let received = parties.idp.receive_slo(
        &parties.sp_descriptor,
        request_input(&sent.outbound, LogoutBinding::Post)?,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache))
            .with_replay_retention(Duration::from_secs(300)),
    )?;
    assert_eq!(received.message().name_id(), Some(&principal()));

    match unloadable_key.receive_slo(
        &parties.sp_descriptor,
        request_input(&sent.outbound, LogoutBinding::Post)?,
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache))
            .with_replay_retention(Duration::from_secs(300)),
    ) {
        Err(SamlError::ReplayDetected { key }) => {
            assert_eq!(
                key,
                format!("logout_request_id:{}", sent.outbound.id().as_str())
            );
            Ok(())
        }
        other => Err(format!("expected ReplayDetected, got {:?}", other.err()).into()),
    }
}

/// An `<EncryptedData>` that carries `plaintext` for the identity provider's
/// encryption certificate.
fn encrypted_data(algorithm: &str, plaintext: &str) -> Result<String, Box<dyn std::error::Error>> {
    let template = format!(
        r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="{algorithm}"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"#
    );
    let mut keys = KeysManager::new();
    keys.add_key(load_certificate(CERT)?);
    Ok(encrypt(
        &EncContext::new(keys),
        &template,
        plaintext.as_bytes(),
    )?)
}

fn principal_name_id() -> String {
    format!(
        r#"<saml:NameID xmlns:saml="{ASSERTION_NS}" Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{PRINCIPAL}</saml:NameID>"#
    )
}

/// The service provider's signed HTTP-POST `<LogoutRequest>`, with
/// `identifier` in place of its `<NameID>`.
fn signed_request_with_identifier(
    parties: &Parties,
    identifier: &str,
) -> Result<BrowserInput<LogoutRequest>, Box<dyn std::error::Error>> {
    let sent = start(parties, Initiator::Sp, StartSlo::post())?;
    let mut xml = request_xml(&sent.outbound)?;
    for (open, close) in [
        ("<ds:Signature", "</ds:Signature>"),
        ("<saml:NameID", "</saml:NameID>"),
    ] {
        let start = xml.find(open).ok_or(open)?;
        let end = start + xml[start..].find(close).ok_or(close)? + close.len();
        let replacement = if open == "<saml:NameID" {
            identifier
        } else {
            ""
        };
        xml.replace_range(start..end, replacement);
    }
    let signed = construct_saml_signature(
        &xml,
        true,
        &load_private_key(PRIVKEY, None)?,
        CERT,
        RSA_SHA256,
        &[],
        None,
    )?;
    Ok(BrowserInput::<LogoutRequest>::post(vec![FormField::new(
        "SAMLRequest",
        base64_encode(signed.as_bytes()),
    )]))
}

/// The `NameID` of the signed request that the identity provider of
/// `parties` receives with `identifier` in place of its `<NameID>`.
fn received_name_id(
    parties: &Parties,
    identifier: &str,
) -> Result<Option<NameId>, Box<dyn std::error::Error>> {
    let received = receive(
        parties,
        Initiator::Sp,
        signed_request_with_identifier(parties, identifier)?,
    )?;
    assert_eq!(
        received.message().session_indexes(),
        &[SessionIndex::try_new("_session")?]
    );
    Ok(received.message().name_id().cloned())
}

/// Core §6.2 and erratum E93: a signer chooses the ciphertext of its
/// `EncryptedID`, so what a configured key decrypts from it is answered like
/// an `EncryptedID` that no key decrypts.
#[test]
fn identity_provider_answers_an_encrypted_id_without_a_readable_name_id_like_one_that_does_not_decrypt(
) -> Result<(), Box<dyn std::error::Error>> {
    let default_work = parties()?;
    let two_work_units = parties_with(
        sp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
        idp_with(
            LogoutPolicy::recommended(),
            XmlEncryptionPolicy::default().with_max_decryption_work(2),
        )?,
    )?;
    let readable = encrypted_data(AES128_GCM, &principal_name_id())?;
    assert_eq!(
        received_name_id(
            &two_work_units,
            &format!("<saml:EncryptedID>{readable}</saml:EncryptedID>")
        )?,
        Some(principal())
    );
    for (parties, plaintext) in [
        (
            &default_work,
            format!(r#"<saml:Attribute xmlns:saml="{ASSERTION_NS}" Name="account"/>"#),
        ),
        (
            &default_work,
            format!(r#"<saml:BaseID xmlns:saml="{ASSERTION_NS}"/>"#),
        ),
        (
            &default_work,
            format!(
                r#"<example:NameID xmlns:example="urn:example:identifiers">{PRINCIPAL}</example:NameID>"#
            ),
        ),
        (
            &two_work_units,
            format!(
                r#"<saml:NameID xmlns:saml="{ASSERTION_NS}">{PRINCIPAL}<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:NameID>"#
            ),
        ),
    ] {
        let identifier = format!(
            "<saml:EncryptedID>{}</saml:EncryptedID>",
            encrypted_data(AES128_GCM, &plaintext)?
        );
        let name_id = received_name_id(parties, &identifier)
            .map_err(|error| format!("{plaintext}: {error}"))?;
        assert_eq!(name_id, None, "{plaintext}");
    }
    Ok(())
}

#[test]
fn identity_provider_that_refuses_cbc_answers_a_cbc_encrypted_id_without_a_name_id(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut refuse_cbc = XmlEncryptionPolicy::default();
    refuse_cbc.cbc_decryption = CbcDecryptionPolicy::Reject;
    let parties = parties_with(
        sp_with(LogoutPolicy::recommended(), XmlEncryptionPolicy::default())?,
        idp_with(LogoutPolicy::recommended(), refuse_cbc)?,
    )?;
    let identifier = |algorithm| -> Result<String, Box<dyn std::error::Error>> {
        Ok(format!(
            "<saml:EncryptedID>{}</saml:EncryptedID>",
            encrypted_data(algorithm, &principal_name_id())?
        ))
    };
    assert_eq!(received_name_id(&parties, &identifier(AES256_CBC)?)?, None);
    assert_eq!(
        received_name_id(&parties, &identifier(AES128_GCM)?)?,
        Some(principal())
    );
    Ok(())
}

/// XML Encryption 1.1 §6.1.1: flipping IV bit `0x80` turns the plaintext's
/// `<` into invalid UTF-8, which does not decrypt, and bit `0x01` turns it
/// into `=`, which is not well-formed XML.
#[test]
fn changed_cbc_ciphertext_is_answered_like_ciphertext_that_does_not_decrypt(
) -> Result<(), Box<dyn std::error::Error>> {
    let parties = parties()?;
    let encrypted = encrypted_data(AES256_CBC, &principal_name_id())?;
    let value = encrypted
        .rfind("<xenc:CipherValue>")
        .ok_or("missing CipherValue")?
        + "<xenc:CipherValue>".len();
    let end = value
        + encrypted[value..]
            .find("</xenc:CipherValue>")
            .ok_or("missing CipherValue end")?;
    let ciphertext = base64_decode(&encrypted[value..end])?;
    for (mask, expected) in [(0x00, Some(principal())), (0x80, None), (0x01, None)] {
        let mut changed = ciphertext.clone();
        changed[0] ^= mask;
        let identifier = format!(
            "<saml:EncryptedID>{}{}{}</saml:EncryptedID>",
            &encrypted[..value],
            base64_encode(&changed),
            &encrypted[end..]
        );
        let name_id = received_name_id(&parties, &identifier)
            .map_err(|error| format!("mask {mask:#04x}: {error}"))?;
        assert_eq!(name_id, expected, "mask {mask:#04x}");
    }
    Ok(())
}

/// bergshamra splices the plaintext into the text of the encrypted element,
/// so a processing instruction beside `EncryptedData` must not complete a
/// plaintext that opens a comment.
#[test]
fn a_processing_instruction_does_not_complete_a_decrypted_plaintext(
) -> Result<(), Box<dyn std::error::Error>> {
    let identifier = format!(
        "<saml:EncryptedID>{}<?x --><saml:NameID>{PRINCIPAL}</saml:NameID><?y ?></saml:EncryptedID>",
        encrypted_data(AES128_GCM, "<!--")?
    );
    assert_eq!(received_name_id(&parties()?, &identifier)?, None);
    Ok(())
}
