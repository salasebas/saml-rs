#![cfg(not(crypto))]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::binding::{deflate_raw_decode, MAX_DEFLATE_RAW_DECODE_BYTES};
use saml_rs::constants::{Binding, ParserType};
use saml_rs::entity::{EntitySetting, User};
use saml_rs::flow::{FlowOptions, HttpRequest, SignatureCheck};
use saml_rs::idp;
use saml_rs::idp::LoginResponseOptions;
use saml_rs::metadata::{Endpoint, IdpMetadata, IdpMetadataInput, SpMetadataInput};
use saml_rs::sp;
use saml_rs::sp::LoginRequestOptions;
use saml_rs::tests::engine::{create_logout_request, create_logout_response, LogoutUser};
use saml_rs::tests::engine::{flow, test_flow_options};
use saml_rs::tests::engine::{IdpMessages, SpMessages};
use saml_rs::tests::policies_without_crypto::sp_validation_without_crypto;
use saml_rs::xml::{extract, ExtractorField};
use saml_rs::{
    AcsEndpoint, AssertionEncryptionPolicy, AssertionSignaturePolicy, AuthnRequest,
    AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId,
    FormField, IdentityProvider, IdpConfig, IdpDescriptor, Inbound, LogoutSubject,
    MessageAuthentication, MessageConfidentiality, MessageIntegrity, MetadataTrustPolicy, NameId,
    PartyAuthentication, PrivateKeyPem, RelayState, ReplayPolicy, ResponseSignaturePolicy,
    SamlError, SamlValidationContext, ServiceProvider, SloEndpoint, SoapChannel, SoapResponse,
    SpConfig, SpDescriptor, SsoEndpoint, StartSlo, StartSso, X509Credential, XmlPolicy,
};
use std::time::SystemTime;

fn idp_config(want_authn_requests_signed: bool) -> IdpMetadataInput {
    IdpMetadataInput {
        entity_id: "https://idp.example.com/metadata".into(),
        want_authn_requests_signed,
        single_sign_on_services: vec![
            Endpoint::new(Binding::Post, "https://idp.example.com/sso"),
            Endpoint::new(Binding::Redirect, "https://idp.example.com/sso"),
        ],
        single_logout_services: vec![Endpoint::new(Binding::Post, "https://idp.example.com/slo")],
        ..IdpMetadataInput::default()
    }
}

fn sp_config(authn_requests_signed: bool) -> SpMetadataInput {
    SpMetadataInput {
        entity_id: "https://sp.example.com/metadata".into(),
        authn_requests_signed,
        assertion_consumer_services: vec![Endpoint::new(
            Binding::Post,
            "https://sp.example.com/acs",
        )],
        single_logout_services: vec![Endpoint::new(Binding::Post, "https://sp.example.com/slo")],
        ..SpMetadataInput::default()
    }
}

fn idp(want_authn_requests_signed: bool) -> Result<idp::Engine, SamlError> {
    idp::Engine::from_config(
        &idp_config(want_authn_requests_signed),
        EntitySetting::default(),
    )
}

fn sp(authn_requests_signed: bool) -> Result<sp::Engine, SamlError> {
    sp::Engine::from_config(&sp_config(authn_requests_signed), EntitySetting::default())
}

fn assert_unsupported(result: &Result<impl Sized, SamlError>) {
    assert!(matches!(result, Err(SamlError::Unsupported(_))));
}

fn sp_config_builder() -> Result<saml_rs::SpConfigBuilder, SamlError> {
    Ok(SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .validation(sp_validation_without_crypto()))
}

fn idp_config_builder() -> Result<saml_rs::IdpConfigBuilder, SamlError> {
    Ok(IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::redirect("https://idp.example.com/sso")?,
    ))
}

fn typed_sp_config() -> Result<SpConfig, SamlError> {
    SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .slo_endpoint(SloEndpoint::post("https://sp.example.com/slo")?)
    .validation(sp_validation_without_crypto())
    .build()
}

fn typed_idp_config() -> Result<IdpConfig, SamlError> {
    IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::post("https://idp.example.com/sso")?,
    )
    .sso_endpoint(SsoEndpoint::simple_sign("https://idp.example.com/sso")?)
    .slo_endpoint(SloEndpoint::post("https://idp.example.com/slo")?)
    .slo_endpoint(SloEndpoint::soap("https://idp.example.com/slo/soap")?)
    .build()
}

fn typed_protocol_facades() -> Result<
    (
        saml_rs::ServiceProvider,
        saml_rs::IdentityProvider,
        SpDescriptor,
        IdpDescriptor,
    ),
    SamlError,
> {
    let sp = ServiceProvider::new(typed_sp_config()?);
    let idp = IdentityProvider::new(typed_idp_config()?);
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((sp, idp, sp_descriptor, idp_descriptor))
}

fn typed_validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

#[test]
fn unsigned_metadata_parsing_and_xml_extraction_still_work(
) -> Result<(), Box<dyn std::error::Error>> {
    let metadata_xml = idp(false)?.metadata_xml().to_string();
    let metadata = IdpMetadata::from_xml(&metadata_xml)?;
    assert_eq!(
        metadata.as_metadata().entity_id(),
        Some("https://idp.example.com/metadata")
    );

    let extracted = extract(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject><saml:NameID>user@example.com</saml:NameID></saml:Subject></saml:Assertion>"#,
        &[ExtractorField::new(
            "nameID",
            &["Assertion", "Subject", "NameID"],
        )],
    )?;
    assert_eq!(extracted.get_str("nameID"), Some("user@example.com"));
    Ok(())
}

#[test]
fn typed_metadata_descriptors_parse_unsigned_metadata_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let idp_metadata_xml = idp(false)?.metadata_xml().to_string();
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        &idp_metadata_xml,
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(
        idp_descriptor.entity_id().as_str(),
        "https://idp.example.com/metadata"
    );

    let sp_metadata_xml = sp(false)?.metadata_xml().to_string();
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        &sp_metadata_xml,
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(
        sp_descriptor.entity_id().as_str(),
        "https://sp.example.com/metadata"
    );
    Ok(())
}

#[test]
fn typed_metadata_require_signature_is_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let idp_metadata_xml = idp(false)?.metadata_xml().to_string();
    let cert = CertificatePem::new("placeholder");

    assert_unsupported(&IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        &idp_metadata_xml,
        MetadataTrustPolicy::RequireSignature {
            trusted_certificates: std::slice::from_ref(&cert),
        },
    ));
    Ok(())
}

#[test]
fn typed_config_builders_construct_protocol_only_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp_config = SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .validation(sp_validation_without_crypto())
    .build()?;
    let idp_config = IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::redirect("https://idp.example.com/sso")?,
    )
    .build()?;

    assert_eq!(
        sp_config.entity_id().as_str(),
        "https://sp.example.com/metadata"
    );
    assert_eq!(
        idp_config.entity_id().as_str(),
        "https://idp.example.com/metadata"
    );
    assert_eq!(sp_config.validation(), &sp_validation_without_crypto());
    assert_eq!(
        idp_config.validation(),
        &saml_rs::IdpValidationPolicy::default()
    );
    Ok(())
}

#[test]
fn typed_facade_creates_and_receives_unsigned_protocol_sso_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = typed_protocol_facades()?;
    let bindings = [
        (
            StartSso::post(),
            Inbound::<AuthnRequest>::post as fn(_) -> _,
        ),
        (StartSso::simple_sign(), Inbound::simple_sign),
    ];
    for (start, inbound) in bindings {
        let relay_state = RelayState::try_new("protocol-only")?;
        let started = sp.start_sso(&idp_descriptor, start.relay_state(relay_state))?;

        let form = started.outbound.post_form()?;
        assert_eq!(form.action().as_str(), "https://idp.example.com/sso");
        let names: Vec<&str> = form.fields().iter().map(FormField::name).collect();
        assert_eq!(names, ["SAMLRequest", "RelayState"]);
        let received = idp.receive_sso(
            &sp_descriptor,
            inbound(form.fields().to_vec()),
            typed_validation(),
        )?;

        assert_eq!(
            received.message().issuer().as_str(),
            "https://sp.example.com/metadata"
        );
        assert_eq!(received.message().id(), started.pending.request_id());
        assert_eq!(
            received.authentication(),
            MessageAuthentication::Unauthenticated
        );
    }
    Ok(())
}

#[test]
fn default_sp_requires_crypto_and_default_idp_builds_without_it(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_unsupported(
        &SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .build(),
    );
    IdpConfig::builder(
        EntityId::try_new("https://idp.example.com/metadata")?,
        SsoEndpoint::redirect("https://idp.example.com/sso")?,
    )
    .build()?;
    Ok(())
}

#[test]
fn sp_required_assertion_signatures_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut validation = sp_validation_without_crypto();
    validation.assertion_signatures = AssertionSignaturePolicy::RequireSigned;

    assert_unsupported(&sp_config_builder()?.validation(validation).build());
    Ok(())
}

#[test]
fn sp_required_response_signatures_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut validation = sp_validation_without_crypto();
    validation.response_signatures = ResponseSignaturePolicy::RequireSigned;

    assert_unsupported(&sp_config_builder()?.validation(validation).build());
    Ok(())
}

#[test]
fn sp_signed_authn_requests_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut validation = sp_validation_without_crypto();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;

    assert_unsupported(&sp_config_builder()?.validation(validation).build());
    Ok(())
}

#[test]
fn default_sp_with_a_signing_credential_sends_an_unsigned_request_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        sp_config_builder()?
            .credentials(
                Credentials::default().with_signing_credential(X509Credential::new(
                    CertificatePem::new(include_str!(
                        "../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer"
                    )),
                    PrivateKeyPem::new(include_str!(
                        "../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem"
                    )),
                )),
            )
            .build()?,
    );
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://idp.example.com/metadata")?,
        idp(true)?.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;

    let redirect = sp.start_sso(&idp_descriptor, StartSso::redirect())?;
    assert!(url::Url::parse(redirect.outbound.redirect_url()?)?
        .query_pairs()
        .all(|(name, _)| name != "Signature" && name != "SigAlg"));
    Ok(())
}

#[test]
fn sp_encrypted_assertions_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut xml = XmlPolicy::default();
    xml.encryption.assertions = AssertionEncryptionPolicy::EncryptAssertions;

    assert_unsupported(&sp_config_builder()?.xml(xml).build());
    Ok(())
}

#[test]
fn idp_required_authn_request_signatures_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let validation = saml_rs::IdpValidationPolicy {
        authn_request_signatures: AuthnRequestValidationPolicy::RequireSigned,
        ..Default::default()
    };

    assert_unsupported(&idp_config_builder()?.validation(validation).build());
    Ok(())
}

#[test]
fn requested_encrypted_id_keeps_its_policy_error_without_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{NameIdFormat, RespondSso, SsoAssertion};

    let (_, idp, peer, issuer) = typed_protocol_facades()?;
    let sp = ServiceProvider::new(
        sp_config_builder()?
            .name_id_format(NameIdFormat::Custom(
                "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted".into(),
            ))
            .build()?,
    );
    let started = sp.start_sso(&issuer, StartSso::post())?;
    let received = idp.receive_sso(
        &peer,
        Inbound::post(started.outbound.post_form()?.fields().to_vec()),
        typed_validation(),
    )?;
    let response = idp.respond_sso(
        &peer,
        &received,
        SsoAssertion::new(NameId::new("alice"), SystemTime::now()),
        RespondSso::post(),
    );
    assert!(
        matches!(response, Err(SamlError::NameIdPolicyRequiresEncryptedId)),
        "{response:?}"
    );
    Ok(())
}

#[test]
fn idp_encrypted_assertions_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut xml = XmlPolicy::default();
    xml.encryption.assertions = AssertionEncryptionPolicy::EncryptAssertions;

    assert_unsupported(&idp_config_builder()?.xml(xml).build());
    Ok(())
}

#[test]
fn typed_facade_crypto_required_paths_return_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp, sp_descriptor, idp_descriptor) = typed_protocol_facades()?;

    assert_unsupported(
        &sp.start_slo(
            &idp_descriptor,
            &LogoutSubject::new(NameId::new("alice@example.com"))
                .with_session_index(saml_rs::SessionIndex::try_new("_session")?),
            StartSlo::post(),
        ),
    );
    let request_from = |sender: &str, recipient: &str| {
        let xml = format!(
            r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_logout" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" Destination="{recipient}"><saml:Issuer>{sender}</saml:Issuer><saml:NameID>alice@example.com</saml:NameID><samlp:SessionIndex>_session</samlp:SessionIndex></samlp:LogoutRequest>"#
        );
        Inbound::post(vec![saml_rs::FormField::new(
            "SAMLRequest",
            STANDARD.encode(xml),
        )])
    };
    assert_unsupported(&sp.receive_slo(
        &idp_descriptor,
        request_from(
            idp_descriptor.entity_id().as_str(),
            "https://sp.example.com/slo",
        ),
        typed_validation(),
    ));
    assert_unsupported(&idp.receive_slo(
        &sp_descriptor,
        request_from(
            sp_descriptor.entity_id().as_str(),
            "https://idp.example.com/slo",
        ),
        typed_validation(),
    ));
    Ok(())
}

/// Profiles §4.4.4.1 authenticates a SOAP `LogoutRequest` by its signature or
/// by the channel. Only verifying a present signature needs a crypto provider.
#[test]
fn soap_logout_request_without_a_crypto_provider_needs_a_signature_or_an_attested_channel(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .slo_endpoint(SloEndpoint::soap("https://sp.example.com/slo")?)
        .validation(sp_validation_without_crypto())
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.com/metadata")?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .slo_endpoint(SloEndpoint::soap("https://idp.example.com/slo")?)
        .build()?,
    );
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example.com/metadata")?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let unsigned = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_logout" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer><saml:NameID>alice@example.com</saml:NameID></samlp:LogoutRequest>"#;
    let signed = unsigned.replacen(
        "</saml:Issuer>",
        r#"</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#,
        1,
    );
    let receive = |xml: &str, channel: SoapChannel| {
        SoapResponse::try_new(xml).and_then(|message| {
            idp.receive_slo(
                &sp_descriptor,
                Inbound::soap(message.envelope(), channel),
                typed_validation(),
            )
        })
    };

    assert!(matches!(
        receive(unsigned, SoapChannel::unattested()),
        Err(SamlError::SignatureMissing)
    ));
    for channel in [
        SoapChannel::unattested(),
        SoapChannel::mutually_authenticated_confidential(),
    ] {
        assert_unsupported(&receive(&signed, channel));
    }
    let received = receive(unsigned, SoapChannel::mutually_authenticated_confidential())?;
    assert_eq!(received.message().id().as_str(), "_logout");
    Ok(())
}

#[test]
fn a_signed_soap_logout_request_on_an_attested_channel_returns_unsupported_without_default_crypto(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_, idp, sp_descriptor, _) = typed_protocol_facades()?;
    let envelope = format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_logout" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" Destination="https://idp.example.com/slo/soap"><saml:Issuer>{}</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/><saml:NameID>alice@example.com</saml:NameID><samlp:SessionIndex>_session</samlp:SessionIndex></samlp:LogoutRequest></soap:Body></soap:Envelope>"#,
        sp_descriptor.entity_id().as_str()
    );
    let channel = SoapChannel::new(
        PartyAuthentication::Mutual,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    );
    assert_unsupported(&idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(envelope, channel),
        typed_validation(),
    ));
    Ok(())
}

#[test]
fn unsigned_login_request_creation_still_works() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = sp(false)?.create_login_request(
        &idp(false)?,
        Binding::Post,
        &LoginRequestOptions::default(),
    )?;
    let xml = String::from_utf8(STANDARD.decode(&ctx.context)?)?;
    assert!(xml.contains("<samlp:AuthnRequest"));
    assert!(ctx.signature.is_none());
    Ok(())
}

#[test]
fn unsigned_login_request_redirect_decoding_still_works() -> Result<(), Box<dyn std::error::Error>>
{
    let ctx = sp(false)?.create_login_request(
        &idp(false)?,
        Binding::Redirect,
        &LoginRequestOptions::default(),
    )?;
    let url = url::Url::parse(&ctx.context)?;
    let (_, encoded) = url
        .query_pairs()
        .find(|(key, _)| key == "SAMLRequest")
        .ok_or("missing SAMLRequest")?;
    let xml = String::from_utf8(deflate_raw_decode(
        &STANDARD.decode(encoded.as_ref())?,
        MAX_DEFLATE_RAW_DECODE_BYTES,
    )?)?;
    assert!(xml.contains("AssertionConsumerServiceURL=\"https://sp.example.com/acs\""));
    Ok(())
}

#[test]
fn signing_login_request_returns_unsupported() -> Result<(), Box<dyn std::error::Error>> {
    assert_unsupported(&sp(true)?.create_login_request(
        &idp(true)?,
        Binding::Post,
        &LoginRequestOptions::default(),
    ));
    Ok(())
}

#[test]
fn signed_login_response_creation_returns_unsupported() -> Result<(), Box<dyn std::error::Error>> {
    assert_unsupported(&idp(false)?.create_login_response(
        &sp(false)?,
        Binding::Post,
        &User::new("user@example.com"),
        &LoginResponseOptions::default(),
    ));
    Ok(())
}

#[test]
fn encrypted_assertion_parse_path_returns_unsupported() -> Result<(), Box<dyn std::error::Error>> {
    let request = HttpRequest::post(vec![(
        "SAMLResponse".into(),
        STANDARD.encode(
            br#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_encrypted_response" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.com/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>"#,
        ),
    )]);
    let idp = EntityId::try_new("https://idp.example.com/metadata")?;
    let options = FlowOptions {
        signature_check: SignatureCheck::Require,
        decryption_keys: &["private key is unavailable without crypto feature".into()],
        ..test_flow_options(Binding::Post, ParserType::SamlResponse, &idp)
    };

    assert_unsupported(&flow(&options, &request));
    Ok(())
}

#[test]
fn signed_logout_request_returns_unsupported() -> Result<(), Box<dyn std::error::Error>> {
    assert_unsupported(&create_logout_request(
        &EntitySetting::default(),
        sp(false)?.metadata.as_metadata(),
        idp(false)?.metadata.as_metadata(),
        Binding::Post,
        &LogoutUser::new("user@example.com"),
        None,
        true,
    ));
    Ok(())
}

#[test]
fn signed_logout_response_returns_unsupported() -> Result<(), Box<dyn std::error::Error>> {
    assert_unsupported(&create_logout_response(
        &EntitySetting::default(),
        idp(false)?.metadata.as_metadata(),
        sp(false)?.metadata.as_metadata(),
        Binding::Post,
        Some("_logout_request"),
        None,
        true,
    ));
    Ok(())
}
