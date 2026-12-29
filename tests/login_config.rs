#[cfg(crypto)]
mod common;

use saml_rs::{IdentityProvider, SamlError, ServiceProvider};

const SP: &str = "https://sp.example.com/metadata";
const IDP: &str = "https://idp.example.com/metadata";

#[test]
fn service_provider_requires_an_assertion_consumer() {
    assert!(matches!(
        ServiceProvider::builder(SP).build(),
        Err(SamlError::Invalid(message)) if message == "missing assertion consumer URL"
    ));
}

#[cfg(not(crypto))]
#[test]
fn service_provider_requires_crypto_for_its_default_response_policy() {
    assert!(matches!(
        ServiceProvider::builder(SP).acs_post("https://sp.example.com/acs").build(),
        Err(SamlError::Unsupported(message)) if message.contains("crypto provider")
    ));
}

#[test]
fn identity_provider_requires_a_single_sign_on_endpoint() {
    assert!(matches!(
        IdentityProvider::builder(IDP).build(),
        Err(SamlError::Invalid(message)) if message == "missing single sign-on URL"
    ));
}

#[test]
fn identity_provider_keeps_the_first_post_endpoint_without_credentials(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::Binding;
    use saml_rs::metadata::IdpMetadata;

    let first = "https://idp.example.com/sso";
    let idp = IdentityProvider::builder(IDP)
        .sso_post(first)
        .sso_post("https://idp.example.com/other")
        .build()?;
    let metadata = IdpMetadata::from_xml(idp.metadata_xml())?;
    assert_eq!(
        metadata.single_sign_on_location(Binding::Post).as_deref(),
        Some(first)
    );
    Ok(())
}

#[cfg(crypto)]
#[test]
fn identity_provider_publishes_both_bindings_logout_and_signing_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::{Binding, CertUse};
    use saml_rs::metadata::IdpMetadata;
    use saml_rs::SloEndpoint;

    let post = "https://idp.example.com/post";
    let redirect = "https://idp.example.com/redirect";
    let slo = "https://idp.example.com/logout";
    let post_logout = "https://idp.example.com/logout/post";
    let config = IdentityProvider::builder(IDP)
        .sso_redirect(redirect)
        .sso_post(post)
        .slo_redirect(slo)
        .credentials(common::signing_credentials())
        .into_config_builder()?
        .slo_endpoint(SloEndpoint::post(post_logout)?)
        .build()?;
    let idp = IdentityProvider::new(config);
    let metadata = IdpMetadata::from_xml(idp.metadata_xml())?;
    assert_eq!(
        metadata
            .single_sign_on_location(Binding::Redirect)
            .as_deref(),
        Some(redirect)
    );
    assert_eq!(
        metadata.single_sign_on_location(Binding::Post).as_deref(),
        Some(post)
    );
    let role = metadata.as_metadata();
    assert_eq!(
        role.single_logout_location(Binding::Post).as_deref(),
        Some(post_logout)
    );
    assert_eq!(
        role.single_logout_location(Binding::Redirect).as_deref(),
        Some(slo)
    );
    assert_eq!(role.x509_certificates(CertUse::Signing).len(), 1);
    Ok(())
}

#[cfg(crypto)]
#[test]
fn signed_sp_import_rejects_unsigned_metadata() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{CertificatePem, SpDescriptor};

    let cert = CertificatePem::new(include_str!("fixtures/key/sp/cert.unencrypted.pkcs8.cer"));
    let sp = ServiceProvider::builder(SP)
        .acs_post("https://sp.example.com/acs")
        .build()?;
    assert!(matches!(
        SpDescriptor::from_signed_metadata(SP, sp.metadata_xml(), &[cert]),
        Err(SamlError::SignatureMissing)
    ));
    Ok(())
}

#[cfg(crypto)]
#[test]
fn service_provider_publishes_post_acs_redirect_logout_and_signing_certificate(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::constants::{Binding, CertUse};
    use saml_rs::metadata::SpMetadata;
    use saml_rs::SloEndpoint;

    let acs = "https://sp.example.com/acs";
    let slo = "https://sp.example.com/logout";
    let post_logout = "https://sp.example.com/logout/post";
    let config = ServiceProvider::builder(SP)
        .acs_post(acs)
        .slo_redirect(slo)
        .credentials(common::signing_credentials())
        .into_config_builder()?
        .slo_endpoint(SloEndpoint::post(post_logout)?)
        .build()?;
    let sp = ServiceProvider::new(config);
    let metadata = SpMetadata::from_xml(sp.metadata_xml())?;
    assert_eq!(
        metadata
            .assertion_consumer_location(Binding::Post)
            .as_deref(),
        Some(acs)
    );
    let role = metadata.as_metadata();
    assert_eq!(
        role.single_logout_location(Binding::Post).as_deref(),
        Some(post_logout)
    );
    assert_eq!(
        role.single_logout_location(Binding::Redirect).as_deref(),
        Some(slo)
    );
    assert_eq!(role.x509_certificates(CertUse::Signing).len(), 1);
    Ok(())
}

#[cfg(crypto)]
#[test]
fn publisher_signature_authenticates_both_roles_endpoints() -> Result<(), Box<dyn std::error::Error>>
{
    use saml_rs::{
        CertificatePem, EndpointUrl, IdpDescriptor, PrivateKeyPem, SpDescriptor, SsoRequestBinding,
        SsoResponseBinding, X509Credential,
    };

    let pins = [CertificatePem::new(include_str!(
        "fixtures/key/idp/cert.cer"
    ))];
    let publisher = X509Credential::new(
        pins[0].clone(),
        PrivateKeyPem::new(include_str!(
            "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let acs = "https://sp.example.com/acs";
    let sso = "https://idp.example.com/sso";
    let sp = ServiceProvider::builder(SP)
        .acs_post(acs)
        .credentials(common::signing_credentials())
        .build()?;
    let idp = IdentityProvider::builder(IDP).sso_post(sso).build()?;
    let sp_xml = sp.signed_metadata_xml(&publisher)?;
    let idp_xml = idp.signed_metadata_xml(&publisher)?;
    let peer = SpDescriptor::from_signed_metadata(SP, &sp_xml, &pins)?;
    assert_eq!(
        peer.assertion_consumer_location(SsoResponseBinding::Post)?,
        Some(EndpointUrl::try_new(acs)?)
    );
    let peer = IdpDescriptor::from_signed_metadata(IDP, &idp_xml, &pins)?;
    assert_eq!(
        peer.single_sign_on_location(SsoRequestBinding::Post)?,
        Some(EndpointUrl::try_new(sso)?)
    );
    assert!(matches!(
        IdpDescriptor::from_signed_metadata(
            IDP,
            &idp_xml.replace(sso, "https://other.example.com/sso"),
            &pins
        ),
        Err(SamlError::SignatureVerification { .. })
    ));
    assert!(matches!(
        SpDescriptor::from_signed_metadata(SP, sp.metadata_xml(), &pins),
        Err(SamlError::SignatureMissing)
    ));
    Ok(())
}

#[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-legacy-algorithms"))]
#[test]
fn metadata_signing_rejects_short_rsa_keys_even_with_legacy_algorithms(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{CertificatePem, PrivateKeyPem, X509Credential};
    let publisher = X509Credential::new(
        CertificatePem::new(include_str!("fixtures/key/rsa1024/cert.pem")),
        PrivateKeyPem::new(include_str!("fixtures/key/rsa1024/privkey.pkcs8.pem")),
    );
    let idp = IdentityProvider::builder(IDP)
        .sso_post("https://idp.example.com/sso")
        .build()?;
    assert!(matches!(idp.signed_metadata_xml(&publisher),
        Err(SamlError::Crypto { message, .. }) if message.contains("1024-bit RSA key")));
    Ok(())
}

#[cfg(crypto)]
#[test]
fn provider_defaults_match_the_typed_builders() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{AcsEndpoint, EntityId, IdpConfig, SpConfig, SsoEndpoint};

    let acs = "https://sp.example.com/acs";
    let sp = ServiceProvider::builder(SP).acs_post(acs).build_config()?;
    let typed = SpConfig::builder(EntityId::try_new(SP)?, AcsEndpoint::post(acs)?).build()?;
    assert_eq!(sp.validation(), typed.validation());
    assert_eq!(sp.xml(), typed.xml());
    assert_eq!(
        ServiceProvider::new(sp).metadata_xml(),
        ServiceProvider::new(typed).metadata_xml()
    );

    let sso = "https://idp.example.com/login";
    let idp = IdentityProvider::builder(IDP)
        .sso_redirect(sso)
        .build_config()?;
    let typed = IdpConfig::builder(EntityId::try_new(IDP)?, SsoEndpoint::redirect(sso)?).build()?;
    assert_eq!(idp.validation(), typed.validation());
    assert_eq!(idp.xml(), typed.xml());
    assert_eq!(idp.issuance_lifetime(), typed.issuance_lifetime());
    let idp = IdentityProvider::new(idp);
    assert!(idp.authn_context_strengths().is_none());
    assert_eq!(
        idp.metadata_xml(),
        IdentityProvider::new(typed).metadata_xml()
    );
    Ok(())
}

#[cfg(crypto)]
#[test]
fn sp_preserves_endpoint_order_and_signing_requirements() -> Result<(), Box<dyn std::error::Error>>
{
    use saml_rs::metadata::{AttributeConsumingService, RequestedAttribute};
    use saml_rs::{
        AcsEndpoint, Attribute, AuthnRequestSigningPolicy, EndpointUrl, EntityId, LocalizedValue,
        SloEndpoint, SpConfig, SpValidationPolicy, XmlPolicy,
    };

    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    let mut xml = XmlPolicy::default();
    xml.redirect_inflate_max_bytes = 4096;
    let acs = AcsEndpoint::artifact("https://sp.example.com/artifact")?
        .with_index(7)
        .with_default();
    let post = "https://sp.example.com/acs";
    let logout = SloEndpoint::post("https://sp.example.com/logout")?
        .with_response_location("https://sp.example.com/reply")?;
    let redirect = "https://sp.example.com/redirect";
    let start = EndpointUrl::try_new("https://sp.example.com/start")?;
    let manage = EndpointUrl::try_new("https://sp.example.com/manage")?;
    let reply = EndpointUrl::try_new("https://sp.example.com/manage/reply")?;
    let other = EndpointUrl::try_new("https://sp.example.com/other")?;
    let service = AttributeConsumingService::new(
        7,
        LocalizedValue::new("en", "Library"),
        RequestedAttribute::new(Attribute::new("mail", [])),
    );
    let builder = ServiceProvider::builder(SP)
        .validation(validation.clone())
        .xml(xml)
        .acs_post("replaced")
        .acs_endpoint(acs.clone())
        .acs_post(post)
        .slo_redirect("replaced")
        .slo_endpoint(logout.clone())
        .slo_redirect(redirect)
        .request_initiator(start.clone())
        .manage_name_id_redirect_service(other.clone())
        .manage_name_id_redirect_service_with_response_location(manage.clone(), reply.clone())
        .attribute_consuming_service(service.clone());
    assert!(
        matches!(builder.clone().build(), Err(SamlError::MissingKey(key)) if key == "signing_credential")
    );
    let config = builder
        .into_config_builder()?
        .credentials(common::signing_credentials())
        .build()?;
    let typed = SpConfig::builder(EntityId::try_new(SP)?, acs)
        .acs_endpoint(AcsEndpoint::post(post)?)
        .slo_endpoints([logout, SloEndpoint::redirect(redirect)?])
        .request_initiator(start)
        .manage_name_id_redirect_service(other)
        .manage_name_id_redirect_service_with_response_location(manage, reply)
        .attribute_consuming_service(service)
        .credentials(common::signing_credentials())
        .validation(validation)
        .xml(xml)
        .build()?;
    assert_eq!(config.xml(), typed.xml());
    assert_eq!(
        ServiceProvider::new(config).metadata_xml(),
        ServiceProvider::new(typed).metadata_xml()
    );
    Ok(())
}

#[cfg(crypto)]
#[test]
fn idp_keeps_typed_and_short_login_endpoints_in_call_order(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{
        ArtifactResolutionService, AuthnRequestValidationPolicy, EndpointUrl, EntityId, IdpConfig,
        IdpValidationPolicy, ManageNameIdService, SsoEndpoint, XmlPolicy,
    };

    let mut validation = IdpValidationPolicy::default();
    validation.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let mut xml = XmlPolicy::default();
    xml.redirect_inflate_max_bytes = 8192;
    let first = SsoEndpoint::simple_sign("https://idp.example.com/simple")?;
    let post = "https://idp.example.com/post";
    let last = SsoEndpoint::post("https://idp.example.com/other")?;
    let resolution =
        ArtifactResolutionService::new(4, EndpointUrl::try_new("https://idp.example.com/resolve")?);
    let manage = ManageNameIdService::soap(EndpointUrl::try_new("https://idp.example.com/manage")?);
    let simple = "https://idp.example.com/second-simple";
    let builder = IdentityProvider::builder(IDP)
        .sso_endpoint(first.clone())
        .sso_post(post)
        .sso_simple_sign(simple)
        .sso_endpoint(last.clone())
        .validation(validation.clone())
        .xml(xml)
        .artifact_resolution_service(resolution.clone())
        .manage_name_id_service(manage.clone());
    let config = builder.clone().build_config()?;
    let typed = IdpConfig::builder(EntityId::try_new(IDP)?, first)
        .sso_endpoints([
            SsoEndpoint::post(post)?,
            SsoEndpoint::simple_sign(simple)?,
            last,
        ])
        .validation(validation)
        .xml(xml)
        .artifact_resolution_service(resolution)
        .manage_name_id_service(manage)
        .build()?;
    assert_eq!(config.xml(), typed.xml());
    let expected = IdentityProvider::new(typed);
    assert_eq!(
        IdentityProvider::new(config).metadata_xml(),
        expected.metadata_xml()
    );
    assert_eq!(builder.build()?.metadata_xml(), expected.metadata_xml());
    Ok(())
}

#[test]
fn typed_endpoints_do_not_hide_invalid_urls() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{AcsEndpoint, SsoEndpoint};

    let sp = ServiceProvider::builder(SP)
        .acs_endpoint(AcsEndpoint::artifact("https://sp.example.com/artifact")?)
        .acs_post("ftp://example.com")
        .build();
    let idp = IdentityProvider::builder(IDP)
        .sso_endpoint(SsoEndpoint::post("https://idp.example.com/login")?)
        .sso_redirect("ftp://example.com")
        .build();
    let simple = IdentityProvider::builder(IDP)
        .sso_post("https://idp.example.com/login")
        .sso_simple_sign("ftp://example.com");
    assert!(matches!(
        simple.clone().build_config(),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(simple.build(), Err(SamlError::Invalid(_))));
    assert!(matches!(sp, Err(SamlError::Invalid(message)) if message.contains("HTTP(S)")));
    assert!(matches!(idp, Err(SamlError::Invalid(message)) if message.contains("HTTP(S)")));
    Ok(())
}

#[test]
fn build_config_rejects_duplicate_endpoint_indexes() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{AcsEndpoint, ArtifactResolutionService, EndpointUrl, SsoEndpoint};

    let sp = ServiceProvider::builder(SP)
        .acs_endpoint(AcsEndpoint::post("https://sp.example.com/acs")?.with_index(3))
        .acs_endpoint(AcsEndpoint::artifact("https://sp.example.com/artifact")?.with_index(3))
        .build_config();
    assert!(matches!(sp,
        Err(SamlError::Invalid(message)) if message == "duplicate AssertionConsumerService index 3"));

    let first = EndpointUrl::try_new("https://idp.example.com/resolve")?;
    let other = EndpointUrl::try_new("https://idp.example.com/other")?;
    let idp = IdentityProvider::builder(IDP)
        .sso_endpoint(SsoEndpoint::post("https://idp.example.com/login")?)
        .artifact_resolution_service(ArtifactResolutionService::new(4, first))
        .artifact_resolution_service(ArtifactResolutionService::new(4, other))
        .build_config();
    assert!(matches!(idp,
        Err(SamlError::Invalid(message)) if message == "duplicate ArtifactResolutionService index 4"));
    Ok(())
}

#[cfg(crypto)]
#[test]
fn requiring_signed_requests_preserves_the_xml_profile_in_either_order(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{AuthnRequestValidationPolicy, IdpValidationPolicy, XmlSignatureProfile};

    let mut custom = IdpValidationPolicy::default();
    custom.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
    let mut strict = IdpValidationPolicy::default().require_signed_authn_requests();
    strict.xml_signatures = XmlSignatureProfile::StrictRsaSha2;

    for policy in [custom.require_signed_authn_requests(), strict] {
        let config = IdentityProvider::builder(IDP)
            .sso_post("https://idp.example.com/login")
            .validation(policy)
            .build_config()?;
        assert_eq!(
            config.validation().xml_signatures,
            XmlSignatureProfile::StrictRsaSha2
        );
        assert_eq!(
            config.validation().authn_request_signatures,
            AuthnRequestValidationPolicy::RequireSigned
        );
    }
    Ok(())
}

#[cfg(crypto)]
#[test]
fn redirect_rejects_trailing_whitespace_before_adding_the_saml_query() -> Result<(), SamlError> {
    use saml_rs::{EntityId, IdpDescriptor, MetadataTrustPolicy, StartSso};

    let sp = ServiceProvider::builder(SP)
        .acs_post("https://sp.example.com/acs")
        .build()?;
    let endpoint = "https://idp.example.com/sso";
    let idp = IdentityProvider::builder(IDP)
        .sso_redirect(endpoint)
        .build()?;
    let peer = |suffix: &str| {
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP)?,
            &idp.metadata_xml()
                .replace(endpoint, &format!("{endpoint}{suffix}")),
            MetadataTrustPolicy::Unverified,
        )
    };

    let encoded = sp.start_sso(&peer("%C2%A0")?, StartSso::redirect())?;
    assert!(encoded
        .outbound
        .redirect_url()?
        .starts_with("https://idp.example.com/sso%C2%A0?SAMLRequest="));
    assert!(matches!(
        sp.start_sso(&peer("&#xA0;")?, StartSso::redirect()),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}
