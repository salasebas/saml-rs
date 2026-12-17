#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use saml_rs::metadata::{AlgorithmPreferences, SigningMethod};
use saml_rs::{
    Attribute, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, MetadataTrustPolicy,
    SamlError, SpDescriptor, SsoEndpoint,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const ID: &str = "https://example.org";
const ALG: &str = "urn:oasis:names:tc:SAML:metadata:algsupport";
const RSA: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const EC: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SHA: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

#[test]
fn publishes_ordered_methods_and_key_limits_alongside_other_extensions() -> TestResult {
    let mut entity = AlgorithmPreferences::default();
    let mut rsa = SigningMethod::new(RSA);
    rsa.min_key_size = Some(2048);
    rsa.max_key_size = Some(4096);
    entity.signing_methods = vec![SigningMethod::new(EC), rsa];
    entity.digest_methods.push(SHA.into());
    let mut role = AlgorithmPreferences::default();
    role.digest_methods
        .push("urn:example:unknown?a=1&b=2".into());
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(ID)?,
            SsoEndpoint::post("https://example.org/sso")?,
        )
        .entity_attribute(Attribute::new("urn:example:attribute", []))
        .scopes([saml_rs::MetadataScope {
            value: "example.org".into(),
            regexp: false,
        }])
        .entity_algorithm_preferences(entity.clone())
        .role_algorithm_preferences(role.clone())
        .build()?,
    );
    let doc = roxmltree::Document::parse(idp.metadata_xml())?;
    assert_eq!(
        doc.descendants()
            .filter(|e| e.has_tag_name("Extensions"))
            .count(),
        2
    );
    let methods: Vec<_> = doc
        .root_element()
        .children()
        .find(|e| e.has_tag_name("Extensions"))
        .ok_or("missing entity extensions")?
        .children()
        .filter(|e| e.has_tag_name((ALG, "SigningMethod")))
        .collect();
    assert_eq!(
        methods
            .iter()
            .filter_map(|e| e.attribute("Algorithm"))
            .collect::<Vec<_>>(),
        [EC, RSA]
    );
    assert_eq!(methods[1].attribute("MinKeySize"), Some("2048"));
    assert_eq!(methods[1].attribute("MaxKeySize"), Some("4096"));
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let declarations = peer.algorithm_support()?;
    assert_eq!(declarations.entity, entity);
    assert_eq!(declarations.roles, [role]);
    Ok(())
}

fn sp(methods: &str) -> Result<SpDescriptor, SamlError> {
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:a="{ALG}" entityID="{ID}">
    <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><Extensions><a:SigningMethod Algorithm="{EC}"/></Extensions></IDPSSODescriptor>
    <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <Extensions><SigningMethod Algorithm="{RSA}"/></Extensions></SPSSODescriptor>
    <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <Extensions>{methods}</Extensions></SPSSODescriptor></EntityDescriptor>"#
    );
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(ID)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )
}

#[test]
fn unknown_methods_stay_distinct_from_absent_methods_per_selected_role() -> TestResult {
    let peer = sp(r#"<a:SigningMethod Algorithm="urn:example:unknown" MaxKeySize="+0512"/>"#)?;
    let support = peer.algorithm_support()?;
    assert_eq!(support.roles.len(), 2);
    assert!(support.roles[0].signing_methods.is_empty());
    assert_eq!(
        support.roles[1].signing_methods[0].algorithm,
        "urn:example:unknown"
    );
    assert_eq!(support.roles[1].signing_methods[0].max_key_size, Some(512));
    Ok(())
}

#[test]
fn malformed_preferences_fail_only_when_read() -> TestResult {
    for method in [
        r#"<a:DigestMethod/>"#,
        r#"<a:SigningMethod Algorithm="urn:x" MinKeySize="0"/>"#,
    ] {
        assert!(matches!(
            sp(method)?.algorithm_support(),
            Err(SamlError::Invalid(_))
        ));
    }
    Ok(())
}

#[test]
fn sp_publishes_role_preferences_with_request_initiation() -> TestResult {
    let mut role = AlgorithmPreferences::default();
    role.digest_methods = vec![SHA.into(), "urn:example:other".into()];
    let sp = saml_rs::ServiceProvider::new(
        saml_rs::SpConfig::builder(
            EntityId::try_new(ID)?,
            saml_rs::AcsEndpoint::post("https://example.org/acs")?,
        )
        .validation(policies_without_crypto::sp_validation_without_crypto())
        .request_initiator(saml_rs::EndpointUrl::try_new("https://example.org/login")?)
        .role_algorithm_preferences(role.clone())
        .build()?,
    );
    let doc = roxmltree::Document::parse(sp.metadata_xml())?;
    let mut extensions = doc.descendants().filter(|e| e.has_tag_name("Extensions"));
    let ext = extensions.next().ok_or("missing SP extensions")?;
    assert!(extensions.next().is_none());
    assert!(ext.children().any(|e| e.has_tag_name("RequestInitiator")));
    assert_eq!(
        ext.children()
            .filter(|e| e.has_tag_name((ALG, "DigestMethod")))
            .filter_map(|e| e.attribute("Algorithm"))
            .collect::<Vec<_>>(),
        [SHA, "urn:example:other"]
    );
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new(ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(peer.algorithm_support()?.roles, [role]);
    Ok(())
}

#[test]
fn preferences_alone_create_entity_and_role_extensions() -> TestResult {
    use saml_rs::constants::Binding;
    use saml_rs::metadata::{
        generate_idp_metadata, generate_sp_metadata, Endpoint, IdpMetadataInput, Metadata,
        SpMetadataInput,
    };

    let mut entity = AlgorithmPreferences::default();
    entity.digest_methods.push(SHA.into());
    let mut role = AlgorithmPreferences::default();
    role.signing_methods.push(SigningMethod::new(RSA));

    let mut sp = SpMetadataInput::default();
    sp.entity_id = ID.into();
    sp.assertion_consumer_services
        .push(Endpoint::new(Binding::Post, "https://example.org/acs"));
    sp.entity_algorithm_preferences = entity.clone();
    sp.role_algorithm_preferences = role.clone();

    let mut idp = IdpMetadataInput::default();
    idp.entity_id = ID.into();
    idp.single_sign_on_services
        .push(Endpoint::new(Binding::Post, "https://example.org/sso"));
    idp.entity_algorithm_preferences = entity.clone();
    idp.role_algorithm_preferences = role.clone();

    for xml in [generate_sp_metadata(&sp)?, generate_idp_metadata(&idp)?] {
        let metadata = Metadata::parse(&xml)?;
        let support = metadata.algorithm_support()?;
        assert_eq!(support.entity, entity);
        assert_eq!(support.roles, std::slice::from_ref(&role));
    }
    Ok(())
}
