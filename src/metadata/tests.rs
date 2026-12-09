use super::*;

const IDPMETA: &str = include_str!("../../tests/fixtures/misc/idpmeta.xml");
const SPMETA: &str = include_str!("../../tests/fixtures/misc/spmeta.xml");
const MULTIPLE: &str = include_str!("../../tests/fixtures/misc/multiple_entitydescriptor.xml");

#[test]
fn rejects_multiple_entity_descriptors() {
    assert!(Metadata::parse(MULTIPLE, Vec::new()).is_err());
}

#[test]
fn rejects_content_outside_the_document_element() {
    let entity = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dual.example.com"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/idp/sso"/></IDPSSODescriptor><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/sp/acs" index="0"/></SPSSODescriptor></EntityDescriptor>"#;
    for xml in [
        format!("{entity}junk"),
        format!("junk{entity}"),
        format!("{entity}<![CDATA[x]]>"),
        format!("{entity}&amp;"),
        format!("{entity}<Extra/>"),
        format!("<Extra/>{entity}"),
    ] {
        assert!(
            matches!(Metadata::parse(&xml, Vec::new()), Err(SamlError::Xml(_))),
            "{xml}"
        );
        assert!(
            matches!(IdpMetadata::from_xml(&xml), Err(SamlError::Xml(_))),
            "{xml}"
        );
        assert!(
            matches!(SpMetadata::from_xml(&xml), Err(SamlError::Xml(_))),
            "{xml}"
        );
    }
}

#[test]
fn reads_extra_fields_under_a_root_that_is_not_an_entity() -> Result<(), SamlError> {
    let xml = r#"<Foo><SPSSODescriptor><X a="1"/></SPSSODescriptor></Foo>"#;
    let field = ExtractorField::new("x", &["Foo", "SPSSODescriptor", "X"]).attrs(&["a"]);
    let metadata = Metadata::parse(xml, vec![field])?;
    assert_eq!(metadata.meta.get_str("x"), Some("1"));
    Ok(())
}

#[test]
fn parses_idp_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdpMetadata::from_xml(IDPMETA)?;
    assert_eq!(
        idp.get_entity_id(),
        Some("https://idp.example.com/metadata")
    );
    assert!(idp.is_want_authn_requests_signed());
    assert_eq!(
        idp.get_single_sign_on_service(Binding::Redirect).as_deref(),
        Some("https://idp.example.org/sso/SingleSignOnService")
    );
    assert!(idp.get_x509_certificate(CertUse::Signing).is_some());
    assert!(idp
        .get_name_id_format()
        .iter()
        .any(|f| f.contains("persistent")));
    Ok(())
}

#[test]
fn signing_flags_read_every_xs_boolean_lexical_form() -> Result<(), Box<dyn std::error::Error>> {
    for (value, expected) in [
        ("true", true),
        ("1", true),
        (" 1\n", true),
        ("false", false),
        ("0", false),
    ] {
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dual.example.com">
  <IDPSSODescriptor WantAuthnRequestsSigned="{value}" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/idp/sso"/>
  </IDPSSODescriptor>
  <SPSSODescriptor AuthnRequestsSigned="{value}" WantAssertionsSigned="{value}" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/sp/acs" index="0"/>
  </SPSSODescriptor>
</EntityDescriptor>"#
        );
        let idp = IdpMetadata::from_xml(&xml)?;
        let sp = SpMetadata::from_xml(&xml)?;
        assert_eq!(
            (
                idp.is_want_authn_requests_signed(),
                sp.is_authn_request_signed(),
                sp.is_want_assertions_signed(),
            ),
            (expected, expected, expected),
            "{value:?}"
        );
    }
    Ok(())
}

#[test]
fn authn_requests_signed_is_read_from_every_saml2_sp_role() -> Result<(), Box<dyn std::error::Error>>
{
    for (second, expected) in [("AuthnRequestsSigned=\"true\"", true), ("", false)] {
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0"/>
  </SPSSODescriptor>
  <SPSSODescriptor {second} protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs2" index="1"/>
  </SPSSODescriptor>
</EntityDescriptor>"#
        );
        assert_eq!(
            SpMetadata::from_xml(&xml)?.is_authn_request_signed(),
            expected,
            "{second:?}"
        );
    }
    Ok(())
}

#[test]
fn parses_sp_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let sp = SpMetadata::from_xml(SPMETA)?;
    assert_eq!(sp.get_entity_id(), Some("https://sp.example.org/metadata"));
    assert!(sp.is_want_assertions_signed());
    assert!(sp.is_authn_request_signed());
    assert_eq!(
        sp.get_assertion_consumer_service(Binding::Post).as_deref(),
        Some("https://sp.example.org/sp/sso")
    );
    assert_eq!(
        sp.get_single_logout_service(Binding::Redirect).as_deref(),
        Some("https://sp.example.org/sp/slo")
    );
    assert!(sp.get_x509_certificate(CertUse::Encryption).is_some());
    Ok(())
}

#[test]
fn support_bindings_and_export() -> Result<(), Box<dyn std::error::Error>> {
    let sp = SpMetadata::from_xml(SPMETA)?;
    assert!(sp.get_support_bindings().contains(&Binding::Redirect));
    let mut path = std::env::temp_dir();
    path.push(format!("saml_rs_md_{}.xml", std::process::id()));
    sp.export_metadata(&path)?;
    assert_eq!(std::fs::read_to_string(&path)?, sp.get_metadata());
    std::fs::remove_file(&path)?;
    Ok(())
}

#[test]
fn single_logout_reads_response_location_and_every_published_location(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/slo/a" ResponseLocation="https://sp.example.com/slo/b"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/slo/c" ResponseLocation=""/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/slo/a" ResponseLocation="https://sp.example.com/slo/c"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example.com/slo/redirect"/>
  </SPSSODescriptor>
</EntityDescriptor>"#;
    let metadata = Metadata::parse(xml, Vec::new())?;
    assert_eq!(
        metadata.get_single_logout_service(Binding::Post).as_deref(),
        Some("https://sp.example.com/slo/a")
    );
    assert_eq!(
        metadata
            .get_single_logout_response_service(Binding::Post)
            .as_deref(),
        Some("https://sp.example.com/slo/b")
    );
    assert_eq!(
        metadata.single_logout_service_locations(Binding::Post, EndpointDirection::Request),
        vec![
            "https://sp.example.com/slo/a".to_string(),
            "https://sp.example.com/slo/c".to_string(),
        ]
    );
    assert_eq!(
        metadata.single_logout_service_locations(Binding::Post, EndpointDirection::Response),
        vec![
            "https://sp.example.com/slo/b".to_string(),
            "https://sp.example.com/slo/c".to_string(),
        ]
    );
    assert_eq!(
        metadata
            .get_single_logout_response_service(Binding::Redirect)
            .as_deref(),
        Some("https://sp.example.com/slo/redirect")
    );
    Ok(())
}

#[test]
fn single_logout_service_comes_from_the_parsed_role() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dual.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/idp/slo" ResponseLocation="https://dual.example.com/idp/slo/response"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/idp/sso"/>
  </IDPSSODescriptor>
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/sp/slo" ResponseLocation="https://dual.example.com/sp/slo/response"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://dual.example.com/sp/slo/redirect"/>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/sp/acs" index="0"/>
  </SPSSODescriptor>
</EntityDescriptor>"#;
    let idp = IdpMetadata::from_xml(xml)?;
    assert_eq!(
        idp.single_logout_service_locations(Binding::Post, EndpointDirection::Request),
        vec!["https://dual.example.com/idp/slo".to_string()]
    );
    assert_eq!(
        idp.single_logout_service_locations(Binding::Post, EndpointDirection::Response),
        vec!["https://dual.example.com/idp/slo/response".to_string()]
    );
    assert_eq!(idp.get_support_bindings(), vec![Binding::Post]);

    let sp = SpMetadata::from_xml(xml)?;
    assert_eq!(
        sp.get_single_logout_service(Binding::Post).as_deref(),
        Some("https://dual.example.com/sp/slo")
    );
    assert_eq!(
        sp.get_single_logout_response_service(Binding::Post)
            .as_deref(),
        Some("https://dual.example.com/sp/slo/response")
    );
    assert_eq!(
        sp.single_logout_service_locations(Binding::Post, EndpointDirection::Request),
        vec!["https://dual.example.com/sp/slo".to_string()]
    );
    assert_eq!(
        sp.get_support_bindings(),
        vec![Binding::Redirect, Binding::Post]
    );

    let any_role = Metadata::parse(xml, Vec::new())?;
    assert_eq!(
        any_role.single_logout_service_locations(Binding::Post, EndpointDirection::Request),
        vec![
            "https://dual.example.com/idp/slo".to_string(),
            "https://dual.example.com/sp/slo".to_string(),
        ]
    );
    Ok(())
}

fn idp_metadata_with_keys(key_descriptors: &str) -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    {key_descriptors}
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#
    )
}

fn key_descriptor(use_attribute: &str, certificate: &str) -> String {
    format!(
        "<KeyDescriptor{use_attribute}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>"
    )
}

#[test]
fn a_key_with_one_use_serves_only_that_use() -> Result<(), Box<dyn std::error::Error>> {
    let encryption_only = IdpMetadata::from_xml(&idp_metadata_with_keys(&key_descriptor(
        r#" use="encryption""#,
        "ENCRYPTION",
    )))?;
    assert_eq!(
        encryption_only.x509_certificates(CertUse::Signing),
        Vec::<String>::new()
    );
    assert_eq!(
        encryption_only.x509_certificates(CertUse::Encryption),
        vec!["ENCRYPTION".to_string()]
    );

    let signing_only = IdpMetadata::from_xml(&idp_metadata_with_keys(&key_descriptor(
        r#" use="signing""#,
        "SIGNING",
    )))?;
    assert_eq!(
        signing_only.x509_certificates(CertUse::Signing),
        vec!["SIGNING".to_string()]
    );
    assert_eq!(
        signing_only.x509_certificates(CertUse::Encryption),
        Vec::<String>::new()
    );
    Ok(())
}

#[test]
fn a_key_without_use_serves_signing_and_encryption() -> Result<(), Box<dyn std::error::Error>> {
    let key_descriptors = [
        key_descriptor(r#" use="signing""#, "OLD"),
        key_descriptor("", "NEW"),
        key_descriptor(r#" use="encryption""#, "ENCRYPTION"),
    ]
    .concat();
    let idp = IdpMetadata::from_xml(&idp_metadata_with_keys(&key_descriptors))?;
    assert_eq!(
        idp.x509_certificates(CertUse::Signing),
        vec!["OLD".to_string(), "NEW".to_string()]
    );
    assert_eq!(
        idp.x509_certificates(CertUse::Encryption),
        vec!["NEW".to_string(), "ENCRYPTION".to_string()]
    );
    Ok(())
}

#[test]
fn key_descriptors_come_from_the_parsed_role() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://dual.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>IDP-SIGNING</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>IDP-ENCRYPTION</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/idp/sso"/>
  </IDPSSODescriptor>
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>SP-SHARED</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://dual.example.com/sp/acs" index="0"/>
  </SPSSODescriptor>
</EntityDescriptor>"#;
    let idp = IdpMetadata::from_xml(xml)?;
    assert_eq!(idp.x509_certificates(CertUse::Signing), vec!["IDP-SIGNING"]);
    assert_eq!(
        idp.x509_certificates(CertUse::Encryption),
        vec!["IDP-ENCRYPTION"]
    );

    let sp = SpMetadata::from_xml(xml)?;
    assert_eq!(sp.x509_certificates(CertUse::Signing), vec!["SP-SHARED"]);
    assert_eq!(sp.x509_certificates(CertUse::Encryption), vec!["SP-SHARED"]);

    Ok(())
}

#[test]
fn single_sign_on_keeps_every_location_for_one_binding() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso/a" ResponseLocation="https://idp.example.com/sso/b"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso/c"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    let idp = IdpMetadata::from_xml(xml)?;
    assert_eq!(
        idp.get_single_sign_on_service(Binding::Post).as_deref(),
        Some("https://idp.example.com/sso/a")
    );
    assert_eq!(
        idp.single_sign_on_service_locations(Binding::Post),
        vec![
            "https://idp.example.com/sso/a".to_string(),
            "https://idp.example.com/sso/c".to_string(),
        ]
    );
    Ok(())
}

#[test]
fn endpoints_without_a_location_are_skipped_by_every_accessor(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=""/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/slo"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location=""/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=""/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location=""/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    let idp = IdpMetadata::from_xml(xml)?;
    assert_eq!(
        idp.get_single_sign_on_service(Binding::Post).as_deref(),
        Some("https://idp.example.com/sso")
    );
    assert_eq!(
        idp.single_sign_on_service_locations(Binding::Post),
        vec!["https://idp.example.com/sso".to_string()]
    );
    assert_eq!(idp.get_single_sign_on_service(Binding::Redirect), None);
    assert_eq!(
        idp.get_single_logout_service(Binding::Post).as_deref(),
        Some("https://idp.example.com/slo")
    );
    assert_eq!(
        idp.get_single_logout_response_service(Binding::Post)
            .as_deref(),
        Some("https://idp.example.com/slo")
    );
    assert_eq!(idp.get_single_logout_service(Binding::Redirect), None);
    assert_eq!(idp.get_support_bindings(), vec![Binding::Post]);
    Ok(())
}

#[test]
fn every_endpoint_collapses_binding_and_location_whitespace(
) -> Result<(), Box<dyn std::error::Error>> {
    let post = r#"Binding=" urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST
 ""#;
    let redirect = r#"Binding=" urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect ""#;
    let soap = r#"Binding=" urn:oasis:names:tc:SAML:2.0:bindings:SOAP ""#;
    let idp = IdpMetadata::from_xml(&format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <ArtifactResolutionService {soap} Location=" https://idp.example.com/ars " index=" 0 "/>
    <SingleLogoutService {post} Location=" https://idp.example.com/slo "/>
    <ManageNameIDService {redirect} Location=" https://idp.example.com/mnid " ResponseLocation=" https://idp.example.com/mnid/response "/>
    <SingleSignOnService {post} Location=" https://idp.example.com/sso "/>
  </IDPSSODescriptor>
</EntityDescriptor>"#
    ))?;
    assert_eq!(
        idp.get_single_logout_service(Binding::Post).as_deref(),
        Some("https://idp.example.com/slo")
    );
    assert_eq!(
        idp.get_single_sign_on_service(Binding::Post).as_deref(),
        Some("https://idp.example.com/sso")
    );
    let artifact_resolution = idp.artifact_resolution_services()?;
    assert_eq!(artifact_resolution.len(), 1);
    assert_eq!(artifact_resolution[0].index(), 0);
    assert!(artifact_resolution[0].is_soap());
    assert_eq!(
        artifact_resolution[0].location(),
        "https://idp.example.com/ars"
    );
    assert_eq!(
        idp.manage_name_id_service_locations(Binding::Redirect, EndpointDirection::Response),
        vec!["https://idp.example.com/mnid/response".to_string()]
    );

    let sp = SpMetadata::from_xml(&format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService {post} Location=" https://sp.example.com/slo "/>
    <ManageNameIDService {redirect} Location=" https://sp.example.com/mnid "/>
    <AssertionConsumerService {post} Location=" https://sp.example.com/acs " index="0"/>
  </SPSSODescriptor>
</EntityDescriptor>"#
    ))?;
    assert_eq!(
        sp.get_single_logout_service(Binding::Post).as_deref(),
        Some("https://sp.example.com/slo")
    );
    assert_eq!(
        sp.get_assertion_consumer_service(Binding::Post).as_deref(),
        Some("https://sp.example.com/acs")
    );
    assert_eq!(
        sp.manage_name_id_service_locations(Binding::Redirect, EndpointDirection::Request),
        vec!["https://sp.example.com/mnid".to_string()]
    );
    Ok(())
}
