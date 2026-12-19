#[cfg(not(crypto))]
#[path = "common/policies_without_crypto.rs"]
mod policies_without_crypto;

use saml_rs::{
    DiscoveryService, MetadataAggregate, MetadataTrustPolicy, SamlError, ServiceProvider, XmlLimits,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const DS: &str = "https://ds.example.org/select?lang=en";
const CALLBACK: &str = "https://sp.example.org/selected";

fn builder() -> saml_rs::ServiceProviderBuilder {
    let builder = ServiceProvider::builder("https://sp.example.org/?a=1&b=2")
        .acs_post("https://sp.example.org/acs");
    #[cfg(not(crypto))]
    let builder = builder.validation(policies_without_crypto::sp_validation_without_crypto());
    builder
}

fn provider(service: DiscoveryService) -> Result<ServiceProvider, SamlError> {
    builder().discovery_service(service).build()
}

#[test]
fn discovery_is_disabled_by_default() -> TestResult {
    let sp = builder().build()?;
    assert!(!sp.metadata_xml().contains("DiscoveryResponse"));
    assert!(matches!(sp.discovery_request(), Err(SamlError::Invalid(_))));
    assert!(matches!(
        sp.discovery_response("entityID=x"),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn request_and_metadata_share_the_registered_callback() -> TestResult {
    let sp = provider(DiscoveryService::try_new(DS, CALLBACK)?)?;
    let doc = roxmltree::Document::parse(sp.metadata_xml())?;
    let md = "urn:oasis:names:tc:SAML:2.0:metadata";
    let ds = "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";
    let ep = doc
        .descendants()
        .find(|n| n.has_tag_name((ds, "DiscoveryResponse")))
        .ok_or("missing endpoint")?;
    assert!(ep
        .parent()
        .is_some_and(|n| n.has_tag_name((md, "Extensions"))
            && n.parent()
                .is_some_and(|r| r.has_tag_name((md, "SPSSODescriptor")))));
    assert_eq!(ep.attribute("Binding"), Some(ds));
    assert_eq!(ep.attribute("index"), Some("1"));
    assert_eq!(ep.attribute("Location"), Some(CALLBACK));
    assert_eq!(sp.discovery_request()?, "https://ds.example.org/select?lang=en&entityID=https%3A%2F%2Fsp.example.org%2F%3Fa%3D1%26b%3D2&return=https%3A%2F%2Fsp.example.org%2Fselected");
    assert_eq!(
        sp.discovery_response("entityID=urn%3Aidp%2Ba")?
            .ok_or("missing default selection")?
            .as_str(),
        "urn:idp+a"
    );
    for query in ["entityID=", "entityID=%FF", "entityID=x&entity%49D=y"] {
        assert!(
            matches!(sp.discovery_response(query), Err(SamlError::Invalid(_))),
            "{query}"
        );
    }
    Ok(())
}

#[test]
fn reject_ambiguous_requests() {
    for (ds, callback) in [
        ("https://ds.example.org/?%70olicy=x", CALLBACK),
        (DS, "https://sp.example.org/?entity%49D=x"),
        ("https://user@ds.example.org/", CALLBACK),
        (DS, "http://sp.example.org/"),
        (DS, "https://sp.example.org/#fragment"),
    ] {
        assert!(matches!(
            DiscoveryService::try_new(ds, callback),
            Err(SamlError::Invalid(_))
        ));
    }
    for name in ["", "idp&other"] {
        assert!(matches!(
            DiscoveryService::with_return_id_param(DS, CALLBACK, name),
            Err(SamlError::Invalid(_))
        ));
    }
    assert!(matches!(
        DiscoveryService::with_return_id_param(DS, "https://sp.example.org/?%69dp=x", "idp"),
        Err(SamlError::Invalid(_))
    ));
}

#[test]
fn only_a_unique_configured_selection_can_resume_login() -> TestResult {
    let sp = provider(DiscoveryService::with_return_id_param(
        DS,
        "https://sp.example.org/selected?entityID=local&x=1",
        "idp",
    )?)?;
    assert!(sp
        .discovery_request()?
        .ends_with("selected%3FentityID%3Dlocal%26x%3D1&returnIDParam=idp"));
    assert!(sp
        .metadata_xml()
        .contains(r#"Location="https://sp.example.org/selected""#));
    let peers = MetadataAggregate::from_xml(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/></IDPSSODescriptor></EntityDescriptor></EntitiesDescriptor>"#,
        MetadataTrustPolicy::Unverified,
        XmlLimits::default(),
    )?;
    assert!(sp.discovery_response("entityID=local&x=1")?.is_none());
    assert!(sp.discovered_idp("entityID=local&x=1", &peers)?.is_none());
    assert!(matches!(
        sp.discovered_idp("idp=x&idp=y", &peers),
        Err(SamlError::Invalid(_))
    ));
    let unknown = sp
        .discovery_response("idp=https://other.example.org")?
        .ok_or("missing unknown ID")?;
    assert!(
        matches!(peers.idp_descriptor(&unknown),Err(SamlError::MetadataEntityNotFound {entity_id,..}) if entity_id == unknown)
    );
    assert!(matches!(
        sp.discovered_idp("idp=https://other.example.org", &peers),
        Err(SamlError::MetadataEntityNotFound { entity_id, .. }) if entity_id == unknown
    ));
    let query = "entityID=local&x=1&%69dp=https%3A%2F%2Fidp.example.org";
    let id = sp.discovery_response(query)?.ok_or("missing selection")?;
    let selected = sp.discovered_idp(query, &peers)?.ok_or("missing IdP")?;
    assert_eq!(selected.entity_id(), &id);
    let login = sp.identity_provider(&selected).login().post()?;
    assert_eq!(
        login.outbound.post_form()?.action().as_str(),
        "https://idp.example.org/sso"
    );
    Ok(())
}

#[test]
fn cookie_suggests_only_one_current_trusted_idp() -> TestResult {
    use std::time::{Duration, UNIX_EPOCH};

    let peers = MetadataAggregate::from_xml(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2030-01-01T00:00:00Z">
            <EntityDescriptor entityID="urn:idp">
                <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/sso"/>
                </IDPSSODescriptor>
            </EntityDescriptor>
        </EntitiesDescriptor>"#,
        MetadataTrustPolicy::Unverified,
        XmlLimits::default(),
    )?;
    let end = UNIX_EPOCH + Duration::from_secs(1_893_456_000);
    let sp = builder()
        .build()?
        .with_clock(move || end - Duration::from_secs(1));
    let value = "dXJuOmlkcA%3D%3D";
    let idp = sp
        .suggested_idp_from_cookie(&[value], &peers)
        .ok_or("missing suggestion")?;
    assert_eq!(idp.entity_id().as_str(), "urn:idp");
    for values in [
        &[][..],
        &[value, value],
        &["dXJuOm9sZA%3D%3D"],
        &["%ZZ%20dXJuOmlkcA%3D%3D"],
        &["dXJuOmlkcA==%20dXJuOmlkcA=="],
        &["dXJuOmlkcA==+dXJuOm9sZA=="],
        &[&"A".repeat(8193)],
    ] {
        assert!(
            sp.suggested_idp_from_cookie(values, &peers).is_none(),
            "{values:?}"
        );
    }
    assert!(sp
        .with_clock(move || end)
        .suggested_idp_from_cookie(&[value], &peers)
        .is_none());
    Ok(())
}
