use saml_rs::constants::Binding;
use saml_rs::metadata::{IdpMetadata, Metadata};
use saml_rs::{
    EndpointUrl, EntityId, IdpDescriptor, LogoutBinding, MetadataTrustPolicy, NameIdFormat,
    SamlError, SpDescriptor, SsoRequestBinding, SsoResponseBinding,
};

const XML: &str = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://peer.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer.example.com/idp/logout" ResponseLocation="https://peer.example.com/idp/response"/>
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer.example.com/sso"/>
  </IDPSSODescriptor>
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer.example.com/sp/logout"/>
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer.example.com/acs/first" index="0"/>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer.example.com/acs/default" index="1" isDefault="true"/>
  </SPSSODescriptor>
</EntityDescriptor>"#;

#[test]
fn aggregate_import_counts_only_members_of_metadata_groups(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = format!(
        r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:catalog="urn:catalog" cacheDuration="PT1H">
          <Extensions><catalog:EntityDescriptor>{XML}</catalog:EntityDescriptor></Extensions>
          <EntitiesDescriptor>
            <EntityDescriptor entityID="urn:example:member">
              <Extensions><catalog:EntityDescriptor/></Extensions>
              <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://example.org/sso"/>
              </IDPSSODescriptor>
            </EntityDescriptor>
          </EntitiesDescriptor>
        </EntitiesDescriptor>"#
    );
    assert_eq!(
        Metadata::parse(&xml)?.entity_id(),
        Some("urn:example:member")
    );
    Ok(())
}

#[test]
fn foreign_names_do_not_supply_a_missing_aggregate_member() {
    let xml = r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns="urn:catalog">
      <EntityDescriptor entityID="urn:catalog:entry"/>
      <EntitiesDescriptor><md:EntityDescriptor entityID="urn:catalog:nested"/></EntitiesDescriptor>
    </md:EntitiesDescriptor>"#;
    assert!(
        matches!(Metadata::parse(xml), Err(SamlError::MissingMetadata(name)) if name == "EntityDescriptor")
    );
}

#[test]
fn descriptors_read_entity_id_with_xml_schema_whitespace_collapsed(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = XML.replace(
        "entityID=\"https://peer.example.com\"",
        "entityID=\" &#x9;https://peer.example.com/hosted&#x9;  identity&#xD;&#xA; \"",
    );
    let expected = EntityId::try_new("https://peer.example.com/hosted identity")?;
    let idp =
        IdpDescriptor::from_metadata_xml(expected.clone(), &xml, MetadataTrustPolicy::Unverified)?;
    let sp =
        SpDescriptor::from_metadata_xml(expected.clone(), &xml, MetadataTrustPolicy::Unverified)?;
    assert_eq!(idp.entity_id(), &expected);
    assert_eq!(sp.entity_id(), &expected);
    assert_eq!(idp.metadata_xml(), xml);
    assert_eq!(sp.metadata_xml(), xml);

    let uncollapsed = " \thttps://peer.example.com/hosted\t  identity\r\n ";
    assert_eq!(Metadata::parse(&xml)?.entity_id(), Some(uncollapsed));
    assert!(matches!(
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(uncollapsed)?,
            &xml,
            MetadataTrustPolicy::Unverified,
        ),
        Err(SamlError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn typed_binding_iterators_list_each_binding_for_the_operation_once() {
    use Binding::{Artifact, Post, Redirect, SimpleSign, Soap};
    assert!(SsoRequestBinding::iter()
        .map(Binding::from)
        .eq([Redirect, Post, SimpleSign, Artifact]));
    assert!(SsoResponseBinding::iter()
        .map(Binding::from)
        .eq([Post, SimpleSign, Artifact]));
    assert!(LogoutBinding::iter()
        .map(Binding::from)
        .eq([Redirect, Post, SimpleSign, Soap]));
}

#[test]
fn peer_endpoints_keep_their_role_direction_and_indexed_default(
) -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://peer.example.com")?,
        XML,
        MetadataTrustPolicy::Unverified,
    )?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://peer.example.com")?,
        XML,
        MetadataTrustPolicy::Unverified,
    )?;
    assert_eq!(idp.name_id_formats(), [NameIdFormat::Persistent]);
    assert_eq!(sp.name_id_formats(), [NameIdFormat::Transient]);
    for (selected, expected) in [
        (
            idp.single_sign_on_location(SsoRequestBinding::Post)?,
            "https://peer.example.com/sso",
        ),
        (
            sp.assertion_consumer_location(SsoResponseBinding::Post)?,
            "https://peer.example.com/acs/default",
        ),
        (
            idp.single_logout_location(LogoutBinding::Post)?,
            "https://peer.example.com/idp/logout",
        ),
        (
            idp.single_logout_response_location(LogoutBinding::Post)?,
            "https://peer.example.com/idp/response",
        ),
        (
            sp.single_logout_location(LogoutBinding::Post)?,
            "https://peer.example.com/sp/logout",
        ),
        (
            sp.single_logout_response_location(LogoutBinding::Post)?,
            "https://peer.example.com/sp/logout",
        ),
    ] {
        assert_eq!(selected, Some(EndpointUrl::try_new(expected)?));
    }
    assert_eq!(
        idp.single_sign_on_location(SsoRequestBinding::Redirect)?,
        None
    );
    assert_eq!(
        sp.assertion_consumer_location(SsoResponseBinding::Artifact)?,
        None
    );
    assert_eq!(idp.single_logout_location(LogoutBinding::Soap)?, None);
    assert_eq!(
        idp.single_sign_on_locations(SsoRequestBinding::Redirect)
            .count(),
        0
    );
    assert_eq!(idp.single_logout_services(LogoutBinding::Soap).count(), 0);
    let services = sp
        .single_logout_services(LogoutBinding::Post)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].response_location, None);
    assert_eq!(
        services[0].effective_response_location(),
        Some(&EndpointUrl::try_new("https://peer.example.com/sp/logout")?)
    );
    assert_eq!(
        sp.single_logout_response_location(LogoutBinding::Soap)?,
        None
    );
    Ok(())
}

#[test]
fn published_endpoints_keep_repeats_and_pair_responses_across_roles(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:peer">
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/out" ResponseLocation=" https://peer/a "/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://peer/redirect"/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/out" ResponseLocation="https://peer/b"/>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=" http://peer/in "/>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://peer/redirect"/>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/in"/>
      </IDPSSODescriptor>
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/other" ResponseLocation=" "/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/out" ResponseLocation="https://peer/a"/>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://peer/in"/>
      </IDPSSODescriptor>
    </EntityDescriptor>"#;
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("urn:peer")?,
        xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let locations = idp
        .single_sign_on_locations(SsoRequestBinding::Post)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        locations
            .iter()
            .map(EndpointUrl::as_str)
            .collect::<Vec<_>>(),
        ["http://peer/in", "https://peer/in", "http://peer/in"]
    );
    let services = idp
        .single_logout_services(LogoutBinding::Post)
        .collect::<Result<Vec<_>, _>>()?;
    let pairs: Vec<_> = services
        .iter()
        .map(|service| {
            (
                service.location.as_ref().map(EndpointUrl::as_str),
                service
                    .effective_response_location()
                    .map(EndpointUrl::as_str),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        [
            (Some("https://peer/out"), Some("https://peer/a")),
            (Some("https://peer/out"), Some("https://peer/b")),
            (Some("https://peer/other"), Some("https://peer/other")),
            (Some("https://peer/out"), Some("https://peer/a")),
        ]
    );
    assert_eq!(services[2].response_location, None);
    Ok(())
}

#[test]
fn invalid_urls_fail_only_their_own_declaration() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:peer">
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=" "/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/out"/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/out" ResponseLocation="ftp://peer/bad"/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=" " ResponseLocation="https://peer/reply"/>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://peer/in"/>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="relative"/>
      </IDPSSODescriptor>
    </EntityDescriptor>"#;
    let raw = IdpMetadata::from_xml(xml)?;
    assert_eq!(
        raw.single_sign_on_locations(Binding::Post)
            .collect::<Vec<_>>(),
        ["https://peer/in", "relative"]
    );
    let raw_services: Vec<_> = raw
        .as_metadata()
        .single_logout_services(Binding::Post)
        .collect();
    assert_eq!(
        raw_services[1].response_location.as_deref(),
        Some("ftp://peer/bad")
    );
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("urn:peer")?,
        xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let mut sso = idp.single_sign_on_locations(SsoRequestBinding::Post);
    let login = EndpointUrl::try_new("https://peer/in")?;
    assert_eq!(sso.next().transpose()?.as_ref(), Some(&login));
    assert_eq!(
        idp.single_sign_on_location(SsoRequestBinding::Post)?,
        Some(login)
    );
    assert!(
        matches!(sso.next(), Some(Err(SamlError::Invalid(detail))) if detail.contains("SingleSignOnService") && detail.contains(Binding::Post.urn()))
    );
    let mut services = idp.single_logout_services(LogoutBinding::Post);
    let first = services.next().ok_or("missing logout service")??;
    let logout = EndpointUrl::try_new("https://peer/out")?;
    assert_eq!(first.location.as_ref(), Some(&logout));
    assert_eq!(
        idp.single_logout_location(LogoutBinding::Post)?.as_ref(),
        Some(&logout)
    );
    assert_eq!(
        idp.single_logout_response_location(LogoutBinding::Post)?,
        Some(logout)
    );
    assert!(
        matches!(services.next(), Some(Err(SamlError::Invalid(detail))) if detail.contains("SingleLogoutService") && detail.contains(Binding::Post.urn()))
    );
    let last = services.next().ok_or("missing response-only service")??;
    assert_eq!(last.location, None);
    assert_eq!(
        last.effective_response_location(),
        Some(&EndpointUrl::try_new("https://peer/reply")?)
    );
    Ok(())
}

#[test]
fn endpoint_access_validates_selected_urls_without_rejecting_metadata_on_import(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = XML.replace("https://peer.example.com/", "ftp://peer.example.com/");
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://peer.example.com")?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://peer.example.com")?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        sp.single_logout_services(LogoutBinding::Post).next(),
        Some(Err(SamlError::Invalid(detail)))
            if detail.contains("SingleLogoutService") && detail.contains(POST)
    ));
    for (selected, element) in [
        (
            idp.single_sign_on_location(SsoRequestBinding::Post),
            "SingleSignOnService",
        ),
        (
            sp.assertion_consumer_location(SsoResponseBinding::Post),
            "AssertionConsumerService",
        ),
        (
            idp.single_logout_location(LogoutBinding::Post),
            "SingleLogoutService",
        ),
        (
            idp.single_logout_response_location(LogoutBinding::Post),
            "SingleLogoutService",
        ),
        (
            sp.single_logout_location(LogoutBinding::Post),
            "SingleLogoutService",
        ),
        (
            sp.single_logout_response_location(LogoutBinding::Post),
            "SingleLogoutService",
        ),
    ] {
        let Err(SamlError::Invalid(detail)) = selected else {
            return Err(format!("expected an invalid {element} location, got {selected:?}").into());
        };
        assert!(detail.contains(element), "missing endpoint name: {detail}");
        assert!(
            detail.contains(Binding::from(SsoRequestBinding::Post).urn()),
            "missing binding: {detail}"
        );
    }
    Ok(())
}

const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const SOAP: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";

fn indexed_endpoint_metadata(acs: &str, ars: &str) -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://peer.example.com">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <ArtifactResolutionService Binding="{SOAP}" Location="https://peer.example.com/ars" index="0"/>
    {ars}
    <SingleSignOnService Binding="{POST}" Location="https://peer.example.com/sso"/>
  </IDPSSODescriptor>
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="{POST}" Location="https://peer.example.com/acs" index="0" isDefault="true"/>
    {acs}
  </SPSSODescriptor>
</EntityDescriptor>"#
    )
}

fn acs_metadata(fields: &str) -> String {
    indexed_endpoint_metadata(
        &format!(
            "<AssertionConsumerService {}/>",
            fields.replace("BINDING", POST)
        ),
        "",
    )
}

fn ars_metadata(fields: &str) -> String {
    indexed_endpoint_metadata(
        "",
        &format!(
            "<ArtifactResolutionService {}/>",
            fields.replace("BINDING", SOAP)
        ),
    )
}

#[test]
fn import_refuses_an_indexed_endpoint_with_a_missing_or_malformed_field(
) -> Result<(), Box<dyn std::error::Error>> {
    let entity_id = EntityId::try_new("https://peer.example.com")?;
    for fields in [
        r#"Location="https://peer.example.com/e" index="1""#,
        r#"Binding="BINDING" index="1""#,
        r#"Binding="BINDING" Location="" index="1""#,
        r#"Binding="BINDING" Location="https://peer.example.com/e""#,
        r#"Binding="BINDING" Location="https://peer.example.com/e" index="""#,
        r#"Binding="BINDING" Location="https://peer.example.com/e" index="one""#,
        r#"Binding="BINDING" Location="https://peer.example.com/e" index="1" isDefault="yes""#,
    ] {
        let sp = SpDescriptor::from_metadata_xml(
            entity_id.clone(),
            &acs_metadata(fields),
            MetadataTrustPolicy::Unverified,
        );
        let Err(SamlError::Invalid(detail)) = &sp else {
            return Err(format!("{fields}: expected an invalid ACS, got {sp:?}").into());
        };
        assert!(
            detail.contains("AssertionConsumerService"),
            "{fields}: {detail}"
        );
        let idp = IdpDescriptor::from_metadata_xml(
            entity_id.clone(),
            &ars_metadata(fields),
            MetadataTrustPolicy::Unverified,
        );
        let Err(SamlError::Invalid(detail)) = &idp else {
            return Err(format!("{fields}: expected an invalid ARS, got {idp:?}").into());
        };
        assert!(
            detail.contains("ArtifactResolutionService"),
            "{fields}: {detail}"
        );
    }
    Ok(())
}

#[test]
fn an_artifact_resolution_index_of_minus_zero_is_index_zero(
) -> Result<(), Box<dyn std::error::Error>> {
    let services = saml_rs::metadata::IdpMetadata::from_xml(&ars_metadata(
        r#"Binding="BINDING" Location="https://peer.example.com/e" index="-0""#,
    ))?
    .artifact_resolution_services();
    let Err(SamlError::Invalid(detail)) = &services else {
        return Err(format!("expected a duplicate index, got {services:?}").into());
    };
    assert_eq!(detail, "duplicate ArtifactResolutionService index 0");
    Ok(())
}

#[test]
fn import_keeps_an_indexed_endpoint_with_a_blank_binding_or_location_or_an_index_out_of_range(
) -> Result<(), Box<dyn std::error::Error>> {
    let entity_id = EntityId::try_new("https://peer.example.com")?;
    for (fields, index) in [
        (
            r#"Binding="BINDING" Location="https://peer.example.com/e" index=" 7 " isDefault=" 1 ""#,
            7,
        ),
        (
            r#"Binding="BINDING" Location="https://peer.example.com/e" index="+1" isDefault="false""#,
            1,
        ),
    ] {
        SpDescriptor::from_metadata_xml(
            entity_id.clone(),
            &acs_metadata(fields),
            MetadataTrustPolicy::Unverified,
        )?;
        let ars = ars_metadata(fields);
        IdpDescriptor::from_metadata_xml(entity_id.clone(), &ars, MetadataTrustPolicy::Unverified)?;
        assert_eq!(
            saml_rs::metadata::IdpMetadata::from_xml(&ars)?
                .artifact_resolution_services()?
                .iter()
                .map(|service| (service.index(), service.location()))
                .collect::<Vec<_>>(),
            [
                (0, "https://peer.example.com/ars"),
                (index, "https://peer.example.com/e")
            ],
            "{fields}"
        );
    }

    for (fields, binding, location) in [
        (
            r#"Binding="" Location="https://peer.example.com/e" index="1""#,
            "",
            "https://peer.example.com/e",
        ),
        (
            r#"Binding=" &#x9; " Location="https://peer.example.com/e" index="1""#,
            "",
            "https://peer.example.com/e",
        ),
        (
            r#"Binding="BINDING" Location=" &#x9; " index="1""#,
            SOAP,
            "",
        ),
    ] {
        SpDescriptor::from_metadata_xml(
            entity_id.clone(),
            &acs_metadata(fields),
            MetadataTrustPolicy::Unverified,
        )
        .map_err(|error| format!("{fields}: {error}"))?;
        let ars = ars_metadata(fields);
        IdpDescriptor::from_metadata_xml(entity_id.clone(), &ars, MetadataTrustPolicy::Unverified)
            .map_err(|error| format!("{fields}: {error}"))?;
        assert_eq!(
            saml_rs::metadata::IdpMetadata::from_xml(&ars)?
                .artifact_resolution_services()?
                .iter()
                .map(|service| (service.index(), service.binding(), service.location()))
                .collect::<Vec<_>>(),
            [
                (0, SOAP, "https://peer.example.com/ars"),
                (1, binding, location)
            ],
            "{fields}"
        );
    }

    for fields in [
        r#"Binding="BINDING" Location="https://peer.example.com/e" index="-1""#,
        r#"Binding="BINDING" Location="https://peer.example.com/e" index="65536""#,
    ] {
        SpDescriptor::from_metadata_xml(
            entity_id.clone(),
            &acs_metadata(fields),
            MetadataTrustPolicy::Unverified,
        )
        .map_err(|error| format!("{fields}: {error}"))?;
        let ars = ars_metadata(fields);
        IdpDescriptor::from_metadata_xml(entity_id.clone(), &ars, MetadataTrustPolicy::Unverified)
            .map_err(|error| format!("{fields}: {error}"))?;
        let services =
            saml_rs::metadata::IdpMetadata::from_xml(&ars)?.artifact_resolution_services();
        assert!(
            matches!(services, Err(SamlError::Invalid(_))),
            "{fields}: {services:?}"
        );
    }
    Ok(())
}

#[test]
fn name_id_selection_follows_sp_preferences_and_distinguishes_missing_declarations(
) -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::NameIdFormatSelection::{NoMatch, NotAdvertised, Selected};

    let import = |xml: &str| {
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new("https://peer.example.com")?,
            xml,
            MetadataTrustPolicy::Unverified,
        )
    };
    let persistent =
        "<NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>";
    let email =
        "<NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>";
    let idp = import(&XML.replace(persistent, &format!("{email}{persistent}")))?;
    let preferences = [NameIdFormat::Persistent, NameIdFormat::EmailAddress];
    assert_eq!(
        idp.select_name_id_format(&preferences),
        Selected(NameIdFormat::Persistent)
    );
    let alias =
        NameIdFormat::Custom("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into());
    assert_eq!(
        idp.select_name_id_format(&[NameIdFormat::Transient, alias.clone()]),
        Selected(alias)
    );
    assert_eq!(
        idp.select_name_id_format(&[NameIdFormat::Unspecified]),
        NoMatch
    );
    assert_eq!(idp.select_name_id_format(&[]), NoMatch);
    let silent = import(&XML.replace(persistent, ""))?;
    assert_eq!(silent.select_name_id_format(&preferences), NotAdvertised);
    Ok(())
}
