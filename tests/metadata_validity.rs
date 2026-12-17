//! Metadata `validUntil` and `cacheDuration`.
//!
//! SAML Metadata §§2.3.1-2.3.2 and Approved Errata 05 E76 and E94.
#![cfg(crypto)]

mod common;

use common::signing_credentials;
use std::time::{Duration, SystemTime};

use saml_rs::error::TimeWindowField;
use saml_rs::{
    AcsEndpoint, ArtifactResolutionService, AuthnRequest, EndpointUrl, EntityId,
    IdentifierEncryptionPolicy, IdentityProvider, IdpConfig, IdpDescriptor, Inbound,
    IssuedArtifacts, LogoutSubject, ManageNameIdService, MetadataLifetime, MetadataTrustPolicy,
    NameId, NameIdChange, NameIdFormat, NameIdManagementReceipt, Outbound, OutboundDelivery,
    PendingLogoutRequest, PendingLogoutRequestSnapshot, PendingManageNameIdRequest,
    PendingManageNameIdRequestSnapshot, ReceiveNameIdManagement, ReplayPolicy,
    RespondNameIdManagement, RespondSlo, SamlError, SamlValidationContext, ServiceProvider,
    SessionIndex, SloEndpoint, SoapChannel, SoapRequest, SpConfig, SpDescriptor, SsoEndpoint,
    StartNameIdManagement, StartSlo, StartSso, Status,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const IDP_NIM_URL: &str = "https://idp.example.com/nameid";
const SOAP_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const Y2001: u64 = 978_307_200;

fn at(unix_seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(unix_seconds)
}

fn whole_seconds_from_now(seconds: u64) -> Result<SystemTime, Box<dyn std::error::Error>> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    Ok(at(now.as_secs() + seconds))
}

fn sp(lifetime: Option<MetadataLifetime>) -> Result<saml_rs::ServiceProvider, SamlError> {
    let builder = SpConfig::builder(
        EntityId::try_new(SP_ENTITY_ID)?,
        AcsEndpoint::post("https://sp.example.com/acs")?.with_default(),
    );
    let builder = match lifetime {
        Some(lifetime) => builder.metadata_lifetime(lifetime),
        None => builder,
    };
    Ok(ServiceProvider::new(builder.build()?))
}

fn idp(lifetime: Option<MetadataLifetime>) -> Result<saml_rs::IdentityProvider, SamlError> {
    let builder = IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::post("https://idp.example.com/sso")?,
    )
    .artifact_resolution_service(ArtifactResolutionService::new(
        0,
        EndpointUrl::try_new("https://idp.example.com/artifact")?,
    ))
    .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(
        IDP_NIM_URL,
    )?))
    .name_id_format(NameIdFormat::Persistent);
    let builder = match lifetime {
        Some(lifetime) => builder.metadata_lifetime(lifetime),
        None => builder,
    };
    Ok(IdentityProvider::new(builder.build()?))
}

fn idp_descriptor(idp: &saml_rs::IdentityProvider) -> Result<IdpDescriptor, SamlError> {
    IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )
}

fn sp_descriptor(sp: &saml_rs::ServiceProvider) -> Result<SpDescriptor, SamlError> {
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )
}

fn soap_name_id_sp_descriptor(sp: &saml_rs::ServiceProvider) -> Result<SpDescriptor, SamlError> {
    let metadata = sp.metadata_xml().replacen(
        "<AssertionConsumerService",
        &format!(
            r#"<ManageNameIDService Binding="{SOAP_BINDING}" Location="https://sp.example.com/nameid"/><AssertionConsumerService"#
        ),
        1,
    );
    SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &metadata,
        MetadataTrustPolicy::Unverified,
    )
}

fn sp_terminate_request() -> Result<String, SamlError> {
    let xml = format!(
        r#"<samlp:ManageNameIDRequest xmlns:samlp="{PROTOCOL}" xmlns:saml="{ASSERTION}" ID="_sp_manage_request" Version="2.0" IssueInstant="2024-01-01T00:00:00Z" Destination="{IDP_NIM_URL}"><saml:Issuer>{SP_ENTITY_ID}</saml:Issuer><saml:NameID Format="{PERSISTENT}" NameQualifier="{IDP_ENTITY_ID}" SPNameQualifier="{SP_ENTITY_ID}">current-value</saml:NameID><samlp:Terminate/></samlp:ManageNameIDRequest>"#
    );
    Ok(
        SoapRequest::try_new(EndpointUrl::try_new(IDP_NIM_URL)?, &xml)?
            .envelope()
            .to_string(),
    )
}

fn artifact_message() -> String {
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="{PROTOCOL}" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"/>"#
    )
}

fn is_valid_until_error<T>(result: &Result<T, SamlError>) -> bool {
    matches!(
        result,
        Err(SamlError::TimeWindowInvalid {
            field: TimeWindowField::MetadataValidUntil,
            ..
        })
    )
}

fn posted_authn_request(
    sp: &saml_rs::ServiceProvider,
    idp: &saml_rs::IdentityProvider,
) -> Result<Inbound<AuthnRequest>, Box<dyn std::error::Error>> {
    let started = sp.start_sso(&idp_descriptor(idp)?, StartSso::post())?;
    let OutboundDelivery::PostForm(form) = started.outbound.delivery() else {
        return Err("expected an HTTP-POST AuthnRequest".into());
    };
    Ok(Inbound::post(form.fields().to_vec()))
}

#[test]
fn start_sso_compares_valid_until_with_the_provider_clock() -> Result<(), Box<dyn std::error::Error>>
{
    let valid_until = whole_seconds_from_now(3600)?;
    let descriptor = idp_descriptor(&idp(Some(MetadataLifetime::ValidUntil(valid_until)))?)?;
    let sp_at = |now| sp(None).map(|sp| sp.with_clock(move || now));

    sp_at(valid_until - Duration::from_secs(1))?.start_sso(&descriptor, StartSso::post())?;
    let at_valid_until = sp_at(valid_until)?.start_sso(&descriptor, StartSso::post());

    assert!(is_valid_until_error(&at_valid_until));
    Ok(())
}

#[test]
fn receive_sso_compares_valid_until_with_the_context_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let valid_until = whole_seconds_from_now(3600)?;
    let sp = sp(Some(MetadataLifetime::ValidUntil(valid_until)))?;
    let idp = idp(None)?;
    let descriptor = sp_descriptor(&sp)?;
    let context = |now| SamlValidationContext::new(now, ReplayPolicy::NoCache);

    idp.receive_sso(
        &descriptor,
        posted_authn_request(&sp, &idp)?,
        context(valid_until - Duration::from_secs(1)),
    )?;
    let at_valid_until = idp.receive_sso(
        &descriptor,
        posted_authn_request(&sp, &idp)?,
        context(valid_until),
    );

    assert!(is_valid_until_error(&at_valid_until));
    Ok(())
}

#[test]
fn resolve_artifact_compares_valid_until_with_the_context_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    let valid_until = whole_seconds_from_now(3600)?;
    let idp = idp(Some(MetadataLifetime::ValidUntil(valid_until)))?;
    let sp = sp(None)?;
    let descriptor = idp_descriptor(&idp)?;
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
    let artifact = idp.issue_artifact(
        &soap_name_id_sp_descriptor(&sp)?,
        &artifact_message(),
        0,
        &mut issued,
    )?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let context = |now| SamlValidationContext::new(now, ReplayPolicy::NoCache);

    sp.resolve_artifact(
        &descriptor,
        &artifact,
        channel,
        context(valid_until - Duration::from_secs(1)),
    )?;
    let at_valid_until = sp.resolve_artifact(&descriptor, &artifact, channel, context(valid_until));

    assert!(is_valid_until_error(&at_valid_until));
    Ok(())
}

#[test]
fn soap_artifact_and_name_id_flows_refuse_metadata_at_valid_until(
) -> Result<(), Box<dyn std::error::Error>> {
    let valid_until = whole_seconds_from_now(3600)?;
    let expiring = Some(MetadataLifetime::ValidUntil(valid_until));
    let expiring_sp = soap_name_id_sp_descriptor(&sp(expiring)?)?;
    let expiring_idp = idp_descriptor(&idp(expiring)?)?;
    let idp_at_expiry = idp(None)?.with_clock(move || valid_until);
    let at_expiry = || SamlValidationContext::new(valid_until, ReplayPolicy::NoCache);
    let sp = sp(None)?;
    let idp = idp(None)?;
    let current_sp = soap_name_id_sp_descriptor(&sp)?;
    let current_idp = idp_descriptor(&idp)?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let now = || SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache);
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
    let artifact = idp.issue_artifact(&current_sp, &artifact_message(), 0, &mut issued)?;
    let resolve_envelope = sp
        .resolve_artifact(&current_idp, &artifact, channel, now())?
        .request()
        .envelope()
        .to_string();
    let NameIdManagementReceipt::Request(name_id_request) =
        idp.receive_name_id_management(&current_sp, &sp_terminate_request()?, channel, now())?
    else {
        return Err("the name identifier management request was refused".into());
    };

    let results = [
        (
            "issue_artifact",
            idp_at_expiry
                .issue_artifact(&expiring_sp, &artifact_message(), 0, &mut issued)
                .map(drop),
        ),
        (
            "answer_artifact_resolve",
            idp_at_expiry
                .answer_artifact_resolve(
                    &expiring_sp,
                    &resolve_envelope,
                    &EndpointUrl::try_new("https://idp.example.com/artifact")?,
                    &mut issued,
                    channel,
                )
                .map(drop),
        ),
        (
            "resolve_artifact",
            sp.resolve_artifact(&expiring_idp, &artifact, channel, at_expiry())
                .map(drop),
        ),
        (
            "start_name_id_management",
            idp_at_expiry
                .start_name_id_management(
                    &expiring_sp,
                    &NameId::new("current-value"),
                    &NameIdChange::Terminate,
                    IdentifierEncryptionPolicy::PlaintextIdentifiers,
                    channel,
                )
                .map(drop),
        ),
        (
            "receive_name_id_management",
            idp.receive_name_id_management(
                &expiring_sp,
                &sp_terminate_request()?,
                channel,
                at_expiry(),
            )
            .map(drop),
        ),
        (
            "respond_name_id_management",
            idp_at_expiry
                .respond_name_id_management(&expiring_sp, &name_id_request, &Status::success())
                .map(drop),
        ),
    ];

    for (flow, result) in results {
        assert!(is_valid_until_error(&result), "{flow}: {result:?}");
    }
    Ok(())
}

#[test]
fn only_the_selected_metadata_path_can_shorten_refresh() -> Result<(), Box<dyn std::error::Error>> {
    let xml = format!(
        r#"
    <EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ext="urn:example" cacheDuration="PT4H">
      <EntitiesDescriptor cacheDuration="PT3H">
        <EntityDescriptor entityID="{IDP_ENTITY_ID}" cacheDuration="PT2H">
          <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" cacheDuration="PT5H"/>
          <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" cacheDuration="PT1H"/>
          <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" cacheDuration="PT6H"/>
          <SPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" ext:cacheDuration="PT1S"/>
        </EntityDescriptor>
      </EntitiesDescriptor>
    </EntitiesDescriptor>"#
    );
    let parse = |xml: &str| {
        saml_rs::MetadataAggregate::from_xml(
            xml,
            MetadataTrustPolicy::Unverified,
            saml_rs::XmlLimits::default(),
        )
    };
    let entity = EntityId::try_new(IDP_ENTITY_ID)?;
    let aggregate = parse(&xml)?;
    let retrieved = at(Y2001);
    assert_eq!(
        aggregate.idp_descriptor(&entity)?.refresh_at(retrieved)?,
        Some(at(Y2001 + 3600))
    );
    assert_eq!(
        aggregate.sp_descriptor(&entity)?.refresh_at(retrieved)?,
        Some(at(Y2001 + 7200))
    );
    for group in ["PT3H", "PT4H"] {
        let aggregate = parse(&xml.replace(group, "PT30M"))?;
        assert_eq!(
            aggregate.idp_descriptor(&entity)?.refresh_at(retrieved)?,
            Some(at(Y2001 + 1800))
        );
    }
    let malformed = parse(&xml.replace("PT1H", "bad"))?.idp_descriptor(&entity)?;
    assert!(matches!(
        malformed.deadlines(retrieved),
        Err(SamlError::Invalid(_))
    ));
    assert_eq!(malformed.effective_valid_until()?, None);
    assert!(matches!(
        malformed.refresh_at(retrieved),
        Err(SamlError::Invalid(_))
    ));
    let unconstrained = parse(&xml.replace("cacheDuration=", "other="))?.sp_descriptor(&entity)?;
    assert_eq!(unconstrained.refresh_at(retrieved)?, None);
    Ok(())
}

#[test]
fn failed_refresh_keeps_the_original_deadlines() -> Result<(), Box<dyn std::error::Error>> {
    let retrieved = at(Y2001);
    let expires = at(Y2001 + 86_400);
    let peer = idp(Some(MetadataLifetime::ValidUntilAndCacheDuration {
        valid_until: expires,
        cache_duration: Duration::from_secs(3600),
    }))?;
    let xml = peer.metadata_xml().replace("PT3600S", "PT1H");
    let import = |xml: &str| {
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            xml,
            MetadataTrustPolicy::Unverified,
        )
    };
    let descriptor = import(&xml)?;
    let refresh = at(Y2001 + 3600);
    assert_eq!(
        descriptor.refresh_at(expires - Duration::from_secs(60))?,
        Some(expires)
    );
    assert_eq!(descriptor.refresh_at(retrieved)?, Some(refresh));
    let replacement = import("<broken/>");
    assert!(matches!(replacement, Err(SamlError::MissingMetadata(_))));
    let cached = replacement.unwrap_or(descriptor);
    assert_eq!(cached.refresh_at(retrieved)?, Some(refresh));
    assert_eq!(cached.effective_valid_until()?, Some(expires));
    let dates = cached.deadlines(retrieved)?;
    assert_eq!(dates.refresh_at, Some(refresh));
    assert_eq!(dates.effective_valid_until, Some(expires));
    sp(None)?
        .with_clock(move || refresh)
        .start_sso(&cached, StartSso::post())?;
    assert!(is_valid_until_error(
        &sp(None)?
            .with_clock(move || expires)
            .start_sso(&cached, StartSso::post())
    ));
    Ok(())
}

#[test]
fn an_elapsed_cache_duration_leaves_metadata_usable() -> Result<(), Box<dyn std::error::Error>> {
    let sp = sp(Some(MetadataLifetime::CacheDuration(Duration::from_secs(
        1,
    ))))?;
    let idp = idp(None)?;
    let descriptor = sp_descriptor(&sp)?;
    assert_eq!(descriptor.root_valid_until()?, None);
    assert_eq!(descriptor.effective_valid_until()?, None);
    let a_day_later = SystemTime::now() + Duration::from_secs(86_400);

    idp.receive_sso(
        &descriptor,
        posted_authn_request(&sp, &idp)?,
        SamlValidationContext::new(a_day_later, ReplayPolicy::NoCache),
    )?;
    Ok(())
}

#[test]
fn import_checks_only_unqualified_valid_until() -> Result<(), Box<dyn std::error::Error>> {
    let import = |entity_attrs: &str, role_attrs: &str| {
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ext="urn:example:extension" entityID="{IDP_ENTITY_ID}" {entity_attrs}><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" {role_attrs}><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>"#
        );
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            &xml,
            MetadataTrustPolicy::Unverified,
        )
    };

    let extension = r#"ext:validUntil="publisher-defined""#;
    let valid = r#"validUntil="2030-01-01T00:00:00Z""#;
    let malformed = r#"validUntil="2001-01-01T00:00:00""#;
    import(extension, &format!("{extension} {valid}"))?;
    assert!(is_valid_until_error(&import(
        &format!("{extension} {malformed}"),
        extension
    )));
    Ok(())
}

fn browser_facades(
    valid_until: SystemTime,
) -> Result<(saml_rs::ServiceProvider, saml_rs::IdentityProvider), SamlError> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .slo_endpoint(SloEndpoint::redirect("https://sp.example.com/slo")?)
        .manage_name_id_redirect_service(EndpointUrl::try_new("https://sp.example.com/nameid")?)
        .metadata_lifetime(MetadataLifetime::ValidUntil(valid_until))
        .credentials(signing_credentials())
        .build()?,
    );
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .slo_endpoint(SloEndpoint::redirect("https://idp.example.com/slo")?)
        .manage_name_id_service(ManageNameIdService::redirect(EndpointUrl::try_new(
            IDP_NIM_URL,
        )?))
        .metadata_lifetime(MetadataLifetime::ValidUntil(valid_until))
        .credentials(signing_credentials())
        .build()?,
    );
    Ok((sp, idp))
}

fn redirect_query<Message>(outbound: &Outbound<Message>) -> Result<String, SamlError> {
    let url = outbound.redirect_url()?;
    let (_, query) = url
        .split_once('?')
        .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
    Ok(query.to_string())
}

#[test]
fn browser_peer_outbound_operations_check_expiry_at_the_provider_clock_before_flow_validation(
) -> Result<(), Box<dyn std::error::Error>> {
    let valid_until = whole_seconds_from_now(3600)?;
    let (sp, idp) = browser_facades(valid_until)?;
    let current_sp = sp_descriptor(&sp)?;
    let current_idp = idp_descriptor(&idp)?;
    let (sp_at_expiry, idp_at_expiry) = browser_facades(valid_until)?;
    let sp_at_expiry = sp_at_expiry.with_clock(move || valid_until);
    let idp_at_expiry = idp_at_expiry.with_clock(move || valid_until);
    let now = || SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache);
    let name_id = NameId::new("alice").with_format(NameIdFormat::EmailAddress);
    let subject =
        LogoutSubject::new(name_id.clone()).with_session_index(SessionIndex::try_new("_session")?);
    let started = sp.start_slo(&current_idp, &subject, StartSlo::redirect())?;
    let logout = idp.receive_slo(
        &current_sp,
        Inbound::redirect(redirect_query(&started.outbound)?),
        now(),
    )?;
    let started = sp.start_name_id_management_redirect(
        &current_idp,
        &name_id,
        &NameIdChange::Terminate,
        StartNameIdManagement::new(),
    )?;
    let NameIdManagementReceipt::Request(manage) = idp.receive_name_id_management_redirect(
        &current_sp,
        Inbound::redirect(redirect_query(&started.outbound)?),
        ReceiveNameIdManagement::new(),
        now(),
    )?
    else {
        return Err("the name identifier management request was refused".into());
    };
    let results = [
        (
            "SP start_slo",
            sp_at_expiry
                .start_slo(&current_idp, &subject, StartSlo::soap())
                .map(drop),
        ),
        (
            "IdP start_slo",
            idp_at_expiry
                .start_slo(&current_sp, &subject, StartSlo::soap())
                .map(drop),
        ),
        (
            "SP respond_slo",
            sp_at_expiry
                .respond_slo(
                    &current_idp,
                    &logout,
                    &Status::success(),
                    RespondSlo::soap(),
                )
                .map(drop),
        ),
        (
            "IdP respond_slo",
            idp_at_expiry
                .respond_slo(&current_sp, &logout, &Status::success(), RespondSlo::soap())
                .map(drop),
        ),
        (
            "SP start_name_id_management_redirect",
            sp_at_expiry
                .start_name_id_management_redirect(
                    &current_idp,
                    &NameId::new("transient").with_format(NameIdFormat::Transient),
                    &NameIdChange::Terminate,
                    StartNameIdManagement::new(),
                )
                .map(drop),
        ),
        (
            "IdP start_name_id_management_redirect",
            idp_at_expiry
                .start_name_id_management_redirect(
                    &current_sp,
                    &NameId::new("transient").with_format(NameIdFormat::Transient),
                    &NameIdChange::Terminate,
                    StartNameIdManagement::new(),
                )
                .map(drop),
        ),
        (
            "SP respond_name_id_management_redirect",
            sp_at_expiry
                .respond_name_id_management_redirect(
                    &current_idp,
                    &manage,
                    &Status::success(),
                    RespondNameIdManagement::new(),
                )
                .map(drop),
        ),
        (
            "IdP respond_name_id_management_redirect",
            idp_at_expiry
                .respond_name_id_management_redirect(
                    &current_sp,
                    &manage,
                    &Status::success(),
                    RespondNameIdManagement::new(),
                )
                .map(drop),
        ),
    ];
    for (operation, result) in results {
        assert!(is_valid_until_error(&result), "{operation}: {result:?}");
    }
    Ok(())
}

#[test]
fn browser_peer_inbound_operations_use_context_clock_and_check_expiry_first(
) -> Result<(), Box<dyn std::error::Error>> {
    let wrong_peer = EntityId::try_new("https://other.example.com/metadata")?;
    let logout_pending = PendingLogoutRequest::from_snapshot(PendingLogoutRequestSnapshot::new(
        "_logout",
        wrong_peer.as_str(),
        "redirect",
    ))?;
    let manage_pending = PendingManageNameIdRequest::from_snapshot(
        PendingManageNameIdRequestSnapshot::new("_manage", wrong_peer.as_str()),
    )?;
    for valid_until in [at(Y2001), whole_seconds_from_now(3600)?] {
        let (sp, idp) = browser_facades(valid_until)?;
        let sp_peer = sp_descriptor(&sp)?;
        let idp_peer = idp_descriptor(&idp)?;
        for now in [valid_until - Duration::from_secs(1), valid_until] {
            let validation = || SamlValidationContext::new(now, ReplayPolicy::NoCache);
            let received_slo = [
                (
                    "SP receive_slo",
                    sp.receive_slo(&idp_peer, Inbound::post(vec![]), validation())
                        .map(drop),
                ),
                (
                    "IdP receive_slo",
                    idp.receive_slo(&sp_peer, Inbound::post(vec![]), validation())
                        .map(drop),
                ),
            ];
            for (operation, result) in received_slo {
                if now == valid_until {
                    assert!(is_valid_until_error(&result), "{operation}: {result:?}");
                } else {
                    assert!(
                        matches!(result, Err(SamlError::MissingMetadata(ref field)) if field == "SingleLogoutService"),
                        "{operation}: {result:?}"
                    );
                }
            }
            let received_manage = [
                (
                    "SP receive_name_id_management_redirect",
                    sp.receive_name_id_management_redirect(
                        &idp_peer,
                        Inbound::redirect(""),
                        ReceiveNameIdManagement::new(),
                        validation(),
                    )
                    .map(drop),
                ),
                (
                    "IdP receive_name_id_management_redirect",
                    idp.receive_name_id_management_redirect(
                        &sp_peer,
                        Inbound::redirect(""),
                        ReceiveNameIdManagement::new(),
                        validation(),
                    )
                    .map(drop),
                ),
            ];
            for (operation, result) in received_manage {
                if now == valid_until {
                    assert!(is_valid_until_error(&result), "{operation}: {result:?}");
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(SamlError::MissingBindingParameter {
                                name: "SAMLRequest",
                                ..
                            })
                        ),
                        "{operation}: {result:?}"
                    );
                }
            }
            let finished = [
                (
                    "SP finish_slo",
                    sp.finish_slo(
                        &idp_peer,
                        &logout_pending,
                        Inbound::redirect(""),
                        validation(),
                    )
                    .map(drop),
                ),
                (
                    "IdP finish_slo",
                    idp.finish_slo(
                        &sp_peer,
                        &logout_pending,
                        Inbound::redirect(""),
                        validation(),
                    )
                    .map(drop),
                ),
                (
                    "SP finish_name_id_management_redirect",
                    sp.finish_name_id_management_redirect(
                        &idp_peer,
                        &manage_pending,
                        Inbound::redirect(""),
                        validation(),
                    )
                    .map(drop),
                ),
                (
                    "IdP finish_name_id_management_redirect",
                    idp.finish_name_id_management_redirect(
                        &sp_peer,
                        &manage_pending,
                        Inbound::redirect(""),
                        validation(),
                    )
                    .map(drop),
                ),
            ];
            for (operation, result) in finished {
                if now == valid_until {
                    assert!(is_valid_until_error(&result), "{operation}: {result:?}");
                } else {
                    assert!(
                        matches!(result, Err(SamlError::IssuerMismatch { .. })),
                        "{operation}: {result:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn aggregate_expiry_depends_on_the_selected_roles() -> Result<(), Box<dyn std::error::Error>> {
    let xml = format!(
        r#"
    <EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2001-01-04T00:00:00Z">
      <EntitiesDescriptor validUntil="2001-01-02T00:00:00Z">
        <EntityDescriptor entityID="{IDP_ENTITY_ID}">
          <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" validUntil="2001-01-03T00:00:00Z">
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
          </IDPSSODescriptor>
          <IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" validUntil="2001-01-01T00:00:00.500Z">
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
          </IDPSSODescriptor>
          <SPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" validUntil="2001-01-03T00:00:00Z">
            <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0"/>
          </SPSSODescriptor>
        </EntityDescriptor>
      </EntitiesDescriptor>
    </EntitiesDescriptor>"#
    );
    let aggregate = saml_rs::MetadataAggregate::from_xml(
        &xml,
        MetadataTrustPolicy::Unverified,
        saml_rs::XmlLimits::default(),
    )?;
    let entity = EntityId::try_new(IDP_ENTITY_ID)?;
    let idp = aggregate.idp_descriptor(&entity)?;
    let sp = aggregate.sp_descriptor(&entity)?;
    let root = Some(at(Y2001 + 3 * 86_400));
    assert_eq!(aggregate.root_valid_until()?, root);
    assert_eq!(idp.root_valid_until()?, root);
    assert_eq!(sp.root_valid_until()?, root);
    assert_eq!(
        idp.effective_valid_until()?,
        Some(at(Y2001) + Duration::from_millis(500))
    );
    assert_eq!(sp.effective_valid_until()?, Some(at(Y2001 + 86_400)));
    assert_eq!(sp.refresh_at(at(Y2001))?, Some(at(Y2001 + 86_400)));
    let dates = sp.deadlines(at(Y2001))?;
    assert_eq!(dates.refresh_at, Some(at(Y2001 + 86_400)));
    assert_eq!(dates.effective_valid_until, Some(at(Y2001 + 86_400)));
    Ok(())
}

#[test]
fn a_deadline_must_be_exact_on_the_callers_platform() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2001-01-01T00:00:00.000000001Z"/>"#;
    let aggregate = saml_rs::MetadataAggregate::from_xml(
        xml,
        MetadataTrustPolicy::Unverified,
        saml_rs::XmlLimits::default(),
    )?;
    let midnight = at(Y2001);
    let tick = Duration::from_nanos(1);
    let expected = midnight + tick;
    if expected.duration_since(midnight)? == tick {
        assert_eq!(aggregate.root_valid_until()?, Some(expected));
    } else {
        assert!(is_valid_until_error(&aggregate.root_valid_until()));
    }
    Ok(())
}

#[test]
fn mdq_binds_the_request_to_one_path_segment() -> Result<(), SamlError> {
    assert!(matches!(
        saml_rs::MdqFederation::new("https://fed.example/?q=1", &[], Duration::from_secs(600)),
        Err(SamlError::Invalid(_))
    ));
    let query = |id: &str| {
        saml_rs::MdqResolver::new(
            "https://fed.example/mdq/",
            EntityId::try_new(id)?,
            &[],
            Duration::from_secs(600),
        )
    };
    assert_eq!(
        query("https://sp.example/a%2F+b c?q#é")?.request_url(),
        "https://fed.example/mdq/entities/https%3A%2F%2Fsp.example%2Fa%252F%2Bb%20c%3Fq%23%C3%A9"
    );
    for id in [".", ".."] {
        assert!(matches!(query(id), Err(SamlError::Invalid(_))));
    }
    Ok(())
}

#[test]
fn mdq_reuses_only_verified_fresh_metadata() -> Result<(), Box<dyn std::error::Error>> {
    use saml_rs::{CertificatePem, MdqFederation, PrivateKeyPem, X509Credential};
    let pins = [CertificatePem::new(include_str!(
        "fixtures/key/idp/cert.cer"
    ))];
    let publisher = X509Credential::new(
        pins[0].clone(),
        PrivateKeyPem::new(include_str!(
            "fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    );
    let now = whole_seconds_from_now(0)?;
    let expires = now + Duration::from_secs(600);
    let federation = MdqFederation::new("https://fed.example", &pins, Duration::from_secs(600))?;
    let mut query = federation.resolver(EntityId::try_new(IDP_ENTITY_ID)?)?;
    let mut service = federation.resolver(EntityId::try_new(SP_ENTITY_ID)?)?;
    let peer = idp(Some(MetadataLifetime::ValidUntilAndCacheDuration {
        valid_until: expires,
        cache_duration: Duration::from_secs(60),
    }))?;
    let xml = peer.signed_metadata_xml(&publisher)?;
    assert!(matches!(
        service.import_idp(&xml, now),
        Err(SamlError::Invalid(_))
    ));
    assert!(matches!(
        query.import_idp(peer.metadata_xml(), now),
        Err(SamlError::SignatureMissing)
    ));
    assert!(query.cached_idp(now).is_none());
    query.import_idp(&xml, now)?;
    assert!(service.cached_idp(now).is_none());
    let fresh = federation.resolver(EntityId::try_new(IDP_ENTITY_ID)?)?;
    assert!(fresh.cached_idp(now).is_none());
    let sp_xml =
        sp(Some(MetadataLifetime::ValidUntil(expires)))?.signed_metadata_xml(&publisher)?;
    service.import_sp(&sp_xml, now)?;
    let later = now + Duration::from_secs(59);
    assert!(matches!(
        query.import_idp(
            &xml.replace("idp.example.com/sso", "other.example.com/sso"),
            later
        ),
        Err(SamlError::SignatureVerification { .. })
    ));
    assert!(query.cached_idp(later).is_some());
    assert!(query.cached_sp(later).is_none());
    assert!(query.cached_idp(now + Duration::from_secs(60)).is_none());
    assert!(is_valid_until_error(&query.import_idp(&xml, expires)));
    let immediate = idp(Some(MetadataLifetime::ValidUntilAndCacheDuration {
        valid_until: expires,
        cache_duration: Duration::ZERO,
    }))?
    .signed_metadata_xml(&publisher)?;
    query.import_idp(&immediate, now)?;
    assert!(query.cached_idp(now).is_none());
    assert!(service.cached_sp(later).is_some());
    assert!(service.cached_sp(expires).is_none());
    assert!(matches!(
        service.import_sp(&sp_xml, now - Duration::from_secs(1)),
        Err(SamlError::MetadataRootValidUntilRefused {
            reason: saml_rs::RootValidUntilReason::BeyondMaxValidity,
            ..
        })
    ));
    Ok(())
}
