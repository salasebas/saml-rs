#[path = "provider_tls.rs"]
mod provider_tls;

use super::*;
use saml_rs::{
    ArtifactDelivery, ArtifactResolutionService, CommonDomainCookieLifetime, DeliveredArtifact,
    IdentifierEncryptionPolicy, Inbound, IssuedArtifacts, ManageNameIdService, MetadataAggregate,
    NameIdChange, NameIdManagementReceipt, Outbound, RememberIdentityProvider, RespondSlo,
    RespondSso, SoapBodyElement, SoapChannel, SoapResponse, SsoResponseBinding, StartSlo, StartSso,
    XmlLimits,
};

fn redirect_query<Message>(
    message: &Outbound<Message>,
) -> Result<&str, Box<dyn std::error::Error>> {
    Ok(message
        .redirect_url()?
        .split_once('?')
        .ok_or("missing query")?
        .1)
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn apply_sp_alias(request: &saml_rs::ManageNameIdRequest) -> Result<NameId, &'static str> {
    let NameIdChange::NewId(alias) = request.change() else {
        return Err("expected an SP alias change");
    };
    Ok(request.name_id().clone().with_sp_provided_id(alias))
}

fn assert_soap_alias(root: Node<'_, '_>) {
    let identifier = root
        .children()
        .find(|node| node.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "NameID")));
    assert_eq!(
        identifier.and_then(|node| node.text()),
        Some("current-value")
    );
    assert_eq!(
        identifier.and_then(|node| node.attribute("SPProvidedID")),
        Some("sp-alias")
    );
}

enum Mode {
    Lite,
    Full,
}

struct Providers {
    parties: Parties,
    sp_cache: InMemoryReplayCache,
    idp_cache: InMemoryReplayCache,
}

impl Providers {
    fn new(mode: Mode) -> Result<Self, SamlError> {
        let (sp, idp) = Self::builders(mode)?;
        Self::build(sp, idp)
    }

    fn builders(mode: Mode) -> Result<(saml_rs::SpConfigBuilder, IdpConfigBuilder), SamlError> {
        let mut sp = SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post("https://sp.example.com/acs/post")?.with_default(),
        )
        .acs_endpoint(AcsEndpoint::artifact(
            "https://sp.example.com/acs/artifact",
        )?)
        .paos_acs(EndpointUrl::try_new(SP_ACS)?, 7)
        .slo_endpoint(SloEndpoint::redirect("https://sp.example.com/slo")?)
        .name_id_format(NameIdFormat::EmailAddress)
        .credentials(common::signing_credentials());
        let mut idp = IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::redirect("https://idp.example.com/sso")?,
        )
        .soap_sso(EndpointUrl::try_new(IDP_SOAP)?)
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new("https://idp.example.com/artifact")?,
        ))
        .slo_endpoint(SloEndpoint::redirect("https://idp.example.com/slo")?)
        .credentials(credentials());
        if matches!(mode, Mode::Full) {
            sp = sp
                .slo_endpoint(SloEndpoint::soap("https://sp.example.com/slo/soap")?)
                .manage_name_id_redirect_service(EndpointUrl::try_new(
                    "https://sp.example.com/manage",
                )?);
            idp = idp
                .slo_endpoint(SloEndpoint::soap("https://idp.example.com/slo/soap")?)
                .manage_name_id_service(ManageNameIdService::redirect(EndpointUrl::try_new(
                    "https://idp.example.com/manage",
                )?))
                .manage_name_id_service(ManageNameIdService::soap(EndpointUrl::try_new(
                    "https://idp.example.com/nameid",
                )?));
        }
        Ok((sp, idp))
    }

    fn build(sp: saml_rs::SpConfigBuilder, idp: IdpConfigBuilder) -> Result<Self, SamlError> {
        let sp = ServiceProvider::new(sp.build()?);
        let idp = IdentityProvider::new(idp.build()?);
        let sp_peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let idp_peer = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        Ok(Self {
            parties: (sp, idp, sp_peer, idp_peer),
            sp_cache: InMemoryReplayCache::new(),
            idp_cache: InMemoryReplayCache::new(),
        })
    }

    fn post_login_and_sp_logout(&mut self) -> TestResult {
        let (sp, idp, sp_peer, idp_peer) = &self.parties;
        let started = sp.start_sso(idp_peer, StartSso::redirect())?;
        let request = idp.receive_sso(
            sp_peer,
            Inbound::redirect(redirect_query(&started.outbound)?),
            validation(&mut self.idp_cache),
        )?;
        let response = idp.respond_sso(
            sp_peer,
            &request,
            SsoAssertion::new(principal(), SystemTime::now()),
            RespondSso::post(),
        )?;
        let session = sp.finish_sso(
            idp_peer,
            &started.pending,
            Inbound::post(response.post_form()?.fields().to_vec()),
            validation(&mut self.sp_cache),
        )?;
        let subject = session
            .logout_subject()
            .ok_or("missing POST logout subject")?;
        assert_eq!(subject.name_id(), &principal());
        let cookie = idp.common_domain_cookie(RememberIdentityProvider::new(
            "example.com",
            CommonDomainCookieLifetime::Session,
        ))?;
        let metadata = idp.metadata_xml();
        let entity = &metadata[Document::parse(metadata)?.root_element().range()];
        let peers = MetadataAggregate::from_xml(
            &format!(
                r#"<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">{entity}</EntitiesDescriptor>"#
            ),
            MetadataTrustPolicy::Unverified,
            XmlLimits::default(),
        )?;
        let suggested = sp
            .suggested_idp_from_cookie(&[cookie.value()], &peers)
            .ok_or("no IdP discovered")?;
        assert_eq!(suggested.entity_id(), session.issuer());
        let logout = sp.start_slo(idp_peer, &subject, StartSlo::redirect())?;
        let received = idp.receive_slo(
            sp_peer,
            Inbound::redirect(redirect_query(&logout.outbound)?),
            validation(&mut self.idp_cache),
        )?;
        assert_eq!(received.message().name_id(), Some(subject.name_id()));
        assert_eq!(
            received.message().session_indexes(),
            subject.session_indexes()
        );
        let reply = idp.respond_slo(
            sp_peer,
            &received,
            &Status::success(),
            RespondSlo::redirect(),
        )?;
        let completed = sp.finish_slo(
            idp_peer,
            &logout.pending,
            Inbound::redirect(redirect_query(&reply)?),
            validation(&mut self.sp_cache),
        )?;
        assert_eq!(completed.status(), &Status::success());
        Ok(())
    }

    fn artifact_login_and_idp_logout(&mut self) -> TestResult {
        let (sp, idp, sp_peer, idp_peer) = &self.parties;
        let started = sp.start_sso(
            idp_peer,
            StartSso::redirect().response_binding(SsoResponseBinding::Artifact),
        )?;
        let request = idp.receive_sso(
            sp_peer,
            Inbound::redirect(redirect_query(&started.outbound)?),
            validation(&mut self.idp_cache),
        )?;
        let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
        let response = idp.respond_sso_artifact(
            sp_peer,
            &request,
            SsoAssertion::new(principal(), SystemTime::now()),
            RespondSso::artifact(ArtifactDelivery::redirect(0)),
            &mut issued,
        )?;
        let delivery = DeliveredArtifact::from_query(redirect_query(&response)?)?;
        let resolution = sp.resolve_artifact(
            idp_peer,
            delivery.artifact(),
            SoapChannel::mutually_authenticated_confidential(),
            validation(&mut self.sp_cache),
        )?;
        let answer = idp.answer_artifact_resolve(
            sp_peer,
            resolution.request().envelope(),
            resolution.request().endpoint(),
            &mut issued,
            SoapChannel::mutually_authenticated_confidential(),
        )?;
        let resolved = resolution.finish(answer.response().envelope())?;
        let session = sp.finish_sso(
            idp_peer,
            &started.pending,
            Inbound::artifact(delivery, resolved),
            validation(&mut self.sp_cache),
        )?;
        let subject = session
            .logout_subject()
            .ok_or("missing artifact logout subject")?;
        assert_eq!(subject.name_id(), &principal());
        let logout = idp.start_slo(sp_peer, &subject, StartSlo::redirect())?;
        let received = sp.receive_slo(
            idp_peer,
            Inbound::redirect(redirect_query(&logout.outbound)?),
            validation(&mut self.sp_cache),
        )?;
        assert!(received.matches_sp_session(session.issuer(), &subject));
        let reply = sp.respond_slo(
            idp_peer,
            &received,
            &Status::success(),
            RespondSlo::redirect(),
        )?;
        let completed = idp.finish_slo(
            sp_peer,
            &logout.pending,
            Inbound::redirect(redirect_query(&reply)?),
            validation(&mut self.idp_cache),
        )?;
        assert_eq!(completed.status(), &Status::success());
        Ok(())
    }

    fn paos_login(&mut self) -> Result<saml_rs::SsoSession, Box<dyn std::error::Error>> {
        let (sp, idp, sp_peer, idp_peer) = &self.parties;
        let endpoint = EndpointUrl::try_new(IDP_SOAP)?;
        let started = sp
            .identity_provider(idp_peer)
            .start_paos_login(StartPaosSso::new(endpoint.clone()))?;
        let (client, request) =
            enhanced_client_takes_authn_request(started.http_response.envelope())?;
        let peer = idp.service_provider(sp_peer);
        let received =
            peer.receive_paos_login(&request, &endpoint, validation(&mut self.idp_cache))?;
        let answer =
            peer.respond_paos_login(&received, SsoAssertion::new(principal(), SystemTime::now()))?;
        let response = enhanced_client_takes_response(&client, answer.envelope())?;
        let session = sp.identity_provider(idp_peer).finish_paos_login(
            &started.pending,
            &response,
            validation(&mut self.sp_cache),
        )?;
        assert_eq!(session.name_id(), Some(&principal()));
        Ok(session)
    }

    fn soap_logout(&mut self) -> TestResult {
        let first = self.paos_login()?;
        let second = self.paos_login()?;
        let (sp, idp, sp_peer, idp_peer) = &self.parties;
        let subject = first
            .logout_subject()
            .ok_or("missing first logout subject")?;
        let logout = sp.start_slo(idp_peer, &subject, StartSlo::soap())?;
        let received = idp.receive_slo(
            sp_peer,
            Inbound::soap(
                logout.outbound.soap_request()?.envelope(),
                SoapChannel::unattested(),
            ),
            validation(&mut self.idp_cache),
        )?;
        assert_eq!(received.message().name_id(), Some(subject.name_id()));
        assert_eq!(
            received.message().session_indexes(),
            subject.session_indexes()
        );
        let reply = idp.respond_slo(sp_peer, &received, &Status::success(), RespondSlo::soap())?;
        let completed = sp.finish_slo(
            idp_peer,
            &logout.pending,
            Inbound::soap(reply.soap_response()?.envelope(), SoapChannel::unattested()),
            validation(&mut self.sp_cache),
        )?;
        assert_eq!(completed.status(), &Status::success());
        let subject = second
            .logout_subject()
            .ok_or("missing second logout subject")?;
        let logout = idp.start_slo(sp_peer, &subject, StartSlo::soap())?;
        let received = sp.receive_slo(
            idp_peer,
            Inbound::soap(
                logout.outbound.soap_request()?.envelope(),
                SoapChannel::unattested(),
            ),
            validation(&mut self.sp_cache),
        )?;
        assert!(received.matches_sp_session(second.issuer(), &subject));
        let reply = sp.respond_slo(idp_peer, &received, &Status::success(), RespondSlo::soap())?;
        let completed = idp.finish_slo(
            sp_peer,
            &logout.pending,
            Inbound::soap(reply.soap_response()?.envelope(), SoapChannel::unattested()),
            validation(&mut self.idp_cache),
        )?;
        assert_eq!(completed.status(), &Status::success());
        Ok(())
    }

    fn redirect_management(&mut self) -> TestResult {
        let (sp, idp, sp_peer, idp_peer) = &self.parties;
        let at_sp = sp.identity_provider(idp_peer);
        let at_idp = idp.service_provider(sp_peer);
        let current = principal();
        let started = at_sp.change_sp_provided_id(&current, "alias").redirect()?;
        let NameIdManagementReceipt::Request(request) = at_idp
            .receive_name_id_management(validation(&mut self.idp_cache))
            .redirect(Inbound::redirect(redirect_query(&started.outbound)?))?
        else {
            return Err("idp refused Redirect management".into());
        };
        assert_eq!(
            request.message().change(),
            &NameIdChange::NewId("alias".into())
        );
        let reply = at_idp
            .respond_name_id_management(&request, &Status::success())
            .redirect()?;
        at_sp
            .finish_name_id_management(&started.pending, validation(&mut self.sp_cache))
            .redirect(Inbound::redirect(redirect_query(&reply)?))?;
        let current = apply_sp_alias(request.message())?;
        let started = at_idp
            .change_name_id(&current, "alice-new@example.com")
            .redirect()?;
        let NameIdManagementReceipt::Request(request) = at_sp
            .receive_name_id_management(validation(&mut self.sp_cache))
            .redirect(Inbound::redirect(redirect_query(&started.outbound)?))?
        else {
            return Err("sp refused Redirect management".into());
        };
        assert_eq!(request.message().name_id().sp_provided_id(), Some("alias"));
        assert_eq!(
            request.message().change(),
            &NameIdChange::NewId("alice-new@example.com".into())
        );
        let reply = at_sp
            .respond_name_id_management(&request, &Status::success())
            .redirect()?;
        at_idp
            .finish_name_id_management(&started.pending, validation(&mut self.idp_cache))
            .redirect(Inbound::redirect(redirect_query(&reply)?))?;
        Ok(())
    }

    fn idp_soap_management(&mut self) -> TestResult {
        const SOAP_SP: &str = "https://soap-sp.example.com/metadata";
        let (_, idp, _, _) = &self.parties;
        let sp = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SOAP_SP)?,
            &format!(
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{SOAP_SP}">
<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://soap-sp.example.com/nameid"/>
<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://soap-sp.example.com/acs" index="0"/>
</SPSSODescriptor></EntityDescriptor>"#
            ),
            MetadataTrustPolicy::Unverified,
        )?;
        let channel = SoapChannel::mutually_authenticated_confidential();
        let peer = idp.service_provider(&sp);
        let envelope = include_str!("../fixtures/interop/pysaml2-7.5.5/manage-name-id.xml")
            .replace(SP_ENTITY_ID, SOAP_SP);
        let NameIdManagementReceipt::Request(request) = peer
            .receive_name_id_management(validation(&mut self.idp_cache))
            .soap(&envelope, channel)?
        else {
            return Err("IdP refused SOAP management".into());
        };
        let reply = peer
            .respond_name_id_management(&request, &Status::success())
            .soap()?;
        let body = SoapBodyElement::from_envelope(reply.envelope())?;
        assert_eq!(
            Document::parse(body.xml())?
                .root_element()
                .attribute("InResponseTo"),
            Some("_sp_manage_request")
        );
        let current = apply_sp_alias(request.message())?;
        let started = peer
            .terminate_name_id(&current)
            .soap(IdentifierEncryptionPolicy::PlaintextIdentifiers, channel)?;
        let body = SoapBodyElement::from_envelope(started.request().envelope())?;
        let doc = Document::parse(body.xml())?;
        assert_soap_alias(doc.root_element());
        let id = doc
            .root_element()
            .attribute("ID")
            .ok_or("missing management request ID")?;
        let response = SoapResponse::try_new(&format!(
            r#"<p:ManageNameIDResponse xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_soap_response" Version="2.0" IssueInstant="2026-12-17T00:44:30Z" InResponseTo="{id}">
<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{SOAP_SP}</Issuer>
<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
</p:ManageNameIDResponse>"#
        ))?;
        started.finish(response.envelope())?;
        Ok(())
    }
}

#[test]
fn lite_providers_complete_required_exchanges_without_name_id_management() -> TestResult {
    let mut providers = Providers::new(Mode::Lite)?;
    let (sp, idp, _, _) = &providers.parties;
    assert!(!sp.metadata_xml().contains("ManageNameIDService"));
    assert!(!idp.metadata_xml().contains("ManageNameIDService"));
    providers.post_login_and_sp_logout()?;
    providers.artifact_login_and_idp_logout()?;
    providers.paos_login()?;
    Ok(())
}

#[test]
fn full_providers_complete_required_exchanges_with_management_and_soap_logout() -> TestResult {
    let mut providers = Providers::new(Mode::Full)?;
    providers.post_login_and_sp_logout()?;
    providers.artifact_login_and_idp_logout()?;
    providers.soap_logout()?;
    providers.redirect_management()?;
    providers.idp_soap_management()
}
