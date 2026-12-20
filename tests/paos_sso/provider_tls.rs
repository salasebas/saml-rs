use super::*;
use saml_rs::{AssertionId, HttpHeader, IssuedRequestArtifacts, SoapRequest, SsoSession};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;

struct Host {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

fn headers(values: &[HttpHeader]) -> std::collections::BTreeMap<&str, &str> {
    values.iter().map(|h| (h.name(), h.value())).collect()
}

impl Host {
    fn read(&mut self) -> ResultOf<String> {
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    }

    fn post(&mut self, expected: &str, request: &SoapRequest) -> ResultOf<String> {
        assert_eq!(request.endpoint().as_str(), expected);
        writeln!(
            self.input,
            "{}",
            serde_json::to_string(&(
                request.endpoint().as_str(),
                headers(request.headers()),
                request.envelope()
            ))?
        )?;
        self.read()
    }

    fn respond(&mut self, fields: &[HttpHeader], body: &str) -> ResultOf<String> {
        writeln!(
            self.input,
            "{}",
            serde_json::to_string(&(headers(fields), body))?
        )?;
        self.read()
    }

    fn reply(&mut self, response: &SoapResponse) -> ResultOf<String> {
        self.respond(response.headers(), response.envelope())
    }
}

#[test]
#[ignore = "requires Python 3, OpenSSL 3 and loopback sockets"]
fn provider_tls() -> TestResult {
    for mode in ["basic", "mtls"] {
        let mut child = Command::new("python3")
            .args(["-B", "interop/provider_tls.py", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut host = Host {
            input: child.stdin.take().ok_or("missing host stdin")?,
            output: BufReader::new(child.stdout.take().ok_or("missing host stdout")?),
        };
        let result = run(&mut host);
        drop(host);
        let status = child.wait()?;
        result?;
        assert!(status.success());
        eprintln!("{mode}: request and response artifacts, URI, both logout and IdP management directions passed");
    }
    Ok(())
}

fn run(host: &mut Host) -> TestResult {
    let (sp, idp) = Providers::builders(Mode::Full)?;
    let mut policy = SpValidationPolicy::default();
    policy.assertion_signatures = saml_rs::AssertionSignaturePolicy::RequireSigned;
    let sp = sp
        .validation(policy)
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new("https://sp.example.com/artifact")?,
        ));
    let idp = idp
        .sso_endpoint(SsoEndpoint::artifact("https://idp.example.com/art")?)
        .assertion_id_request_service(EndpointUrl::try_new("https://idp.example.com/assertions")?);
    let mut providers = Providers::build(sp, idp)?;
    let first = artifacts(host, &mut providers)?;
    let second = retrieve(host, &mut providers)?;
    let (sp, idp, sp_peer, idp_peer) = &providers.parties;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let subject = first
        .logout_subject()
        .ok_or("missing artifact logout subject")?;
    let logout = sp.start_slo(idp_peer, &subject, StartSlo::soap())?;
    let xml = host.post(
        "https://idp.example.com/slo/soap",
        logout.outbound.soap_request()?,
    )?;
    let received = idp.receive_slo(
        sp_peer,
        Inbound::soap(&xml, channel),
        validation(&mut providers.idp_cache),
    )?;
    assert_eq!(received.message().name_id(), Some(subject.name_id()));
    assert_eq!(
        received.message().session_indexes(),
        subject.session_indexes()
    );
    let reply = idp.respond_slo(sp_peer, &received, &Status::success(), RespondSlo::soap())?;
    let xml = host.reply(reply.soap_response()?)?;
    let completed = sp.finish_slo(
        idp_peer,
        &logout.pending,
        Inbound::soap(&xml, channel),
        validation(&mut providers.sp_cache),
    )?;
    assert_eq!(completed.status(), &Status::success());

    let subject = second
        .logout_subject()
        .ok_or("missing POST logout subject")?;
    let logout = idp.start_slo(sp_peer, &subject, StartSlo::soap())?;
    let xml = host.post(
        "https://sp.example.com/slo/soap",
        logout.outbound.soap_request()?,
    )?;
    let received = sp.receive_slo(
        idp_peer,
        Inbound::soap(&xml, channel),
        validation(&mut providers.sp_cache),
    )?;
    assert!(received.matches_sp_session(second.issuer(), &subject));
    let reply = sp.respond_slo(idp_peer, &received, &Status::success(), RespondSlo::soap())?;
    let xml = host.reply(reply.soap_response()?)?;
    let completed = idp.finish_slo(
        sp_peer,
        &logout.pending,
        Inbound::soap(&xml, channel),
        validation(&mut providers.idp_cache),
    )?;
    assert_eq!(completed.status(), &Status::success());
    management(host, idp, &mut providers.idp_cache)
}

fn artifacts(host: &mut Host, providers: &mut Providers) -> ResultOf<SsoSession> {
    let (sp, idp, sp_peer, idp_peer) = &providers.parties;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let mut requests = IssuedRequestArtifacts::expire_after(Duration::from_secs(60));
    let started = sp.start_sso_artifact(
        idp_peer,
        StartSso::artifact(ArtifactDelivery::redirect(0))
            .response_binding(SsoResponseBinding::Artifact),
        &mut requests,
    )?;
    let delivery = DeliveredArtifact::from_query(redirect_query(&started.outbound)?)?;
    let pending = idp.resolve_request_artifact(
        sp_peer,
        delivery,
        channel,
        validation(&mut providers.idp_cache),
    )?;
    let xml = host.post("https://sp.example.com/artifact", pending.request())?;
    let answer = sp.answer_artifact_resolve(
        idp_peer,
        &xml,
        pending.request().endpoint(),
        &mut requests,
        channel,
    )?;
    let xml = host.reply(answer.response())?;
    let request = pending.finish(&xml, validation(&mut providers.idp_cache))?;
    assert_eq!(request.message().id(), started.pending.request_id());
    assert_eq!(
        request.authentication(),
        MessageAuthentication::Authenticated
    );
    let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60));
    let response = idp.respond_sso_artifact(
        sp_peer,
        &request,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::artifact(ArtifactDelivery::redirect(0)),
        &mut issued,
    )?;
    let delivery = DeliveredArtifact::from_query(redirect_query(&response)?)?;
    let pending = sp.resolve_artifact(
        idp_peer,
        delivery.artifact(),
        channel,
        validation(&mut providers.sp_cache),
    )?;
    let xml = host.post("https://idp.example.com/artifact", pending.request())?;
    let answer = idp.answer_artifact_resolve(
        sp_peer,
        &xml,
        pending.request().endpoint(),
        &mut issued,
        channel,
    )?;
    let resolved = pending.finish(&host.reply(answer.response())?)?;
    let session = sp.finish_sso(
        idp_peer,
        &started.pending,
        Inbound::artifact(delivery, resolved),
        validation(&mut providers.sp_cache),
    )?;
    assert_eq!(session.name_id(), Some(&principal()));
    Ok(session)
}

fn retrieve(host: &mut Host, providers: &mut Providers) -> ResultOf<SsoSession> {
    let (sp, idp, sp_peer, idp_peer) = &providers.parties;
    let started = sp.start_sso(idp_peer, StartSso::redirect())?;
    let request = idp.receive_sso(
        sp_peer,
        Inbound::redirect(redirect_query(&started.outbound)?),
        validation(&mut providers.idp_cache),
    )?;
    let response = idp.respond_sso(
        sp_peer,
        &request,
        SsoAssertion::new(principal(), SystemTime::now()),
        RespondSso::post(),
    )?;
    let issued = response
        .issued_assertion()?
        .ok_or("missing issued assertion")?;
    let session = sp.finish_sso(
        idp_peer,
        &started.pending,
        Inbound::post(response.post_form()?.fields().to_vec()),
        validation(&mut providers.sp_cache),
    )?;
    let get = sp
        .identity_provider(idp_peer)
        .start_assertion_retrieval(&session)?;
    writeln!(host.input, "{}", serde_json::json!([get.url(), {}, ""]))?;
    let id = AssertionId::from_uri_query(&host.read()?)?;
    assert_eq!(&id, session.assertion_id());
    let original = idp
        .resolve_assertion(sp_peer, &id, &issued)?
        .ok_or("assertion withheld")?;
    let body = host.respond(issued.headers(), original)?;
    assert_eq!(get.finish(&body, idp_peer.entity_id())?, original);
    Ok(session)
}

fn management(
    host: &mut Host,
    idp: &IdentityProvider,
    cache: &mut InMemoryReplayCache,
) -> TestResult {
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        &format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{SP_ENTITY_ID}">
<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.example.com/nameid"/>
<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0"/>
</SPSSODescriptor></EntityDescriptor>"#
        ),
        MetadataTrustPolicy::Unverified,
    )?;
    let channel = SoapChannel::mutually_authenticated_confidential();
    let peer = idp.service_provider(&sp);
    let envelope = include_str!("../fixtures/interop/pysaml2-7.5.5/manage-name-id.xml");
    let payload = SoapBodyElement::from_envelope(envelope)?;
    let outbound = SoapRequest::try_new(
        EndpointUrl::try_new("https://idp.example.com/nameid")?,
        payload.xml(),
    )?;
    let envelope = host.post("https://idp.example.com/nameid", &outbound)?;
    let NameIdManagementReceipt::Request(request) = peer
        .receive_name_id_management(validation(cache))
        .soap(&envelope, channel)?
    else {
        return Err("IdP refused SOAP management".into());
    };
    let reply = peer
        .respond_name_id_management(&request, &Status::success())
        .soap()?;
    assert_eq!(
        request.message().change(),
        &NameIdChange::NewId("sp-alias".into())
    );
    let xml = host.reply(&reply)?;
    let body = SoapBodyElement::from_envelope(&xml)?;
    let protocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    let doc = Document::parse(body.xml())?;
    let root = doc.root_element();
    assert!(root.has_tag_name((protocol, "ManageNameIDResponse")));
    assert_eq!(root.attribute("InResponseTo"), Some("_sp_manage_request"));
    let status = root
        .children()
        .find(|n| n.has_tag_name((protocol, "Status")))
        .ok_or("missing status")?;
    assert_eq!(
        status
            .first_element_child()
            .filter(|n| n.has_tag_name((protocol, "StatusCode")))
            .and_then(|n| n.attribute("Value")),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
    let current = apply_sp_alias(request.message())?;
    let started = peer
        .terminate_name_id(&current)
        .soap(IdentifierEncryptionPolicy::PlaintextIdentifiers, channel)?;
    let xml = host.post("https://sp.example.com/nameid", started.request())?;
    let body = SoapBodyElement::from_envelope(&xml)?;
    let doc = Document::parse(body.xml())?;
    assert!(doc
        .root_element()
        .has_tag_name((protocol, "ManageNameIDRequest")));
    assert!(doc
        .root_element()
        .children()
        .any(|n| n.has_tag_name((protocol, "Terminate"))));
    assert_soap_alias(doc.root_element());
    let id = doc
        .root_element()
        .attribute("ID")
        .ok_or("missing management request ID")?;
    let response = SoapResponse::try_new(&format!(
        r#"<p:ManageNameIDResponse xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_soap_response" Version="2.0" IssueInstant="2026-12-17T00:44:30Z" InResponseTo="{id}">
<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{SP_ENTITY_ID}</Issuer>
<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
</p:ManageNameIDResponse>"#
    ))?;
    started.finish(&host.reply(&response)?)?;
    Ok(())
}
