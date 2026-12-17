use crate::{idp_credentials, measure, measure_batched, now, sp_credentials};
use criterion::Criterion;
use saml_rs::{
    AcsEndpoint, ArtifactDelivery, ArtifactResolutionService, AttributeAuthority, AttributeQuery,
    DeliveredArtifact, DiscoveryService, EndpointUrl, EntityId, IdentityProvider, IdpDescriptor,
    InMemoryReplayCache, Inbound, IssuedArtifacts, ManageNameIdService, MetadataTrustPolicy,
    NameId, NameIdChange, NameIdFormat, NameIdManagementReceipt, ServiceProvider, SoapChannel,
    SoapResponse, SpDescriptor, SsoAssertion, Status,
};
use std::{
    error::Error,
    hint::black_box,
    time::{Duration, UNIX_EPOCH},
};

const IDP: &str = "https://idp.example";
const SP: &str = "https://sp.example";
const RETENTION: Duration = Duration::from_secs(300);

pub(super) fn run(c: &mut Criterion) -> Result<(), Box<dyn Error>> {
    let endpoint = EndpointUrl::try_new("https://idp.example/resolve")?;
    let manage = EndpointUrl::try_new("https://idp.example/manage")?;
    let idp = IdentityProvider::builder(IDP)
        .sso_redirect("https://idp.example/login")
        .artifact_resolution_service(ArtifactResolutionService::new(0, endpoint.clone()))
        .manage_name_id_service(ManageNameIdService::redirect(manage))
        .credentials(idp_credentials())
        .build()?
        .with_clock(now);
    let discovery =
        DiscoveryService::try_new("https://ds.example/select", "https://sp.example/selected")?;
    let sp = ServiceProvider::builder(SP)
        .acs_endpoint(AcsEndpoint::artifact("https://sp.example/acs")?)
        .manage_name_id_redirect_service(EndpointUrl::try_new("https://sp.example/manage")?)
        .discovery_service(discovery)
        .credentials(sp_credentials())
        .build()?
        .with_clock(now);
    let trust = MetadataTrustPolicy::Unverified;
    let issuer =
        IdpDescriptor::from_metadata_xml(EntityId::try_new(IDP)?, idp.metadata_xml(), trust)?;
    let recipient =
        SpDescriptor::from_metadata_xml(EntityId::try_new(SP)?, sp.metadata_xml(), trust)?;
    let provider = sp.identity_provider(&issuer);
    let app = idp.service_provider(&recipient);
    let user = NameId::new("alice@example.org").with_format(NameIdFormat::EmailAddress);
    let channel = SoapChannel::mutually_authenticated_confidential();
    let login = || {
        let mut issued = IssuedArtifacts::expire_after(Duration::from_secs(60)).with_clock(now);
        let mut cache = InMemoryReplayCache::with_clock(now);
        let response = app
            .initiate_login(SsoAssertion::new(user.clone(), now()))
            .artifact(ArtifactDelivery::post_form(0), &mut issued)?;
        let delivered = DeliveredArtifact::from_form(response.post_form()?.fields())?;
        let resolution = provider
            .resolve_artifact(delivered.artifact(), RETENTION)
            .soap(channel, &mut cache)?;
        let request = resolution.request().envelope();
        let answer = app.answer_artifact_resolve(request, &endpoint, &mut issued, channel)?;
        let resolved = resolution.finish(answer.response().envelope())?;
        provider
            .accept_unsolicited_login()
            .artifact(delivered, resolved, &mut cache)
    };
    let session = login()?;
    assert_eq!(session.name_id(), Some(&user));
    assert_eq!(session.verified_xml_signatures().len(), 1);
    measure(c, "artifact/roundtrip/saml-rs", || login().unwrap());

    let change_id = || -> Result<_, Box<dyn Error>> {
        let started = provider
            .change_sp_provided_id(&user, "alias-42")
            .redirect()?;
        let mut cache = InMemoryReplayCache::with_clock(now);
        let validation = idp
            .validation_with_cache(&mut cache)
            .with_replay_retention(RETENTION);
        let receipt = app
            .receive_name_id_management(validation)
            .redirect(Inbound::redirect(query(started.outbound.redirect_url()?)?))?;
        let NameIdManagementReceipt::Request(request) = receipt else {
            return Err("NameID change was refused".into());
        };
        let response = app
            .respond_name_id_management(&request, &Status::success())
            .redirect()?;
        let mut cache = InMemoryReplayCache::with_clock(now);
        let validation = sp
            .validation_with_cache(&mut cache)
            .with_replay_retention(RETENTION);
        provider
            .finish_name_id_management(&started.pending, validation)
            .redirect(Inbound::redirect(query(response.redirect_url()?)?))?;
        Ok(request)
    };
    assert_eq!(
        change_id()?.message().change(),
        &NameIdChange::NewId("alias-42".into())
    );
    measure(c, "name-id-management/redirect-roundtrip/saml-rs", || {
        change_id().unwrap()
    });

    let selected = || sp.discovery_response(black_box("entityID=https%3A%2F%2Fidp.example"));
    let url = sp.discovery_request()?;
    assert!(url.starts_with("https://ds.example/select?"));
    assert_eq!(selected()?.as_ref(), Some(issuer.entity_id()));
    measure(c, "discovery/request/saml-rs", || {
        sp.discovery_request().unwrap()
    });
    measure(c, "discovery/response/saml-rs", || {
        selected().unwrap().unwrap()
    });
    attribute_query(c, recipient.entity_id())
}

fn query(url: &str) -> Result<&str, &'static str> {
    url.split_once('?')
        .map(|(_, query)| query)
        .ok_or("missing redirect query")
}

fn attribute_query(c: &mut Criterion, requester: &EntityId) -> Result<(), Box<dyn Error>> {
    const MAIL: &str = "urn:oid:0.9.2342.19200300.100.1.3";
    let authority = AttributeAuthority::from_metadata_xml(
        EntityId::try_new("https://aa.example")?,
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://aa.example">
<AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<AttributeService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://aa.example/query"/>
</AttributeAuthorityDescriptor></EntityDescriptor>"#,
        MetadataTrustPolicy::Unverified,
    )?;
    let build = || authority.query(requester.clone(), NameId::new("alice"), MAIL, UNIX_EPOCH);
    let exchange = || -> Result<_, Box<dyn Error>> {
        let request = build()?;
        let doc = roxmltree::Document::parse(request.request().envelope())?;
        let id = doc
            .descendants()
            .find(|n| n.has_tag_name("AttributeQuery"))
            .and_then(|n| n.attribute("ID"))
            .ok_or("missing query ID")?;
        let response = SoapResponse::try_new(&format!(
            r#"<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" InResponseTo="{id}">
<Issuer>https://aa.example</Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
<Assertion ID="_a" Version="2.0" IssueInstant="1970-01-01T00:00:00Z">
<Issuer>https://aa.example</Issuer><Subject><NameID>alice</NameID></Subject>
<Conditions NotOnOrAfter="1970-01-01T00:01:00Z"><AudienceRestriction><Audience>{SP}</Audience></AudienceRestriction></Conditions>
<AttributeStatement><Attribute Name="{MAIL}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><AttributeValue>alice@example.org</AttributeValue></Attribute></AttributeStatement>
</Assertion></p:Response>"#
        ))?;
        Ok((request, response))
    };
    let channel = SoapChannel::mutually_authenticated_confidential();
    let finish = |(query, reply): (AttributeQuery, SoapResponse)| {
        query
            .finish(reply.envelope(), channel, UNIX_EPOCH)
            .unwrap()
            .unwrap()
    };
    let mail = finish(exchange()?);
    assert_eq!(mail.text_values()?, ["alice@example.org"]);
    measure(c, "attribute-query/build/saml-rs", || build().unwrap());
    #[cfg(feature = "gamlastan")]
    {
        use gamlastan::{
            bindings::soap::{soap_envelope_unwrap, soap_envelope_wrap},
            core::{
                assertion::{attribute::Attribute, name_id::NameId as Subject},
                protocol::response::ResponseRef,
            },
            profiles::assertion_query::{create_attribute_query, process_query_response},
            xml::{parse_saml, parse_secure, SamlSerialize},
        };
        let subject = Subject {
            value: "alice".into(),
            format: None,
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };
        let send = || {
            let attr = Attribute {
                name: MAIL.into(),
                name_format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri".into()),
                friendly_name: None,
                values: vec![],
            };
            let query =
                create_attribute_query(SP, &subject, vec![attr], Some("https://aa.example/query"));
            soap_envelope_wrap(&query.to_xml_string().unwrap(), None)
        };
        assert!(send().contains(MAIL));
        measure(c, "attribute-query/build/gamlastan", send);
        let (request, reply) = exchange()?;
        let doc = roxmltree::Document::parse(request.request().envelope())?;
        let id = doc
            .descendants()
            .find(|n| n.has_tag_name("AttributeQuery"))
            .unwrap()
            .attribute("ID")
            .unwrap();
        let receive = || {
            let soap = soap_envelope_unwrap(black_box(reply.envelope().as_bytes())).unwrap();
            let doc = parse_secure(&soap.body_xml).unwrap();
            let response = parse_saml::<ResponseRef>(&doc).unwrap().to_owned();
            let assertions = process_query_response(&response, id).unwrap();
            assertions[0].attribute_statements[0]
                .attributes
                .iter()
                .find(|a| a.name == MAIL)
                .unwrap()
                .values
                .clone()
        };
        assert_eq!(receive()[0].as_str(), Some("alice@example.org"));
        measure(c, "attribute-query/finish/gamlastan", receive);
    }
    measure_batched(
        c,
        "attribute-query/finish/saml-rs",
        || exchange().unwrap(),
        finish,
    );
    Ok(())
}
