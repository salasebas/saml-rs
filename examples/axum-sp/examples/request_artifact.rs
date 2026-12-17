use base64::{engine::general_purpose::STANDARD, Engine};
use saml_rs::{
    AcsEndpoint, ArtifactDelivery, ArtifactRelease, ArtifactResolutionService, ArtifactWithheld,
    AuthnRequestSigningPolicy, CertificatePem, Credentials, EndpointUrl, EntityId, IdpDescriptor,
    InMemoryReplayCache, Inbound, IssuedRequestArtifacts, MetadataTrustPolicy, PrivateKeyPem,
    RelayState, ReplayPolicy, SamlValidationContext, ServiceProvider, SoapChannel, SpConfig,
    SpValidationPolicy, StartSso, X509Credential,
};
use std::{
    env, fs, io,
    time::{Duration, SystemTime},
};

fn send(headers: &[saml_rs::HttpHeader], body: &str) {
    for header in headers {
        println!("{}: {}", header.name(), header.value());
    }
    println!("{}", STANDARD.encode(body));
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://localhost:8447/idp")?,
        &fs::read_to_string(env::var("IDP_METADATA_FILE")?)?,
        MetadataTrustPolicy::Unverified,
    )?;
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    validation.response_signatures = saml_rs::ResponseSignaturePolicy::RequireSigned;
    let endpoint = EndpointUrl::try_new("https://host.docker.internal:9447/ars/7")?;
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new("http://localhost:3047/saml/metadata")?,
            AcsEndpoint::post("http://localhost:3047/saml/acs")?,
        )
        .validation(validation)
        .credentials(
            Credentials::default().with_signing_credential(X509Credential::new(
                CertificatePem::new(include_str!("../keys/sp-cert.pem")),
                PrivateKeyPem::new(include_str!("../keys/sp-key.pem")),
            )),
        )
        .artifact_resolution_service(ArtifactResolutionService::new(
            0,
            EndpointUrl::try_new("https://host.docker.internal:9447/ars/0")?,
        ))
        .artifact_resolution_service(ArtifactResolutionService::new(7, endpoint.clone()))
        .build()?,
    );
    let mut store = IssuedRequestArtifacts::expire_after(Duration::from_secs(60));
    let delivery = match env::args().nth(1).as_deref() {
        Some("GET") => ArtifactDelivery::redirect(7),
        Some("POST") => ArtifactDelivery::post_form(7),
        _ => return Err("expected GET or POST".into()),
    };
    let relay = RelayState::try_new("login+a&b")?;
    let started = sp.start_sso_artifact(
        &idp,
        StartSso::artifact(delivery).relay_state(relay.clone()),
        &mut store,
    )?;
    let action = match started.outbound.delivery() {
        saml_rs::OutboundDelivery::Redirect(url) => url.to_string(),
        saml_rs::OutboundDelivery::PostForm(form) => form.to_html_document(),
        _ => return Err("expected browser delivery".into()),
    };
    send(started.outbound.headers(), &action);
    let mut lines = io::stdin().lines();
    let resolve = String::from_utf8(STANDARD.decode(lines.next().ok_or("missing callback")??)?)?;
    let mut answer = || {
        sp.answer_artifact_resolve(
            &idp,
            &resolve,
            &endpoint,
            &mut store,
            SoapChannel::mutually_authenticated_confidential(),
        )
    };
    let first = answer()?;
    assert_eq!(first.release(), ArtifactRelease::Returned);
    let soap = roxmltree::Document::parse(first.response().envelope())?;
    let request = soap
        .descendants()
        .find(|node| node.has_tag_name(("urn:oasis:names:tc:SAML:2.0:protocol", "AuthnRequest")))
        .ok_or("missing AuthnRequest")?;
    assert_eq!(
        request.attribute("ID"),
        Some(started.pending.request_id().as_str())
    );
    assert!(request
        .children()
        .any(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature"))));
    assert_eq!(
        answer()?.release(),
        ArtifactRelease::Withheld(ArtifactWithheld::NotOutstanding)
    );
    send(first.response().headers(), first.response().envelope());
    let post = lines.next().ok_or("missing response")??;
    let input = Inbound::post_pairs(url::form_urlencoded::parse(post.as_bytes()));
    assert_eq!(input.unverified_relay_state()?, Some(relay));
    let session = sp.finish_sso(
        &idp,
        &started.pending,
        input,
        SamlValidationContext::new(
            SystemTime::now(),
            ReplayPolicy::RequireCache(&mut InMemoryReplayCache::new()),
        ),
    )?;
    println!("{}", session.name_id().ok_or("missing NameID")?.value());
    Ok(())
}
