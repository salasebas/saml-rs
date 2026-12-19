use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use saml_rs::{
    AcsEndpoint, ArtifactDelivery, ArtifactResolutionService, AuthnRequestSigningPolicy,
    CertificatePem, Credentials, EndpointUrl, EntityId, IdpDescriptor, IssuedRequestArtifacts,
    MetadataTrustPolicy, PrivateKeyPem, SoapChannel, SpConfig, SpValidationPolicy,
    TopLevelStatusCode, X509Credential,
};
use saml_rs_axum::{AuthenticatedSoapPeer, Saml, VerifiedLogin};
use std::{env, error::Error, fs, io, time::Duration};
use tower::ServiceExt;

const SOAP_ENDPOINT: &str = "https://host.docker.internal:9447/ars/7";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";

async fn send(response: Response) -> Result<(), Box<dyn Error>> {
    println!("{}", response.status().as_u16());
    for (name, value) in response.headers() {
        println!("{name}: {}", value.to_str()?);
    }
    println!(
        "{}",
        STANDARD.encode(to_bytes(response.into_body(), usize::MAX).await?)
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://localhost:8447/idp")?,
        &fs::read_to_string(env::var("IDP_METADATA_FILE")?)?,
        MetadataTrustPolicy::Unverified,
    )?;
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    validation.response_signatures = saml_rs::ResponseSignaturePolicy::RequireSigned;
    let endpoint = EndpointUrl::try_new(SOAP_ENDPOINT)?;
    let sp = SpConfig::builder(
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
    .artifact_resolution_service(ArtifactResolutionService::new(7, endpoint))
    .build()?;
    let delivery = match env::args().nth(1).as_deref() {
        Some("GET") => ArtifactDelivery::redirect(7),
        Some("POST") => ArtifactDelivery::post_form(7),
        _ => return Err("expected GET or POST".into()),
    };
    let peer = AuthenticatedSoapPeer::new(
        idp.entity_id().clone(),
        SoapChannel::mutually_authenticated_confidential(),
    );
    let saml = Saml::from_config("http://localhost:3047/saml", sp, idp)
        .request_artifacts(
            delivery,
            IssuedRequestArtifacts::expire_after(Duration::from_secs(60)),
        )
        .allow_loopback_http()
        .in_memory()?;
    let app = saml.routes(|login: VerifiedLogin| async move {
        login
            .session()
            .name_id()
            .map(|id| id.value().to_owned())
            .ok_or(StatusCode::FORBIDDEN)
    });
    let login = Request::get("/saml/login").body(Body::empty())?;
    send(app.clone().oneshot(login).await?).await?;

    let mut lines = io::stdin().lines();
    let content_type = lines.next().ok_or("missing SOAP content type")??;
    let resolve = STANDARD.decode(lines.next().ok_or("missing callback")??)?;
    let callback = || {
        Request::post(SOAP_ENDPOINT)
            .header("content-type", &content_type)
            .extension(peer.clone())
            .body(Body::from(resolve.clone()))
    };
    let first = app.clone().oneshot(callback()?).await?;
    assert_eq!(first.status(), StatusCode::OK);
    let (parts, body) = first.into_parts();
    let envelope = to_bytes(body, usize::MAX).await?;
    let soap = roxmltree::Document::parse(std::str::from_utf8(&envelope)?)?;
    let tag = (PROTOCOL, "AuthnRequest");
    let request = soap
        .descendants()
        .find(|node| node.has_tag_name(tag))
        .ok_or("missing AuthnRequest")?;
    assert!(request
        .children()
        .any(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature"))));
    let replay = app.clone().oneshot(callback()?).await?;
    assert_eq!(replay.status(), StatusCode::OK);
    let withheld = to_bytes(replay.into_body(), usize::MAX).await?;
    let withheld = roxmltree::Document::parse(std::str::from_utf8(&withheld)?)?;
    assert_eq!(
        withheld
            .descendants()
            .find(|node| node.has_tag_name((PROTOCOL, "StatusCode")))
            .and_then(|node| node.attribute("Value")),
        Some(TopLevelStatusCode::Success.as_uri())
    );
    assert!(!withheld.descendants().any(|node| node.has_tag_name(tag)));
    send(Response::from_parts(parts, Body::from(envelope.clone()))).await?;

    let cookie = lines.next().ok_or("missing browser cookie")??;
    let post = lines.next().ok_or("missing response")??;
    let response = url::form_urlencoded::parse(post.as_bytes())
        .find(|(key, _)| key == "SAMLResponse")
        .ok_or("missing SAMLResponse")?
        .1;
    let xml = STANDARD.decode(response.as_bytes())?;
    let response = roxmltree::Document::parse(std::str::from_utf8(&xml)?)?;
    assert_eq!(
        response
            .root_element()
            .attribute("InResponseTo")
            .ok_or("missing InResponseTo")?,
        request.attribute("ID").ok_or("missing ID")?
    );
    let acs = Request::post("/saml/acs")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(post))?;
    send(app.oneshot(acs).await?).await
}
