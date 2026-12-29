//! Exercise both Axum routers with browser delivery and SOAP resolution.
#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]

use std::{
    convert::identity,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

use axum::{
    body::{self, Body},
    extract::Request,
    http::{header, Request as HttpRequest, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    Router,
};
use roxmltree::{Document, ParsingOptions};
use saml_axum::{Error, Idp, IdpLogin, Saml, SamlBuilder, VerifiedLogin};
use saml_rs::{
    constants::namespace, ArtifactDelivery, ArtifactResolutionService, CertificatePem, Credentials,
    EndpointUrl, EntityId, IdentityProvider, IdpDescriptor, InMemoryReplayCache, IssuedArtifacts,
    MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem, ReceivedSoapFaultCode,
    SoapBodyElement, SoapFaultCode, SpDescriptor, SsoAssertion, SsoResponseBinding,
};
use tower::ServiceExt;
use url::form_urlencoded;

#[path = "artifact/request.rs"]
mod request;

#[path = "artifact/budget.rs"]
mod budget;

type TestError = Box<dyn std::error::Error>;

const SP_BASE: &str = "https://app.example.test/saml";
const IDP_BASE: &str = "https://idp.example.test/saml";
const RESOLUTION_URL: &str = "https://idp.example.test/saml/artifact";
const INDEX: u16 = 7;

async fn signed_in(login: VerifiedLogin) -> impl IntoResponse {
    assert_eq!(login.session().name_id().map(NameId::value), Some("alice"));
    login.redirect()
}

async fn authenticate(login: IdpLogin) -> Result<Response, Error> {
    login
        .accept(SsoAssertion::new(
            NameId::new("alice").with_format(NameIdFormat::Persistent),
            SystemTime::now(),
        ))
        .await
}

fn identity_provider() -> saml_rs::IdentityProviderBuilder {
    IdentityProvider::builder(format!("{IDP_BASE}/metadata")).credentials(Credentials::signing(
        CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
        PrivateKeyPem::new(include_str!(
            "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    ))
}

fn parties(
    delivery: ArtifactDelivery,
    backchannel: impl FnOnce(Router) -> Router,
) -> Result<(Saml, Router), TestError> {
    parties_with(delivery, backchannel, SamlBuilder::in_memory)
}

fn parties_with(
    delivery: ArtifactDelivery,
    backchannel: impl FnOnce(Router) -> Router,
    stores: impl FnOnce(SamlBuilder) -> Result<Saml, Error>,
) -> Result<(Saml, Router), TestError> {
    let config = identity_provider()
        .sso_redirect(format!("{IDP_BASE}/sso"))
        .artifact_resolution_service(ArtifactResolutionService::new(
            INDEX,
            EndpointUrl::try_new(RESOLUTION_URL)?,
        ))
        .build_config()?;
    let descriptor = IdpDescriptor::from_metadata_xml(
        config.entity_id().clone(),
        IdentityProvider::new(config.clone()).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let endpoint = Arc::new(OnceLock::<Router>::new());
    let transport = Arc::clone(&endpoint);
    let builder = Saml::builder(SP_BASE, descriptor)
        .concurrency(1)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ))
        .artifact(move |request: Request| {
            let idp = transport.get().cloned();
            async move {
                assert_eq!(request.uri(), RESOLUTION_URL);
                assert_eq!(
                    request.headers()["soapaction"],
                    "http://www.oasis-open.org/committees/security"
                );
                assert_eq!(
                    request.headers()[header::CACHE_CONTROL],
                    "no-cache, no-store"
                );
                let Ok(reply) = idp.ok_or(Error::Unavailable)?.oneshot(request).await;
                assert_eq!(
                    reply.headers()[header::CACHE_CONTROL],
                    "no-cache, no-store, must-revalidate, private"
                );
                assert_eq!(reply.headers()[header::PRAGMA], "no-cache");
                Ok(reply)
            }
        });
    let saml = stores(builder)?;

    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{SP_BASE}/metadata"))?,
        saml.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = Idp::new(
        IDP_BASE,
        config,
        sp,
        Arc::new(Mutex::new(InMemoryReplayCache::new())),
    )?
    .with_artifacts(
        delivery,
        Arc::new(Mutex::new(IssuedArtifacts::expire_after(
            Duration::from_secs(60),
        ))),
    )?
    .routes(authenticate);
    endpoint
        .set(backchannel(idp.clone()))
        .map_err(|_| "duplicate IdP router")?;
    Ok((saml, idp))
}

async fn body_text(response: Response) -> Result<String, TestError> {
    let bytes = body::to_bytes(response.into_body(), 1 << 20).await?;
    Ok(String::from_utf8(bytes.to_vec())?)
}

async fn post_form(form: Response, cookie: &str) -> Result<Request, TestError> {
    assert_eq!(form.status(), StatusCode::OK);
    let html = body_text(form).await?;
    let page = Document::parse_with_options(
        &html,
        ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let form = page
        .descendants()
        .find(|node| node.has_tag_name("form"))
        .ok_or("missing artifact form")?;
    assert_eq!(form.attribute("method"), Some("post"));
    let fields = form
        .descendants()
        .filter_map(|node| Some((node.attribute("name")?, node.attribute("value")?)));
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    Ok(
        HttpRequest::post(form.attribute("action").ok_or("missing form action")?)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, cookie)
            .body(Body::from(body))?,
    )
}

async fn callback(
    saml: &Saml,
    idp: Router,
    delivery: ArtifactDelivery,
) -> Result<Request, TestError> {
    let start = saml
        .login()
        .return_to("/reports")
        .send(|login| {
            login
                .response_binding(SsoResponseBinding::Artifact)
                .redirect()
        })
        .await?;
    let set_cookie = start.headers()[header::SET_COOKIE].to_str()?;
    assert!(set_cookie.starts_with("__Host-"));
    assert!(set_cookie.contains("Path=/;"));
    let (cookie, _) = set_cookie
        .split_once(';')
        .ok_or("missing cookie attributes")?;
    let response = idp
        .oneshot(HttpRequest::get(start.headers()[header::LOCATION].to_str()?).body(Body::empty())?)
        .await?;
    let callback = if delivery == ArtifactDelivery::redirect(INDEX) {
        assert!(response.status().is_redirection());
        HttpRequest::get(response.headers()[header::LOCATION].to_str()?)
            .header(header::COOKIE, cookie)
            .body(Body::empty())?
    } else {
        post_form(response, cookie).await?
    };
    assert_eq!(callback.uri().path(), "/saml/artifact");
    Ok(callback)
}

#[tokio::test]
async fn redirect_and_form_artifacts_resolve_through_signed_soap() -> Result<(), TestError> {
    for delivery in [
        ArtifactDelivery::redirect(INDEX),
        ArtifactDelivery::post_form(INDEX),
    ] {
        let (saml, idp) = parties(delivery, identity)?;
        let callback = callback(&saml, idp, delivery).await?;
        let complete = saml.routes(signed_in).oneshot(callback).await?;
        assert_eq!(complete.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            complete.headers()[header::LOCATION],
            "https://app.example.test/reports"
        );
        assert!(complete.headers()[header::SET_COOKIE]
            .to_str()?
            .contains("Max-Age=0"));
    }
    Ok(())
}

#[tokio::test]
async fn browser_checks_precede_single_use_resolution() -> Result<(), TestError> {
    let delivery = ArtifactDelivery::redirect(INDEX);
    let (saml, idp) = parties(delivery, identity)?;
    let callback = callback(&saml, idp, delivery).await?;
    let app = saml.routes(signed_in);
    let uri = callback.uri();
    let head = HttpRequest::head(uri)
        .header(header::COOKIE, &callback.headers()[header::COOKIE])
        .body(Body::empty())?;
    assert_eq!(
        app.clone().oneshot(head).await?.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    let missing_cookie = HttpRequest::get(uri).body(Body::empty())?;
    assert_eq!(
        app.clone().oneshot(missing_cookie).await?.status(),
        StatusCode::FORBIDDEN
    );
    let get = |target: String| {
        HttpRequest::get(target)
            .header(header::COOKIE, &callback.headers()[header::COOKIE])
            .body(Body::empty())
    };
    for field in ["SAMLart", "SAMLResponse"] {
        let ambiguous = get(format!("{uri}&{field}=extra"))?;
        assert_eq!(
            app.clone().oneshot(ambiguous).await?.status(),
            StatusCode::BAD_REQUEST,
            "unexpected {field}"
        );
    }
    let query = uri.query().ok_or("missing artifact query")?;
    let mixed = HttpRequest::post(uri.path())
        .header(header::COOKIE, &callback.headers()[header::COOKIE])
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("{query}&SAML%52equest=extra")))?;
    assert_eq!(
        app.clone().oneshot(mixed).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let repeated = get(uri.to_string())?;
    assert_eq!(
        app.clone().oneshot(callback).await?.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        app.oneshot(repeated).await?.status(),
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

async fn strip_artifact_signature(mut response: Response) -> Result<Response, StatusCode> {
    let bytes = body::to_bytes(std::mem::take(response.body_mut()), 1 << 20)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut xml =
        String::from_utf8(bytes.to_vec()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let document = Document::parse(&xml).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let outer = document
        .descendants()
        .find(|node| node.has_tag_name((namespace::PROTOCOL, "ArtifactResponse")))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let signature = outer
        .children()
        .find(|node| node.has_tag_name((namespace::DSIG, "Signature")))
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    xml.replace_range(signature.range(), "");
    response.headers_mut().remove(header::CONTENT_LENGTH);
    *response.body_mut() = Body::from(xml);
    Ok(response)
}

#[tokio::test]
async fn signed_login_inside_an_unsigned_artifact_response_is_refused() -> Result<(), TestError> {
    let delivery = ArtifactDelivery::redirect(INDEX);
    let (saml, idp) = parties(delivery, |router| {
        router.layer(middleware::map_response(strip_artifact_signature))
    })?;
    let request = callback(&saml, idp, delivery).await?;
    let refused = saml.routes(signed_in).oneshot(request).await?;
    assert_eq!(refused.status(), StatusCode::OK);
    assert_eq!(body_text(refused).await?, "SAML request failed");
    Ok(())
}

#[tokio::test]
async fn a_soap_fault_stops_login_without_exposing_the_envelope() -> Result<(), TestError> {
    let delivery = ArtifactDelivery::redirect(INDEX);
    let (saml, idp) = parties(delivery, |router| {
        router.layer(middleware::map_request(|mut request: Request| async move {
            *request.body_mut() = Body::from(r#"<Envelope xmlns="urn:wrong-version"/>"#);
            request
        }))
    })?;
    let request = callback(&saml, idp, delivery).await?;
    let refused = saml.routes(signed_in).oneshot(request).await?;
    assert_eq!(refused.status(), StatusCode::OK);
    assert_eq!(body_text(refused).await?, "SAML request failed");
    Ok(())
}

#[tokio::test]
async fn resolution_checks_the_http_request_before_parsing_soap() -> Result<(), TestError> {
    let (_, idp) = parties(ArtifactDelivery::redirect(INDEX), identity)?;
    let insecure = HttpRequest::post("http://idp.example.test/saml/artifact")
        .header(header::CONTENT_TYPE, "text/xml")
        .body(Body::empty())?;
    assert_eq!(
        idp.clone().oneshot(insecure).await?.status(),
        StatusCode::FORBIDDEN
    );
    let form = HttpRequest::post(RESOLUTION_URL)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())?;
    assert_eq!(
        idp.clone().oneshot(form).await?.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let oversized = HttpRequest::post(RESOLUTION_URL)
        .header(header::CONTENT_TYPE, "text/xml")
        .body(Body::from(vec![0_u8; 2 * 1024 * 1024 + 1]))?;
    assert_eq!(
        idp.oneshot(oversized).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    Ok(())
}

#[tokio::test]
async fn soap_faults_preserve_the_code_and_refuse_unsigned_requests() -> Result<(), TestError> {
    let (_, idp) = parties(ArtifactDelivery::redirect(INDEX), identity)?;
    let post = |xml| {
        HttpRequest::post(RESOLUTION_URL)
            .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
            .body(Body::from(xml))
    };
    let response = idp
        .clone()
        .oneshot(post(r#"<Envelope xmlns="urn:wrong-version"/>"#)?)
        .await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/xml; charset=utf-8"
    );
    assert_eq!(
        SoapBodyElement::from_envelope(&body_text(response).await?)?.fault_code()?,
        Some(ReceivedSoapFaultCode::Standard(
            SoapFaultCode::VersionMismatch
        ))
    );

    let unsigned = r#"<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/">
        <Body><ArtifactResolve xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="_resolve" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
        <Artifact/></ArtifactResolve></Body></Envelope>"#;
    let refused = idp.oneshot(post(unsigned)?).await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    Ok(())
}
