use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use saml_rs::{
    AcsEndpoint, IdpConfig, IssuedRequestArtifacts, MessageConfidentiality, MessageIntegrity,
    PartyAuthentication, SoapChannel, SpConfig, SsoEndpoint,
};
use saml_rs_axum::AuthenticatedSoapPeer;
use std::sync::atomic::{AtomicUsize, Ordering};

const SOAP: &str = "https://app.example.test/saml/resolve";
const SSO: &str = "https://idp.example.test/saml/requests";
const SP: &str = "https://app.example.test/saml/metadata";
const IDP: &str = "https://idp.example.test/saml/metadata";
const LIFE: Duration = Duration::from_secs(60);

fn idp_config() -> Result<(IdpConfig, IdpDescriptor), TestError> {
    let config = identity_provider()
        .sso_endpoint(SsoEndpoint::artifact(SSO)?)
        .build_config()?;
    let descriptor = IdpDescriptor::from_metadata_xml(
        config.entity_id().clone(),
        IdentityProvider::new(config.clone()).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((config, descriptor))
}

fn sp_config(url: &str) -> Result<SpConfig, TestError> {
    Ok(SpConfig::builder(
        EntityId::try_new(SP)?,
        AcsEndpoint::post(format!("{SP_BASE}/acs"))?,
    )
    .artifact_resolution_service(ArtifactResolutionService::new(
        INDEX,
        EndpointUrl::try_new(url)?,
    ))
    .build()?)
}

fn peer(id: &str, channel: SoapChannel) -> Result<AuthenticatedSoapPeer, TestError> {
    Ok(AuthenticatedSoapPeer::new(EntityId::try_new(id)?, channel))
}

fn routers(
    delivery: ArtifactDelivery,
    lifetime: Duration,
    caller: Option<AuthenticatedSoapPeer>,
    responder: Option<AuthenticatedSoapPeer>,
) -> Result<(Router, Idp, Arc<AtomicUsize>), TestError> {
    let (config, descriptor) = idp_config()?;
    let saml = Saml::from_config(SP_BASE, sp_config(SOAP)?, descriptor)
        .request_artifacts(delivery, IssuedRequestArtifacts::expire_after(lifetime))
        .in_memory()?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        saml.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let browser = saml.routes(signed_in);
    let endpoint = browser.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let idp = Idp::new_with_request_artifacts(
        IDP_BASE,
        config,
        sp,
        Arc::new(Mutex::new(InMemoryReplayCache::new())),
        move |mut request: Request| {
            assert_eq!(request.uri(), SOAP);
            counter.fetch_add(1, Ordering::Relaxed);
            if let Some(peer) = caller.clone() {
                request.extensions_mut().insert(peer);
            }
            let endpoint = endpoint.clone();
            let responder = responder.clone();
            async move {
                let Ok(mut response) = endpoint.oneshot(request).await;
                if let Some(peer) = responder {
                    response.extensions_mut().insert(peer);
                }
                Ok(response)
            }
        },
    )?;
    Ok((browser, idp, calls))
}

async fn start(sp: Router) -> Result<Response, TestError> {
    Ok(sp
        .oneshot(HttpRequest::get("/saml/login?return_to=/reports").body(Body::empty())?)
        .await?)
}

async fn relay(request: &mut Request) -> Result<String, TestError> {
    let bytes = body::to_bytes(std::mem::take(request.body_mut()), 1 << 20).await?;
    let fields = request.uri().query().map_or(bytes.as_ref(), str::as_bytes);
    let relay = form_urlencoded::parse(fields)
        .find(|(name, _)| name == "RelayState")
        .ok_or("missing RelayState")?
        .1
        .into_owned();
    *request.body_mut() = Body::from(bytes);
    Ok(relay)
}

#[tokio::test]
async fn redirect_and_form_requests_complete_the_original_post_login() -> Result<(), TestError> {
    let channel = SoapChannel::mutually_authenticated_confidential();
    for delivery in [
        ArtifactDelivery::redirect(INDEX),
        ArtifactDelivery::post_form(INDEX),
    ] {
        let (sp, idp, _) = routers(
            delivery,
            LIFE,
            Some(peer(IDP, channel)?),
            Some(peer(SP, channel)?),
        )?;
        let login = start(sp.clone()).await?;
        let cookie = login.headers()[header::SET_COOKIE]
            .to_str()?
            .split_once(';')
            .ok_or("missing cookie attributes")?
            .0
            .to_owned();
        let mut request = if delivery == ArtifactDelivery::redirect(INDEX) {
            assert!(login.status().is_redirection());
            HttpRequest::get(login.headers()[header::LOCATION].to_str()?).body(Body::empty())?
        } else {
            post_form(login, "").await?
        };
        assert_eq!(request.uri().path(), "/saml/requests");
        let state = relay(&mut request).await?;
        let mut callback =
            post_form(idp.routes(authenticate).oneshot(request).await?, &cookie).await?;
        assert_eq!(callback.uri(), "https://app.example.test/saml/acs");
        assert_eq!(relay(&mut callback).await?, state);
        let complete = sp.oneshot(callback).await?;
        assert_eq!(complete.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            complete.headers()[header::LOCATION],
            "https://app.example.test/reports"
        );
    }
    Ok(())
}

#[tokio::test]
async fn expired_and_spent_requests_never_reach_the_login_handler() -> Result<(), TestError> {
    let channel = SoapChannel::mutually_authenticated_confidential();
    for lifetime in [Duration::ZERO, LIFE] {
        let (sp, idp, _) = routers(
            ArtifactDelivery::redirect(INDEX),
            lifetime,
            Some(peer(IDP, channel)?),
            Some(peer(SP, channel)?),
        )?;
        let login = start(sp).await?;
        let url = login.headers()[header::LOCATION].to_str()?;
        let idp = idp.routes(|| async { StatusCode::NO_CONTENT });
        if lifetime == LIFE {
            let first = idp
                .clone()
                .oneshot(HttpRequest::get(url).body(Body::empty())?)
                .await?;
            assert_eq!(first.status(), StatusCode::NO_CONTENT);
        }
        let rejected = idp
            .oneshot(HttpRequest::get(url).body(Body::empty())?)
            .await?;
        assert_eq!(body_text(rejected).await?, "SAML request failed");
    }
    Ok(())
}

#[tokio::test]
async fn both_soap_peers_must_match_and_attest_every_protection() -> Result<(), TestError> {
    let secure = SoapChannel::mutually_authenticated_confidential();
    for (expected, other) in [(IDP, SP), (SP, IDP)] {
        for invalid in [
            None,
            Some(peer(other, secure)?),
            Some(peer(
                expected,
                SoapChannel::new(
                    PartyAuthentication::Unattested,
                    MessageIntegrity::Protected,
                    MessageConfidentiality::Protected,
                ),
            )?),
            Some(peer(
                expected,
                SoapChannel::new(
                    PartyAuthentication::Mutual,
                    MessageIntegrity::Unattested,
                    MessageConfidentiality::Protected,
                ),
            )?),
            Some(peer(
                expected,
                SoapChannel::new(
                    PartyAuthentication::Mutual,
                    MessageIntegrity::Protected,
                    MessageConfidentiality::Unattested,
                ),
            )?),
        ] {
            let valid = Some(peer(other, secure)?);
            let (caller, responder) = if expected == IDP {
                (invalid, valid)
            } else {
                (valid, invalid)
            };
            let (sp, idp, _) = routers(ArtifactDelivery::redirect(INDEX), LIFE, caller, responder)?;
            let login = start(sp).await?;
            let request =
                HttpRequest::get(login.headers()[header::LOCATION].to_str()?).body(Body::empty())?;
            let rejected = idp
                .routes(|| async { StatusCode::NO_CONTENT })
                .oneshot(request)
                .await?;
            assert_eq!(
                body_text(rejected).await?,
                "SAML request failed",
                "checking {expected}"
            );
        }
    }
    Ok(())
}

#[test]
fn startup_requires_a_mounted_resolution_service_at_the_selected_index() -> Result<(), TestError> {
    let (_, descriptor) = idp_config()?;
    let multiple = identity_provider()
        .sso_endpoint(SsoEndpoint::artifact(
            "https://user@idp.example.test/requests",
        )?)
        .sso_endpoint(SsoEndpoint::artifact(SSO)?)
        .build()?;
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        multiple.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let saml = Saml::from_config(SP_BASE, sp_config(SOAP)?, descriptor.clone())
        .request_artifacts(
            ArtifactDelivery::post_form(INDEX),
            IssuedRequestArtifacts::expire_after(LIFE),
        )
        .in_memory()?;
    assert!(matches!(
        saml.replace_identity_provider(1, peer.clone()),
        Err(Error::Configuration(_))
    ));
    let build = Saml::from_config(SP_BASE, sp_config(SOAP)?, peer)
        .request_artifacts(
            ArtifactDelivery::post_form(INDEX),
            IssuedRequestArtifacts::expire_after(LIFE),
        )
        .in_memory();
    assert!(matches!(build, Err(Error::Configuration(_))));
    for (url, index) in [
        (SOAP, INDEX + 1),
        ("https://app.example.test/saml/resolve?tenant=a", INDEX),
        ("https://app.example.test/saml/acs", INDEX),
    ] {
        let build = Saml::from_config(SP_BASE, sp_config(url)?, descriptor.clone())
            .request_artifacts(
                ArtifactDelivery::redirect(index),
                IssuedRequestArtifacts::expire_after(LIFE),
            )
            .in_memory();
        assert!(
            matches!(build, Err(Error::Configuration(_))),
            "{url}, {index}"
        );
    }
    Ok(())
}

#[test]
fn idp_requires_a_published_sp_resolution_service() -> Result<(), TestError> {
    let (config, _) = idp_config()?;
    let sp = saml_rs::ServiceProvider::builder(SP)
        .acs_post(format!("{SP_BASE}/acs"))
        .build()?;
    let descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let build = Idp::new_with_request_artifacts(
        IDP_BASE,
        config,
        descriptor,
        Arc::new(Mutex::new(InMemoryReplayCache::new())),
        |_| async { Err(Error::Unavailable) },
    );
    assert!(matches!(build, Err(Error::Configuration(_))));
    Ok(())
}

#[tokio::test]
async fn a_matching_path_on_another_authority_cannot_redeem_requests() -> Result<(), TestError> {
    let channel = SoapChannel::mutually_authenticated_confidential();
    let (sp, _, _) = routers(
        ArtifactDelivery::redirect(INDEX),
        LIFE,
        Some(peer(IDP, channel)?),
        Some(peer(SP, channel)?),
    )?;
    let request = HttpRequest::post("https://other.example.test/saml/resolve")
        .extension(peer(IDP, channel)?)
        .header(header::CONTENT_TYPE, "text/xml")
        .body(Body::empty())?;
    assert_eq!(sp.oneshot(request).await?.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn foreign_source_and_unknown_index_stop_before_soap() -> Result<(), TestError> {
    let channel = SoapChannel::mutually_authenticated_confidential();
    let (sp, idp, calls) = routers(
        ArtifactDelivery::redirect(INDEX),
        LIFE,
        Some(peer(IDP, channel)?),
        Some(peer(SP, channel)?),
    )?;
    let idp = idp.routes(|| async { StatusCode::NO_CONTENT });
    let login = start(sp).await?;
    let url = url::Url::parse(login.headers()[header::LOCATION].to_str()?)?;
    let delivered = saml_rs::DeliveredArtifact::from_query(url.query().ok_or("missing query")?)?;
    let original = STANDARD.decode(delivered.artifact().as_str())?;
    let mut foreign = original.clone();
    let (_, other) = idp_config()?;
    foreign[4..24].copy_from_slice(&other.artifact_source_id());
    let mut unknown = original;
    unknown[2..4].copy_from_slice(&(INDEX + 1).to_be_bytes());
    for bytes in [foreign, unknown] {
        let mut target = url.clone();
        target
            .query_pairs_mut()
            .clear()
            .extend_pairs(url.query_pairs().filter(|(name, _)| name != "SAMLart"))
            .append_pair("SAMLart", &STANDARD.encode(bytes));
        let rejected = idp
            .clone()
            .oneshot(HttpRequest::get(target.as_str()).body(Body::empty())?)
            .await?;
        assert_eq!(body_text(rejected).await?, "SAML request failed");
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
    let accepted = idp
        .oneshot(HttpRequest::get(url.as_str()).body(Body::empty())?)
        .await?;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    Ok(())
}

#[test]
fn replicas_need_shared_request_artifacts() -> Result<(), TestError> {
    use saml_rs_axum::{Deployment, DiagnosticField, DiagnosticKind};
    let (_, descriptor) = idp_config()?;
    let saml = Saml::from_config(SP_BASE, sp_config(SOAP)?, descriptor)
        .request_artifacts(
            ArtifactDelivery::redirect(INDEX),
            IssuedRequestArtifacts::expire_after(LIFE),
        )
        .in_memory()?;
    assert!(saml
        .diagnostics(Deployment::Replicated, Duration::ZERO, None)
        .iter()
        .any(|d| d.field == DiagnosticField::RequestArtifactStore
            && d.kind == DiagnosticKind::ProcessLocal));
    Ok(())
}
