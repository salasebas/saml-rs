use super::*;
use axum::handler::Handler;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use saml_axum::{AuthenticatedSoapPeer, MemoryStore};
use saml_rs::{
    AcsEndpoint, AuthnRequestSigningPolicy, IssuedRequestArtifacts, ReplayCache, ReplayKey,
    SamlError, ServiceProvider, SoapChannel, SpConfig, SpValidationPolicy, SsoEndpoint, Status,
};
use std::{
    future::pending,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::{Barrier, Semaphore};

const SSO: &str = "https://idp.example.test/saml/requests";
const SOAP: &str = "https://app.example.test/saml/resolve";
const IDP_SLOTS: u8 = 8;

fn forged(source_id: [u8; 20], handle: u8) -> String {
    let mut bytes = vec![0, 4];
    bytes.extend(INDEX.to_be_bytes());
    bytes.extend(source_id);
    bytes.extend([handle; 20]);
    form_urlencoded::byte_serialize(STANDARD.encode(bytes).as_bytes()).collect()
}

fn location(response: &Response) -> Result<&str, TestError> {
    Ok(response.headers()[header::LOCATION].to_str()?)
}

fn get(url: &str) -> Result<Request, TestError> {
    Ok(HttpRequest::get(url).body(Body::empty())?)
}

fn entity(id: &str) -> Result<AuthenticatedSoapPeer, TestError> {
    Ok(AuthenticatedSoapPeer::new(
        EntityId::try_new(format!("{id}/metadata"))?,
        SoapChannel::mutually_authenticated_confidential(),
    ))
}

type Shared = Arc<Mutex<InMemoryReplayCache>>;

fn cache(limit: usize) -> Shared {
    Arc::new(Mutex::new(
        InMemoryReplayCache::new().with_max_entries(limit),
    ))
}

#[derive(Clone, Default)]
struct Claims(Arc<Mutex<Vec<(ReplayKey, SystemTime)>>>);

impl ReplayCache for Claims {
    fn check_and_store(&mut self, key: ReplayKey, until: SystemTime) -> Result<(), SamlError> {
        let mut claims = self.0.lock().map_err(|_| {
            SamlError::Invalid("the lock on the recorded claims is poisoned".into())
        })?;
        claims.push((key, until));
        Ok(())
    }
}

struct Requests {
    sp: Router,
    idp: Router,
    signer: ServiceProvider,
    descriptor: IdpDescriptor,
    source: [u8; 20],
    hang: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    waiting: Arc<Semaphore>,
}

impl Requests {
    fn new(replay: InMemoryReplayCache) -> Result<Self, TestError> {
        Self::handling(Arc::new(Mutex::new(replay)), None, || async {
            StatusCode::NO_CONTENT
        })
    }

    fn recording(replay: InMemoryReplayCache, artifacts: Shared) -> Result<Self, TestError> {
        Self::handling(Arc::new(Mutex::new(replay)), Some(artifacts), || async {
            StatusCode::NO_CONTENT
        })
    }

    fn handling<T: 'static>(
        replay: impl ReplayCache + Clone + Send + Sync + 'static,
        artifacts: Option<Shared>,
        handler: impl Handler<T, ()>,
    ) -> Result<Self, TestError> {
        let config = identity_provider()
            .sso_redirect(format!("{IDP_BASE}/sso"))
            .sso_endpoint(SsoEndpoint::artifact(SSO)?)
            .build_config()?;
        let descriptor = IdpDescriptor::from_metadata_xml(
            config.entity_id().clone(),
            IdentityProvider::new(config.clone()).metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let mut validation = SpValidationPolicy::default();
        validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
        let sp_config = SpConfig::builder(
            EntityId::try_new(format!("{SP_BASE}/metadata"))?,
            AcsEndpoint::post(format!("{SP_BASE}/acs"))?,
        )
        .artifact_resolution_service(ArtifactResolutionService::new(
            INDEX,
            EndpointUrl::try_new(SOAP)?,
        ))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../../examples/axum-sp/keys/sp-cert.pem"
            )),
            PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
        ))
        .validation(validation)
        .build()?;
        let saml = Saml::from_config(SP_BASE, sp_config.clone(), descriptor.clone())
            .request_artifacts(
                ArtifactDelivery::redirect(INDEX),
                IssuedRequestArtifacts::expire_after(Duration::from_secs(60)),
            )
            .in_memory()?;
        let trusted = SpDescriptor::from_metadata_xml(
            sp_config.entity_id().clone(),
            saml.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let source = trusted.artifact_source_id();
        let sp = saml.routes(signed_in);
        let hang = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let waiting = Arc::new(Semaphore::new(0));
        let (caller, responder) = (entity(IDP_BASE)?, entity(SP_BASE)?);
        let (endpoint, stop, counter, started) =
            (sp.clone(), hang.clone(), calls.clone(), waiting.clone());
        let mut idp = Idp::new_with_request_artifacts(
            IDP_BASE,
            config,
            trusted,
            replay,
            move |mut request: Request| {
                counter.fetch_add(1, Ordering::Relaxed);
                let hang = stop.load(Ordering::Relaxed);
                started.add_permits(1);
                request.extensions_mut().insert(caller.clone());
                let (endpoint, responder) = (endpoint.clone(), responder.clone());
                async move {
                    if hang {
                        pending::<()>().await;
                    }
                    let Ok(mut response) = endpoint.oneshot(request).await;
                    response.extensions_mut().insert(responder);
                    Ok(response)
                }
            },
        )?;
        if let Some(artifacts) = artifacts {
            idp = idp.with_artifact_replay_cache(artifacts);
        }
        Ok(Self {
            sp,
            idp: idp.routes(handler),
            signer: ServiceProvider::new(sp_config),
            descriptor,
            source,
            hang,
            calls,
            waiting,
        })
    }

    fn forge(&self, handle: u8) -> String {
        format!("{SSO}?SAMLart={}", forged(self.source, handle))
    }

    async fn send(&self, url: &str) -> Result<StatusCode, TestError> {
        Ok(self.idp.clone().oneshot(get(url)?).await?.status())
    }

    fn signed_redirect(&self) -> Result<String, TestError> {
        let started = self
            .signer
            .identity_provider(&self.descriptor)
            .login()
            .redirect()?;
        Ok(started.outbound.redirect_url()?.to_owned())
    }
}

#[tokio::test]
async fn unconfirmed_request_artifacts_leave_the_replay_cache_to_logins() -> Result<(), TestError> {
    let flow = Requests::new(InMemoryReplayCache::new().with_max_entries(2))?;
    for handle in 0..3 {
        assert_eq!(flow.send(&flow.forge(handle)).await?, StatusCode::OK);
    }
    let signed = flow.signed_redirect()?;
    assert_eq!(flow.send(&signed).await?, StatusCode::NO_CONTENT);
    let start = flow
        .sp
        .clone()
        .oneshot(HttpRequest::get("/saml/login").body(Body::empty())?)
        .await?;
    assert_eq!(flow.send(location(&start)?).await?, StatusCode::NO_CONTENT);

    let calls = flow.calls.load(Ordering::Relaxed);
    for spent in [&signed, location(&start)?, &flow.forge(0)] {
        assert_eq!(flow.send(spent).await?, StatusCode::OK, "{spent}");
    }
    assert_eq!(flow.calls.load(Ordering::Relaxed), calls);
    Ok(())
}

#[tokio::test]
async fn a_request_received_by_artifact_claims_only_its_id_for_the_acceptance_window(
) -> Result<(), TestError> {
    let logins = Claims::default();
    let flow = Requests::handling(logins.clone(), None, || async { StatusCode::NO_CONTENT })?;
    let start = flow
        .sp
        .clone()
        .oneshot(HttpRequest::get("/saml/login").body(Body::empty())?)
        .await?;
    let before = SystemTime::now();
    assert_eq!(flow.send(location(&start)?).await?, StatusCode::NO_CONTENT);
    let after = SystemTime::now();

    let claims = logins.0.lock().map_err(|_| "poisoned claims")?;
    let [(ReplayKey::AuthnRequest(_), until)] = claims.as_slice() else {
        return Err(format!("unexpected claims in the login cache: {claims:?}").into());
    };
    let age_limit_and_skew_each_way = Duration::from_secs(900);
    let kept = age_limit_and_skew_each_way + Duration::from_secs(1);
    assert!((before + kept..=after + kept).contains(until), "{until:?}");
    Ok(())
}

#[tokio::test]
async fn a_full_artifact_cache_shared_by_replicas_refuses_only_artifact_requests(
) -> Result<(), TestError> {
    let artifacts = cache(2);
    let replica = || Requests::recording(InMemoryReplayCache::new(), artifacts.clone());
    let (first, second) = (replica()?, replica()?);
    assert_eq!(first.send(&first.forge(0)).await?, StatusCode::OK);
    assert_eq!(second.send(&second.forge(0)).await?, StatusCode::OK);
    assert_eq!(second.calls.load(Ordering::Relaxed), 0);
    assert_eq!(second.send(&second.forge(1)).await?, StatusCode::OK);
    for flow in [&first, &second] {
        assert_eq!(
            flow.send(&flow.forge(2)).await?,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            flow.send(&flow.signed_redirect()?).await?,
            StatusCode::NO_CONTENT
        );
    }
    Ok(())
}

#[tokio::test]
async fn login_handlers_hold_no_slot_while_they_decide() -> Result<(), TestError> {
    let ready = Arc::new(Barrier::new(IDP_SLOTS.into()));
    let decide = move |login: IdpLogin| {
        let ready = ready.clone();
        async move {
            ready.wait().await;
            login.deny(Status::responder()).await?;
            Ok::<_, Error>(StatusCode::NO_CONTENT)
        }
    };
    let flow = Requests::handling(cache(1024), None, decide)?;
    let mut logins = Vec::new();
    for _ in 0..IDP_SLOTS {
        let request = get(&flow.signed_redirect()?)?;
        logins.push(tokio::spawn(flow.idp.clone().oneshot(request)));
    }
    for login in logins {
        assert_eq!(login.await??.status(), StatusCode::NO_CONTENT);
    }
    Ok(())
}

#[tokio::test]
async fn hanging_request_resolution_leaves_slots_for_other_logins() -> Result<(), TestError> {
    let flow = Requests::new(InMemoryReplayCache::new())?;
    flow.hang.store(true, Ordering::Relaxed);
    let mut held = Vec::new();
    for handle in 0..IDP_SLOTS {
        let idp = flow.idp.clone();
        let request = get(&flow.forge(handle))?;
        held.push(tokio::spawn(idp.oneshot(request)));
    }
    let _started = flow.waiting.acquire_many(IDP_SLOTS.into()).await?;
    assert_eq!(
        flow.send(&flow.signed_redirect()?).await?,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        flow.send(&flow.forge(8)).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for request in held {
        request.abort();
    }
    Ok(())
}

async fn start(saml: &Saml, binding: SsoResponseBinding) -> Result<(String, String), TestError> {
    let started = saml
        .login()
        .send(move |login| login.response_binding(binding).redirect())
        .await?;
    let (cookie, _) = started.headers()[header::SET_COOKIE]
        .to_str()?
        .split_once(';')
        .ok_or("missing cookie attributes")?;
    Ok((location(&started)?.to_owned(), cookie.to_owned()))
}

async fn forged_callback(saml: &Saml, handle: u8) -> Result<Request, TestError> {
    let (url, cookie) = start(saml, SsoResponseBinding::Artifact).await?;
    let url = url::Url::parse(&url)?;
    let (_, relay) = url
        .query_pairs()
        .find(|(name, _)| name == "RelayState")
        .ok_or("missing RelayState")?;
    let relay: String = form_urlencoded::byte_serialize(relay.as_bytes()).collect();
    let issuer = identity_provider()
        .sso_redirect(format!("{IDP_BASE}/sso"))
        .build_config()?;
    let issuer = IdpDescriptor::from_metadata_xml(
        issuer.entity_id().clone(),
        IdentityProvider::new(issuer).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let artifact = forged(issuer.artifact_source_id(), handle);
    Ok(HttpRequest::get(format!(
        "{SP_BASE}/artifact?SAMLart={artifact}&RelayState={relay}"
    ))
    .header(header::COOKIE, cookie)
    .body(Body::empty())?)
}

async fn post_login(saml: &Saml, idp: &Router) -> Result<StatusCode, TestError> {
    let (url, cookie) = start(saml, SsoResponseBinding::Post).await?;
    let callback = post_form(idp.clone().oneshot(get(&url)?).await?, &cookie).await?;
    let app = saml.routes(signed_in);
    Ok(app.oneshot(callback).await?.status())
}

#[tokio::test]
async fn unconfirmed_response_artifacts_leave_the_replay_cache_to_logins() -> Result<(), TestError>
{
    let delivery = ArtifactDelivery::redirect(INDEX);
    let (saml, idp) = parties_with(delivery, identity, |builder| {
        builder.stores(MemoryStore::new(16), cache(4))
    })?;
    let app = saml.routes(signed_in);
    for handle in 0..5 {
        let refused = app.clone().oneshot(forged_callback(&saml, handle).await?);
        assert_eq!(refused.await?.status(), StatusCode::OK);
    }
    assert_eq!(post_login(&saml, &idp).await?, StatusCode::SEE_OTHER);
    let honest = callback(&saml, idp, delivery).await?;
    assert_eq!(app.oneshot(honest).await?.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn a_full_artifact_cache_refuses_only_artifact_responses() -> Result<(), TestError> {
    let delivery = ArtifactDelivery::redirect(INDEX);
    let (saml, idp) = parties_with(delivery, identity, |builder| {
        builder.artifact_replay_cache(cache(1)).in_memory()
    })?;
    let app = saml.routes(signed_in);
    for (handle, status) in [(0, StatusCode::OK), (1, StatusCode::SERVICE_UNAVAILABLE)] {
        let callback = forged_callback(&saml, handle).await?;
        assert_eq!(app.clone().oneshot(callback).await?.status(), status);
    }
    assert_eq!(post_login(&saml, &idp).await?, StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn hanging_response_resolution_leaves_slots_for_other_logins() -> Result<(), TestError> {
    let waiting = Arc::new(Semaphore::new(0));
    let started = waiting.clone();
    let (saml, idp) = parties(ArtifactDelivery::redirect(INDEX), move |router| {
        router.layer(middleware::map_request(move |request: Request| {
            started.add_permits(1);
            async move {
                pending::<()>().await;
                request
            }
        }))
    })?;
    let held = tokio::spawn(
        saml.routes(signed_in)
            .oneshot(forged_callback(&saml, 0).await?),
    );
    let _started = waiting.acquire().await?;
    assert_eq!(post_login(&saml, &idp).await?, StatusCode::SEE_OTHER);
    held.abort();
    Ok(())
}
