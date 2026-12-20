//! Exercise an Axum identity provider with a service provider that verifies its answers.
#![cfg(any(
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips",
    feature = "crypto-bergshamra"
))]

use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use saml_rs::{
    AcsEndpoint, AlgorithmPolicy, Artifact, ArtifactDelivery, ArtifactResolutionService,
    ArtifactStore, AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, CertificatePem,
    Credentials, DeliveredArtifact, EndpointUrl, EntityId, FormField, HmacSecret, IdentityProvider,
    IdentityProviderBuilder, IdpDescriptor, IdpValidationPolicy, InMemoryReplayCache,
    IssuedArtifact, IssuedArtifacts, MessageAuthentication, MetadataTrustPolicy, NameId,
    PrivateKeyPem, RelayState, SamlError, ServiceProvider, SignatureAlgorithm, SpDescriptor,
    SpValidationPolicy, SsoAssertion, SsoEndpoint, SsoResponseBinding, SsoSession, Status,
    SubordinateStatusCode,
};
use saml_rs_axum::{Error, Idp, IdpLogin};
use tower::ServiceExt;
use url::{form_urlencoded, Url};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BASE: &str = "https://idp.example.org/federation";
const IDP: &str = "https://idp.example.org/federation/metadata";
const SSO: &str = "https://idp.example.org/federation/sso";
const SIMPLE: &str = "https://idp.example.org/federation/simple";
const SP: &str = "https://sp.example.org/metadata";
const ACS: &str = "https://sp.example.org/acs";
const SIMPLE_ACS: &str = "https://sp.example.org/acs/simple";

fn service_provider(signing: AuthnRequestSigningPolicy, acs: &str) -> TestResult<ServiceProvider> {
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = signing;
    Ok(ServiceProvider::builder(SP)
        .acs_endpoint(AcsEndpoint::post(acs)?.with_index(0))
        .acs_endpoint(AcsEndpoint::simple_sign(SIMPLE_ACS)?.with_index(1))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ))
        .validation(validation)
        .build()?)
}

fn idp_config() -> IdentityProviderBuilder {
    idp_at(SSO)
}

fn idp_at(target: &str) -> IdentityProviderBuilder {
    IdentityProvider::builder(IDP)
        .sso_redirect(target)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
            )),
            PrivateKeyPem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-key.pem"
            )),
        ))
}

fn descriptor(sp: &ServiceProvider) -> TestResult<SpDescriptor> {
    Ok(SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?)
}

fn idp(sp: &ServiceProvider, policy: AuthnRequestValidationPolicy) -> TestResult<Idp> {
    let mut validation = IdpValidationPolicy::default();
    validation.authn_request_signatures = policy;
    let config = idp_config()
        .sso_post(SSO)
        .sso_endpoint(SsoEndpoint::simple_sign(SIMPLE)?)
        .validation(validation)
        .build_config()?;
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(10)));
    Ok(Idp::new(BASE, config, descriptor(sp)?, replay)?)
}

async fn body(response: Response) -> TestResult<String> {
    assert_eq!(response.status(), StatusCode::OK);
    Ok(String::from_utf8(
        to_bytes(response.into_body(), 1 << 20).await?.to_vec(),
    )?)
}

async fn metadata(app: &Router) -> TestResult<IdpDescriptor> {
    let request = Request::get("/federation/metadata").body(Body::empty())?;
    let response = app.clone().oneshot(request).await?;
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/samlmetadata+xml"
    );
    Ok(IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        &body(response).await?,
        MetadataTrustPolicy::Unverified,
    )?)
}

fn post(path: &str, fields: &[FormField]) -> TestResult<Request<Body>> {
    let encoded = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().map(|f| (f.name(), f.value())))
        .finish();
    Ok(Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(encoded))?)
}

async fn response_form(response: Response, acs: &str) -> TestResult<Vec<FormField>> {
    assert!(response.headers()[header::CACHE_CONTROL]
        .to_str()?
        .contains("no-store"));
    let page = body(response).await?;
    let document = roxmltree::Document::parse_with_options(
        &page,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let form = document
        .descendants()
        .find(|node| node.has_tag_name("form"))
        .ok_or("missing response form")?;
    assert_eq!(form.attribute("action"), Some(acs));
    form.descendants()
        .filter(|node| node.has_tag_name("input") && node.attribute("type") == Some("hidden"))
        .map(|input| {
            Ok(FormField::new(
                input.attribute("name").ok_or("missing field name")?,
                input.attribute("value").ok_or("missing field value")?,
            ))
        })
        .collect()
}

async fn identify(
    State(subject): State<NameId>,
    _extensions: axum::http::Extensions,
    login: IdpLogin,
) -> Result<Response, Error> {
    assert_eq!(
        login.received().authentication(),
        MessageAuthentication::Authenticated
    );
    login
        .accept(SsoAssertion::new(subject, SystemTime::now()))
        .await
}

fn failure_status(result: Result<SsoSession, SamlError>) -> TestResult<Status> {
    match result {
        Err(SamlError::StatusNotSuccess { status, .. }) => Ok(status),
        Err(error) => Err(error.into()),
        Ok(_) => Err("the SP accepted a denied login".into()),
    }
}

#[test]
fn idp_requires_the_credential_selected_by_its_signature_algorithm() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let peer = descriptor(&sp)?;
    let build = |config| {
        Idp::new(
            BASE,
            config,
            peer.clone(),
            Arc::new(Mutex::new(InMemoryReplayCache::new())),
        )
    };
    let shared = Credentials::default().with_hmac_secret(HmacSecret::try_new([42; 32])?);
    let mut hmac = AlgorithmPolicy::default();
    hmac.signature =
        SignatureAlgorithm::Custom("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256".into());
    for config in [
        idp_config().credentials(shared.clone()).build_config()?,
        idp_config()
            .into_config_builder()?
            .algorithms(hmac.clone())
            .build()?,
    ] {
        assert!(matches!(build(config), Err(Error::Configuration(_))));
    }
    build(
        idp_config()
            .credentials(shared)
            .into_config_builder()?
            .algorithms(hmac)
            .build()?,
    )?;
    let external = Credentials::rsa_sha256_signer(
        CertificatePem::new(include_str!(
            "../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
        )),
        |_| Err(std::io::Error::other("signer unavailable during setup")),
    );
    build(idp_config().credentials(external).build_config()?)?;
    Ok(())
}

#[test]
fn mount_rejects_foreign_and_ambiguous_login_routes_before_serving() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    for extra in [
        SsoEndpoint::simple_sign("https://idp.example.org/federation-old/sso")?,
        SsoEndpoint::simple_sign("https://other.example.org/federation/post")?,
        SsoEndpoint::redirect(SIMPLE)?,
        SsoEndpoint::simple_sign(SSO)?,
        SsoEndpoint::simple_sign(IDP)?,
        SsoEndpoint::artifact("https://idp.example.org/federation/requests")?,
    ] {
        let config = idp_config()
            .sso_post(SSO)
            .sso_endpoint(extra)
            .build_config()?;
        let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
        assert!(matches!(
            Idp::new(BASE, config, descriptor(&sp)?, replay),
            Err(Error::Configuration(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn redirect_preserves_the_signed_query_and_issues_only_one_response() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let app = idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?
        .routes(identify)
        .with_state(NameId::new("alice"));
    let descriptor = metadata(&app).await?;
    let started = sp
        .identity_provider(&descriptor)
        .login()
        .relay_state(RelayState::try_new("a+b & c")?)
        .redirect()?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let target = &url[url::Position::BeforePath..];
    let head = Request::head(target).body(Body::empty())?;
    assert_eq!(
        app.clone().oneshot(head).await?.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    let mixed = Request::get(format!("{target}&SAML%61rt=other")).body(Body::empty())?;
    assert_eq!(
        app.clone().oneshot(mixed).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let get = || {
        Request::get(target)
            .header(header::HOST, "proxy.internal")
            .body(Body::empty())
    };
    let fields = response_form(app.clone().oneshot(get()?).await?, ACS).await?;
    let session = sp
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .post(fields, &mut InMemoryReplayCache::new())?;
    assert_eq!(session.name_id().map(NameId::value), Some("alice"));
    assert_eq!(
        body(app.oneshot(get()?).await?).await?,
        "SAML request failed"
    );
    Ok(())
}

#[tokio::test]
async fn simple_sign_uses_the_indexed_response_binding() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let app = idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?
        .allow_simple_sign_responses()
        .routes(identify)
        .with_state(NameId::new("bob"));
    let descriptor = metadata(&app).await?;
    let started = sp
        .identity_provider(&descriptor)
        .login()
        .acs_index(1)
        .simple_sign()?;
    let request = post("/federation/simple", started.outbound.post_form()?.fields())?;
    let fields = response_form(app.oneshot(request).await?, SIMPLE_ACS).await?;
    assert!(fields.iter().any(|field| field.name() == "Signature"));
    let session = sp
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .simple_sign(fields, &mut InMemoryReplayCache::new())?;
    assert_eq!(session.name_id().map(NameId::value), Some("bob"));
    Ok(())
}

#[tokio::test]
async fn a_post_request_cannot_enable_simple_sign_responses_for_the_idp() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let host = || -> TestResult<Idp> {
        Ok(Idp::new(
            BASE,
            idp_config().sso_post(SSO).build_config()?,
            descriptor(&sp)?,
            Arc::new(Mutex::new(InMemoryReplayCache::new())),
        )?)
    };
    let disabled = host()?.routes(StatusCode::IM_A_TEAPOT);
    let descriptor = metadata(&disabled).await?;
    let started = sp
        .identity_provider(&descriptor)
        .login()
        .response_binding(SsoResponseBinding::SimpleSign)
        .post()?;
    let request = || post("/federation/sso", started.outbound.post_form()?.fields());
    assert_eq!(
        body(disabled.oneshot(request()?).await?).await?,
        "SAML request failed"
    );
    let enabled = host()?
        .allow_simple_sign_responses()
        .routes(identify)
        .with_state(NameId::new("alice"));
    let reply = response_form(enabled.oneshot(request()?).await?, SIMPLE_ACS).await?;
    let session = sp
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .simple_sign(reply, &mut InMemoryReplayCache::new())?;
    assert_eq!(session.name_id().map(NameId::value), Some("alice"));
    Ok(())
}

#[tokio::test]
async fn invalid_post_skips_the_handler_and_leaves_the_signed_request_usable() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let app = idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?.routes(StatusCode::NO_CONTENT);
    let descriptor = metadata(&app).await?;
    let started = sp.identity_provider(&descriptor).login().post()?;
    let fields = started.outbound.post_form()?.fields();
    let mixed = app
        .clone()
        .oneshot(post("/federation/sso?SAMLRequest=extra", fields)?)
        .await?;
    assert_eq!(mixed.status(), StatusCode::BAD_REQUEST);
    for extra in [
        "SAMLRequest",
        "SAMLart",
        "SAMLResponse",
        "Signature",
        "SAMLEncoding",
    ] {
        let mut ambiguous = fields.to_vec();
        ambiguous.push(FormField::new(extra, "invalid"));
        let response = app
            .clone()
            .oneshot(post("/federation/sso", &ambiguous)?)
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "extra {extra}");
    }
    let wrong_endpoint = app
        .clone()
        .oneshot(post("/federation/simple", fields)?)
        .await?;
    assert_eq!(body(wrong_endpoint).await?, "SAML request failed");
    let response = app.oneshot(post("/federation/sso", fields)?).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn post_preserves_a_literal_replacement_character_but_rejects_invalid_utf8() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let app = idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?
        .routes(identify)
        .with_state(NameId::new("alice"));
    let descriptor = metadata(&app).await?;
    let relay = RelayState::try_new("a+b \u{fffd} & c")?;
    let started = sp
        .identity_provider(&descriptor)
        .login()
        .relay_state(relay.clone())
        .post()?;
    let fields = started.outbound.post_form()?.fields();
    let (parts, payload) = post("/federation/sso", fields)?.into_parts();
    let encoded = String::from_utf8(to_bytes(payload, 1 << 20).await?.to_vec())?;
    let malformed = Request::from_parts(parts, Body::from(encoded.replace("%EF%BF%BD", "%FF")));
    let rejected = app.clone().oneshot(malformed).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);

    let answer = app.oneshot(post("/federation/sso", fields)?).await?;
    let reply = response_form(answer, ACS).await?;
    let echoed = reply.iter().find(|field| field.name() == "RelayState");
    assert_eq!(echoed.map(FormField::value), Some(relay.as_str()));
    sp.identity_provider(&descriptor)
        .finish_login(&started.pending)
        .post(reply, &mut InMemoryReplayCache::new())?;
    Ok(())
}

#[tokio::test]
async fn host_can_deny_an_unsigned_request_with_a_signed_status() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::DoNotSign, ACS)?;
    let app =
        idp(&sp, AuthnRequestValidationPolicy::AllowUnsigned)?.routes(|login: IdpLogin| async {
            assert_eq!(
                login.received().authentication(),
                MessageAuthentication::Unauthenticated
            );
            login
                .deny(Status::responder().with_subordinate(SubordinateStatusCode::request_denied()))
                .await
        });
    let descriptor = metadata(&app).await?;
    let started = sp.identity_provider(&descriptor).login().post()?;
    let request = post("/federation/sso", started.outbound.post_form()?.fields())?;
    let fields = response_form(app.oneshot(request).await?, ACS).await?;
    let result = sp
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .post(fields, &mut InMemoryReplayCache::new());
    assert_eq!(
        failure_status(result)?,
        Status::responder().with_subordinate(SubordinateStatusCode::request_denied())
    );
    Ok(())
}

#[tokio::test]
async fn core_refusal_answers_the_sp_before_the_handler_runs() -> TestResult {
    let sp = service_provider(AuthnRequestSigningPolicy::DoNotSign, ACS)?;
    let app =
        idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?.routes(StatusCode::IM_A_TEAPOT);
    let descriptor = metadata(&app).await?;
    let started = sp.identity_provider(&descriptor).login().post()?;
    let request = post("/federation/sso", started.outbound.post_form()?.fields())?;
    let fields = response_form(app.oneshot(request).await?, ACS).await?;
    let result = sp
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .post(fields, &mut InMemoryReplayCache::new());
    assert_eq!(
        failure_status(result)?,
        Status::requester().with_subordinate(SubordinateStatusCode::request_denied())
    );
    Ok(())
}

#[tokio::test]
async fn an_undeliverable_refusal_leaves_room_for_a_secure_artifact() -> TestResult {
    #[derive(Clone)]
    struct OneSlot {
        slot: Arc<OnceLock<Artifact>>,
        entries: Arc<Mutex<IssuedArtifacts>>,
    }

    impl ArtifactStore for OneSlot {
        fn lifetime(&self) -> Result<Duration, SamlError> {
            self.entries.lifetime()
        }

        fn store(&mut self, artifact: &Artifact, entry: IssuedArtifact) -> Result<(), SamlError> {
            self.slot
                .set(artifact.clone())
                .map_err(|_| SamlError::artifact_store_unavailable("full"))?;
            self.entries.store(artifact, entry)
        }

        fn lookup(&mut self, key: &Artifact) -> Result<Option<IssuedArtifact>, SamlError> {
            self.entries.lookup(key)
        }

        fn consume(&mut self, key: &Artifact, entry: &IssuedArtifact) -> Result<bool, SamlError> {
            self.entries.consume(key, entry)
        }
    }

    let mut store = OneSlot {
        slot: Arc::new(OnceLock::new()),
        entries: Arc::new(Mutex::new(IssuedArtifacts::expire_after(
            Duration::from_secs(60),
        ))),
    };
    let mut policy = SpValidationPolicy::default();
    policy.authn_request_signing = AuthnRequestSigningPolicy::DoNotSign;
    let sp = ServiceProvider::builder(SP)
        .acs_endpoint(
            AcsEndpoint::artifact("http://sp.example.org/acs")?
                .with_index(1)
                .with_default(),
        )
        .acs_endpoint(AcsEndpoint::artifact(ACS)?.with_index(2))
        .validation(policy);
    let trusted = descriptor(&sp.clone().build()?)?;
    let sp = sp
        .acs_endpoint(AcsEndpoint::artifact("https://old.example.org/acs")?.with_index(3))
        .build()?;
    let router = |signatures| -> TestResult<Router> {
        let mut policy = IdpValidationPolicy::default();
        policy.authn_request_signatures = signatures;
        let config = idp_config()
            .sso_post(SSO)
            .artifact_resolution_service(ArtifactResolutionService::new(
                7,
                EndpointUrl::try_new(format!("{BASE}/resolve"))?,
            ))
            .validation(policy)
            .build_config()?;
        let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
        Ok(Idp::new(BASE, config, trusted.clone(), replay)?
            .with_artifacts(ArtifactDelivery::redirect(7), store.clone())?
            .routes(StatusCode::IM_A_TEAPOT))
    };
    let require_signed = router(AuthnRequestValidationPolicy::RequireSigned)?;
    let allow_unsigned = router(AuthnRequestValidationPolicy::AllowUnsigned)?;
    let idp = metadata(&require_signed).await?;
    let request = |index| -> TestResult<Request<Body>> {
        let started = sp.identity_provider(&idp).login().acs_index(index).post()?;
        post("/federation/sso", started.outbound.post_form()?.fields())
    };
    for (app, index) in [(allow_unsigned, 3), (require_signed.clone(), 1)] {
        let denied = app.oneshot(request(index)?).await?;
        assert_eq!(denied.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(store.slot.get().is_none(), "stored refusal for ACS {index}");
    }
    let response = require_signed.clone().oneshot(request(2)?).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let url = Url::parse(response.headers()[header::LOCATION].to_str()?)?;
    assert_eq!(&url[..url::Position::AfterPath], ACS);
    let delivered = DeliveredArtifact::from_query(url.query().ok_or("missing artifact")?)?;
    assert!(store.lookup(delivered.artifact())?.is_some());
    let full = require_signed.oneshot(request(2)?).await?;
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!full.headers().contains_key(header::LOCATION));
    Ok(())
}

#[tokio::test]
async fn expired_signed_request_gets_a_refusal_on_the_requested_binding() -> TestResult {
    let expired = SystemTime::now() - Duration::from_secs(11 * 60);
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?.with_clock(move || expired);
    let app = idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?
        .allow_simple_sign_responses()
        .routes(StatusCode::IM_A_TEAPOT);
    let descriptor = metadata(&app).await?;
    let started = sp
        .identity_provider(&descriptor)
        .login()
        .response_binding(SsoResponseBinding::SimpleSign)
        .post()?;
    let request = || post("/federation/sso", started.outbound.post_form()?.fields());
    let disabled =
        idp(&sp, AuthnRequestValidationPolicy::RequireSigned)?.routes(StatusCode::IM_A_TEAPOT);
    assert_eq!(
        body(disabled.oneshot(request()?).await?).await?,
        "SAML request failed"
    );
    let fields = response_form(app.oneshot(request()?).await?, SIMPLE_ACS).await?;
    let result = sp
        .with_clock(SystemTime::now)
        .identity_provider(&descriptor)
        .finish_login(&started.pending)
        .simple_sign(fields, &mut InMemoryReplayCache::new());
    assert_eq!(
        failure_status(result)?,
        Status::requester().with_subordinate(SubordinateStatusCode::request_denied())
    );
    Ok(())
}

#[tokio::test]
async fn unpublished_assertion_consumer_skips_the_handler_and_uses_trusted_metadata() -> TestResult
{
    let trusted = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    let app =
        idp(&trusted, AuthnRequestValidationPolicy::RequireSigned)?.routes(StatusCode::IM_A_TEAPOT);
    let descriptor = metadata(&app).await?;
    let sp = service_provider(
        AuthnRequestSigningPolicy::Sign,
        "https://other.example.org/acs",
    )?;
    let started = sp.identity_provider(&descriptor).login().post()?;
    let request = post("/federation/sso", started.outbound.post_form()?.fields())?;
    response_form(app.oneshot(request).await?, ACS).await?;
    Ok(())
}

#[test]
fn custom_delivery_checks_redirects_even_in_loopback_mode() -> TestResult {
    use saml_rs_axum::BrowserDelivery;
    let sp = service_provider(AuthnRequestSigningPolicy::Sign, ACS)?;
    for target in ["http://localhost:3101/sso", "http://remote.example/sso"] {
        let idp = idp_at(target).build()?;
        let descriptor = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let outbound = sp
            .identity_provider(&descriptor)
            .login()
            .redirect()?
            .outbound;
        assert!(matches!(
            BrowserDelivery::default().outbound(&outbound),
            Err(Error::Configuration(_))
        ));
        let response = BrowserDelivery::AllowLoopbackHttp.outbound(&outbound);
        if target == "http://localhost:3101/sso" {
            let response = response?;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                response.headers()[header::LOCATION],
                outbound.redirect_url()?
            );
        } else {
            assert!(matches!(response, Err(Error::Configuration(_))));
        }
    }
    Ok(())
}
