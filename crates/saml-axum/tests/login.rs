//! Browser sign-in through a service provider mounted in an Axum application.

#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]

use std::{
    error::Error,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, Request, StatusCode},
    response::{AppendHeaders, IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use saml_axum::{Event, MemoryStore, Outcome, Saml, Stage, VerifiedLogin};
use saml_rs::{
    constants::namespace, AssertionId, Attribute, AttributeNameFormat, AttributeValue, Attributes,
    AuthnContextComparison, AuthnContextReference, AuthnRequest, CertificatePem, Credentials,
    EntityId, ForceAuthn, FormField, IdentityProvider, IdpDescriptor, InMemoryReplayCache,
    MetadataTrustPolicy, NameId, NameIdFormat, PostForm, PrivateKeyPem, Received, RelayState,
    ReplayCache, ReplayKey, RequestedAuthnContext, SamlError, ServiceProvider, SpDescriptor,
    SsoAssertion,
};
use tower::ServiceExt as _;
use url::{form_urlencoded, Url};

#[path = "login/continuation.rs"]
mod continuation;
#[path = "login/correlation.rs"]
mod correlation;
#[path = "login/deployment.rs"]
mod deployment;
#[path = "login/diagnostics.rs"]
mod diagnostics;
#[path = "login/limits.rs"]
mod limits;
#[path = "login/tenants.rs"]
mod tenants;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const MOUNT: &str = "https://app.example.test/saml";
const SP: &str = "https://app.example.test/saml/metadata";
const IDP: &str = "https://idp.example.test/metadata";
const LOGIN: &str = "/saml/login";
const ACS: &str = "/saml/acs";
const REQUEST_AGE: Duration = Duration::from_secs(120);

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(2_208_988_800)
}

fn account(value: &str) -> NameId {
    NameId::new(value)
        .with_format(NameIdFormat::Persistent)
        .with_name_qualifier(IDP)
        .with_sp_name_qualifier(SP)
}

fn identity_provider() -> TestResult<IdentityProvider> {
    provider_with(idp_credentials())
}

fn idp_credentials() -> Credentials {
    Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
        )),
        PrivateKeyPem::new(include_str!(
            "../../../examples/axum-sp/keys/keycloak-realm-key.pem"
        )),
    )
}

fn provider_with(credentials: Credentials) -> TestResult<IdentityProvider> {
    Ok(IdentityProvider::builder(IDP)
        .sso_redirect("https://idp.example.test/redirect")
        .sso_post("https://idp.example.test/post")
        .credentials(credentials)
        .build()?
        .with_clock(now))
}

fn descriptor(idp: &IdentityProvider) -> TestResult<IdpDescriptor> {
    Ok(IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?)
}

fn sp_descriptor(metadata: &str) -> TestResult<SpDescriptor> {
    Ok(SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        metadata,
        MetadataTrustPolicy::Unverified,
    )?)
}

struct BrowserLogin {
    cookie: String,
    request: Received<AuthnRequest>,
}

struct Federation {
    saml: Saml,
    idp: IdentityProvider,
    sp: SpDescriptor,
}

impl Federation {
    fn new() -> TestResult<Self> {
        let idp = identity_provider()?;
        let saml = Saml::builder(MOUNT, descriptor(&idp)?)
            .clock(now)
            .in_memory()?;
        Self::register(saml, idp)
    }

    fn register(saml: Saml, idp: IdentityProvider) -> TestResult<Self> {
        let sp = sp_descriptor(saml.metadata_xml())?;
        Ok(Self { saml, idp, sp })
    }

    async fn start(&self, app: &Router, uri: &str) -> TestResult<BrowserLogin> {
        let response = visit(app, uri).await?;
        let cookie = browser_cookie(&response)?;
        let request = self.receive(&response)?;
        Ok(BrowserLogin { cookie, request })
    }

    fn receive(&self, response: &Response) -> TestResult<Received<AuthnRequest>> {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let redirect = Url::parse(response.headers()[header::LOCATION].to_str()?)?;
        assert_eq!(redirect.host_str(), Some("idp.example.test"));
        let request = self
            .idp
            .service_provider(&self.sp)
            .receive_login(REQUEST_AGE)
            .redirect(
                redirect.query().ok_or("missing query")?,
                &mut InMemoryReplayCache::with_clock(now),
            )?;
        Ok(request)
    }

    fn answer(&self, login: &BrowserLogin) -> TestResult<PostForm> {
        let response = self
            .idp
            .service_provider(&self.sp)
            .respond_login(&login.request, SsoAssertion::new(account("alice"), now()))
            .post()?;
        Ok(response.post_form()?.clone())
    }
}

async fn visit(app: &Router, uri: &str) -> TestResult<Response> {
    let request = Request::get(uri)
        .header(header::HOST, "proxy.internal")
        .header("x-forwarded-host", "other.example.test")
        .body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?)
}

async fn post(
    app: &Router,
    path: &str,
    fields: &[FormField],
    cookie: Option<&str>,
) -> TestResult<Response> {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().map(|field| (field.name(), field.value())))
        .finish();
    let mut request =
        Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    Ok(app.clone().oneshot(request.body(Body::from(body))?).await?)
}

async fn body(response: Response) -> TestResult<String> {
    Ok(String::from_utf8(
        to_bytes(response.into_body(), usize::MAX).await?.to_vec(),
    )?)
}

fn browser_cookie(response: &Response) -> TestResult<String> {
    let value = response.headers()[header::SET_COOKIE].to_str()?;
    let (cookie, attributes) = value.split_once(';').ok_or("missing cookie attributes")?;
    assert!(cookie.starts_with("__Host-"));
    let attributes: Vec<_> = attributes.split(';').map(str::trim).collect();
    for required in [
        "Path=/",
        "Max-Age=600",
        "Secure",
        "HttpOnly",
        "SameSite=None",
    ] {
        assert!(
            attributes.contains(&required),
            "missing {required} on pending cookie"
        );
    }
    assert!(!value.to_ascii_lowercase().contains("domain="));
    Ok(cookie.to_owned())
}

fn check_cleared(response: &Response, cookie: &str) -> TestResult {
    let (name, _) = cookie.split_once('=').ok_or("missing cookie name")?;
    let mut cleared = Vec::new();
    for header in response.headers().get_all(header::SET_COOKIE) {
        let value = header.to_str()?;
        if value.contains("Max-Age=0") {
            assert!(value.contains("Path=/;"));
            assert!(value.contains("; Secure;"));
            assert!(!value.to_ascii_lowercase().contains("domain="));
            cleared.push(value.split_once('=').ok_or("invalid cookie")?.0);
        }
    }
    assert_eq!(cleared, [name]);
    Ok(())
}

async fn success(login: VerifiedLogin) -> impl IntoResponse {
    login.redirect()
}

#[tokio::test]
async fn mounted_routes_share_app_state_and_preserve_session_cookies() -> TestResult {
    const SESSION: &str = "session=fresh; Path=/; HttpOnly; Secure";
    const CSRF: &str = "csrf=rotated; Path=/; Secure";
    async fn signed_in(
        State(account_id): State<&'static str>,
        login: VerifiedLogin,
    ) -> impl IntoResponse {
        assert_eq!(login.connection(), "https://app.example.test/saml/");
        assert_eq!(login.context_id(), None);
        assert_eq!(login.session().name_id(), Some(&account(account_id)));
        assert!(!login.session().verified_xml_signatures().is_empty());
        assert_eq!(login.session().attributes(), &roles());
        (
            AppendHeaders([(header::SET_COOKIE, SESSION), (header::SET_COOKIE, CSRF)]),
            login.redirect(),
        )
    }
    fn roles() -> Attributes {
        Attributes::new([Attribute::new(
            "urn:example:roles",
            [
                AttributeValue::new("reader"),
                AttributeValue::Null,
                AttributeValue::new("editor"),
            ],
        )
        .with_name_format(AttributeNameFormat::Uri)])
    }

    let federation = Federation::new()?;
    let app = Router::new()
        .route(
            "/reports",
            get(|State(id): State<&'static str>| async move { id }),
        )
        .merge(federation.saml.routes(signed_in))
        .with_state("alice");
    let metadata = visit(&app, "/saml/metadata").await?;
    assert_eq!(metadata.status(), StatusCode::OK);
    assert_eq!(
        metadata.headers()[header::CONTENT_TYPE],
        "application/samlmetadata+xml"
    );
    let sp = sp_descriptor(&body(metadata).await?)?;
    let login = federation
        .start(&app, "/saml/login?return_to=%2Freports%3Fyear%3D2026")
        .await?;
    let relay = login.request.relay_state().ok_or("missing RelayState")?;
    assert!(!relay.as_str().contains("reports"));

    let assertion = SsoAssertion::new(account("alice"), now())
        .attributes(roles())
        .allow_null_attribute_values();
    let response = federation
        .idp
        .service_provider(&sp)
        .respond_login(&login.request, assertion)
        .post()?;
    let form = response.post_form()?;
    assert_eq!(form.action().as_str(), "https://app.example.test/saml/acs");
    let completed = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(completed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        completed.headers()[header::LOCATION],
        "https://app.example.test/reports?year=2026"
    );
    check_cleared(&completed, &login.cookie)?;
    for expected in [SESSION, CSRF] {
        assert!(completed
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|value| value == expected));
    }
    assert_eq!(
        body(visit(&app, "/reports?year=2026").await?).await?,
        "alice"
    );
    Ok(())
}

#[tokio::test]
async fn an_external_return_target_never_starts_login() -> TestResult {
    let federation = Federation::new()?;
    let app = federation.saml.routes(success);
    let response = visit(&app, "/saml/login?return_to=%2F%2Fother.example.test").await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!response.headers().contains_key(header::LOCATION));
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert!(response.headers()[header::CACHE_CONTROL]
        .to_str()?
        .contains("no-store"));
    assert!(!response.headers()["x-request-id"].is_empty());

    assert!(!body(response).await?.contains("other.example.test"));
    Ok(())
}

#[tokio::test]
async fn only_the_original_browser_secret_can_spend_a_login() -> TestResult {
    let federation = Federation::new()?;
    let app = federation.saml.routes(success);
    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let (name, _) = login.cookie.split_once('=').ok_or("invalid cookie")?;
    let relay = form.value("RelayState").ok_or("missing RelayState")?;
    let forged = format!("{name}={relay}");
    let duplicate = format!("{0}; {0}", login.cookie);

    for (cookie, status) in [
        (None, StatusCode::FORBIDDEN),
        (Some(forged.as_str()), StatusCode::BAD_REQUEST),
        (Some(duplicate.as_str()), StatusCode::BAD_REQUEST),
    ] {
        let response = post(&app, ACS, form.fields(), cookie).await?;
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    let response = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn malformed_forms_leave_the_attempt_and_its_cookie_intact() -> TestResult {
    let federation = Federation::new()?;
    let app = federation.saml.routes(success);
    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    for name in ["RelayState", "SAMLResponse"] {
        let value = form.value(name).ok_or("missing protocol field")?;
        let mut duplicate = form.fields().to_vec();
        duplicate.push(FormField::new(name, value));
        let mut missing = form.fields().to_vec();
        missing.retain(|field| field.name() != name);
        let mut empty = missing.clone();
        empty.push(FormField::new(name, ""));
        for (kind, fields) in [
            ("duplicate", duplicate),
            ("missing", missing),
            ("empty", empty),
        ] {
            let response = post(&app, ACS, &fields, Some(&login.cookie)).await?;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{kind} {name}");
            assert!(!response.headers().contains_key(header::SET_COOKIE));
        }
    }
    for field in [
        "SAMLEncoding",
        "SAMLart",
        "SAMLRequest",
        "KeyInfo",
        "SigAlg",
    ] {
        let mut mixed = form.fields().to_vec();
        mixed.push(FormField::new(field, "other binding"));
        if field == "SigAlg" {
            mixed.push(FormField::new("Signature", "other binding"));
        }
        let response = post(&app, ACS, &mixed, Some(&login.cookie)).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    let response = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn tabs_complete_in_reverse_order_and_clear_only_their_own_cookie() -> TestResult {
    let federation = Federation::new()?;
    let app = federation.saml.routes(success);
    let first = federation.start(&app, "/saml/login?return_to=/one").await?;
    let second = federation.start(&app, "/saml/login?return_to=/two").await?;
    let cookies = format!("{}; {}", first.cookie, second.cookie);
    for (login, cookies, destination) in [
        (&second, &cookies, "https://app.example.test/two"),
        (&first, &first.cookie, "https://app.example.test/one"),
    ] {
        let form = federation.answer(login)?;
        let response = post(&app, ACS, form.fields(), Some(cookies)).await?;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], destination);
        check_cleared(&response, &login.cookie)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_replicas_accept_only_one_of_two_signed_answers() -> TestResult {
    let pending = MemoryStore::new(100);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::with_clock(now)));
    let idp = identity_provider()?;
    let peer = descriptor(&idp)?;
    let replica = || {
        Saml::builder(MOUNT, peer.clone())
            .clock(now)
            .stores(pending.clone(), replay.clone())
    };
    let federation = Federation::register(replica()?, idp)?;
    let first = federation.saml.routes(success);
    let second = replica()?.routes(success);

    let remote = federation.start(&first, LOGIN).await?;
    let form = federation.answer(&remote)?;
    let response = post(&second, ACS, form.fields(), Some(&remote.cookie)).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let login = federation.start(&first, LOGIN).await?;
    let left = federation.answer(&login)?;
    let right = federation.answer(&login)?;
    assert_ne!(left.value("SAMLResponse"), right.value("SAMLResponse"));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let submit = |app: Router, form: PostForm| {
        let barrier = Arc::clone(&barrier);
        let cookie = login.cookie.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            post(&app, ACS, form.fields(), Some(&cookie))
                .await
                .map(|response| response.status())
                .map_err(|error| error.to_string())
        })
    };
    let (a, b) = tokio::join!(submit(first, left), submit(second, right));
    let mut statuses = [a??, b??];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST]);
    Ok(())
}

#[tokio::test]
async fn connections_with_the_same_issuer_and_acs_keep_logins_separate() -> TestResult {
    let pending = MemoryStore::new(100);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::with_clock(now)));
    let idp = identity_provider()?;
    let peer = descriptor(&idp)?;
    let connection = |name: &str| {
        Saml::builder(MOUNT, peer.clone())
            .clock(now)
            .connection(name)
            .stores(pending.clone(), replay.clone())
    };
    let federation = Federation::register(connection("staff")?, idp)?;
    let staff = federation.saml.routes(|login: VerifiedLogin| async move {
        assert_eq!(login.connection(), "staff");
        StatusCode::NO_CONTENT
    });
    let partners = connection("partners")?.routes(success);
    let login = federation.start(&staff, LOGIN).await?;
    let form = federation.answer(&login)?;
    let wrong = post(&partners, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    let right = post(&staff, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(right.status(), StatusCode::NO_CONTENT);
    Ok(())
}

fn change_assertion_text(
    fields: &mut [FormField],
    protocol_field: &str,
    element: &str,
    value: &str,
) -> TestResult {
    let field = fields
        .iter_mut()
        .find(|field| field.name() == protocol_field)
        .ok_or("missing SAML field")?;
    let mut xml = String::from_utf8(STANDARD.decode(field.value())?)?;
    let document = roxmltree::Document::parse(&xml)?;
    let range = document
        .descendants()
        .find(|node| node.has_tag_name((namespace::ASSERTION, element)))
        .and_then(|node| node.first_child())
        .filter(roxmltree::Node::is_text)
        .ok_or("missing text node")?
        .range();
    assert_ne!(&xml[range.clone()], value);
    xml.replace_range(range, value);
    *field = FormField::new(protocol_field, STANDARD.encode(xml));
    Ok(())
}

#[tokio::test]
async fn a_handler_without_extractors_still_requires_a_valid_unseen_assertion() -> TestResult {
    let idp = identity_provider()?;
    let (tx, events) = std::sync::mpsc::channel();
    let mut replay = Arc::new(Mutex::new(InMemoryReplayCache::with_clock(now)));
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .on_event(move |event| {
            let _ = tx.send(event);
        })
        .on_error(|error| {
            let message = match error {
                saml_axum::Error::Saml(cause) => match cause.as_ref() {
                    SamlError::SignatureVerification { .. } => "Invalid signature",
                    SamlError::ReplayDetected {
                        key: ReplayKey::Assertion(_),
                        ..
                    } => "Repeated assertion",
                    _ => "Unexpected SAML failure",
                },
                _ => "Unable to sign in",
            };
            (error.status(), message).into_response()
        })
        .stores(MemoryStore::new(100), replay.clone())?;
    let federation = Federation::register(saml, idp)?;
    let calls = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&calls);
    let app = federation.saml.routes(move || async move {
        counter.fetch_add(1, Ordering::SeqCst);
        StatusCode::NO_CONTENT
    });

    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let mut modified = form.fields().to_vec();
    change_assertion_text(&mut modified, "SAMLResponse", "NameID", "other")?;
    let rejected = post(&app, ACS, &modified, Some(&login.cookie)).await?;
    assert_eq!(rejected.status(), StatusCode::OK);
    check_cleared(&rejected, &login.cookie)?;
    assert_eq!(body(rejected).await?, "Invalid signature");
    let retry = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);

    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let xml = STANDARD.decode(form.value("SAMLResponse").ok_or("missing response")?)?;
    let document = roxmltree::Document::parse(str::from_utf8(&xml)?)?;
    let assertion_id = document
        .descendants()
        .find(|node| node.has_tag_name((namespace::ASSERTION, "Assertion")))
        .and_then(|node| node.attribute("ID"))
        .ok_or("missing assertion ID")?;
    replay.check_and_store(
        ReplayKey::Assertion(AssertionId::try_new(assertion_id)?),
        now() + REQUEST_AGE,
    )?;
    let replayed = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body(replayed).await?, "Repeated assertion");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let ok = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(ok.status(), StatusCode::NO_CONTENT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        events
            .try_iter()
            .map(|e| (e.stage, e.outcome))
            .collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::Failed),
            (Stage::Acs, Outcome::CorrelationFailed),
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::ReplayRejected),
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::Verified)
        ]
    );
    Ok(())
}

#[tokio::test]
async fn an_authenticated_refusal_returns_a_private_failure_page_without_a_session() -> TestResult {
    let (tx, events) = std::sync::mpsc::channel();
    let idp = identity_provider()?;
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .on_event(move |event| {
            let _ = tx.send(event);
        })
        .in_memory()?;
    let federation = Federation::register(saml, idp)?;
    let app = federation.saml.routes(success);
    let login = federation.start(&app, LOGIN).await?;
    let refusal = federation
        .idp
        .service_provider(&federation.sp)
        .respond_login(
            &login.request,
            saml_rs::SsoOutcome::Failure(saml_rs::Status::responder()),
        )
        .status_message("private diagnostic")
        .post()?;
    let fields = refusal.post_form()?.fields();
    let response = post(&app, ACS, fields, Some(&login.cookie)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(header::LOCATION));
    assert!(response.headers()[header::CACHE_CONTROL]
        .to_str()?
        .contains("no-store"));
    assert!(!response.headers()["x-request-id"].is_empty());
    let observed: Vec<Event> = events.try_iter().collect();
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[1].outcome, Outcome::PeerRefused);
    assert_eq!(
        observed[1].request_id.as_deref(),
        Some(response.headers()["x-request-id"].to_str()?)
    );
    let dump = format!("{observed:?}");
    for secret in [
        "private diagnostic",
        login.cookie.as_str(),
        refusal
            .post_form()?
            .value("RelayState")
            .ok_or("missing relay")?,
        refusal
            .post_form()?
            .value("SAMLResponse")
            .ok_or("missing response")?,
    ] {
        assert!(!dump.contains(secret));
    }
    check_cleared(&response, &login.cookie)?;
    assert_eq!(body(response).await?, "SAML request failed");
    Ok(())
}

#[tokio::test]
async fn an_application_denial_still_consumes_the_verified_login() -> TestResult {
    let (tx, events) = std::sync::mpsc::channel();
    let idp = identity_provider()?;
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .on_event(move |event| {
            let _ = tx.send(event);
        })
        .in_memory()?;
    let federation = Federation::register(saml, idp)?;
    let saml = &federation.saml;
    let app = Router::new()
        .route(
            "/join",
            get(|State(saml): State<Saml>| async move { saml.login().post().await }),
        )
        .route(
            ACS,
            saml.acs(|login: VerifiedLogin| async move {
                assert_eq!(login.session().name_id(), Some(&account("alice")));
                (StatusCode::FORBIDDEN, "Not a member")
            }),
        )
        .with_state(saml.clone());
    let response = visit(&app, "/join").await?;
    let cookie = browser_cookie(&response)?;
    let fields = login_form(response).await?;
    let request = federation
        .idp
        .service_provider(&federation.sp)
        .receive_login(REQUEST_AGE)
        .post(fields, &mut InMemoryReplayCache::with_clock(now))?;
    let login = BrowserLogin { request, cookie };
    let form = federation.answer(&login)?;
    let denied = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key(header::LOCATION));
    check_cleared(&denied, &login.cookie)?;
    assert_eq!(body(denied).await?, "Not a member");
    let verified = events.try_recv()?;
    assert_eq!(verified.outcome, Outcome::Verified);
    assert_eq!(verified.request_id, None);
    assert!(!format!("{verified:?}").contains("alice"));

    let second = federation.answer(&login)?;
    let retry = post(&app, ACS, second.fields(), Some(&login.cookie)).await?;
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

async fn login_form(response: Response) -> TestResult<Vec<FormField>> {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    let policy = response.headers()[header::CONTENT_SECURITY_POLICY].to_str()?;
    assert!(policy.contains(PostForm::AUTO_SUBMIT_SCRIPT_HASH));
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
        .ok_or("missing form")?;
    assert_eq!(form.attribute("method"), Some("post"));
    assert_eq!(
        form.attribute("action"),
        Some("https://idp.example.test/post")
    );
    Ok(form
        .descendants()
        .filter(|node| node.has_tag_name("input"))
        .filter_map(|node| {
            Some(FormField::new(
                node.attribute("name")?,
                node.attribute("value")?,
            ))
        })
        .collect())
}

#[tokio::test]
async fn custom_login_rejects_a_caller_supplied_relay_state() -> TestResult {
    let federation = Federation::new()?;
    let supplied = RelayState::try_new("caller-selected")?;
    let response = federation
        .saml
        .login()
        .send(move |login| login.relay_state(supplied).post())
        .await;
    assert!(matches!(response, Err(saml_axum::Error::Configuration(_))));
    Ok(())
}

#[tokio::test]
async fn custom_post_login_requires_the_original_account_and_context() -> TestResult {
    const MFA: &str = "https://refeds.org/profile/mfa";
    const PASSWORD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
    let federation = Federation::new()?;
    let saml = &federation.saml;
    let app = Router::new().route(
        ACS,
        saml.acs(|login: VerifiedLogin| async move {
            assert_eq!(login.context_id(), Some("invoice-42"));
            login.redirect()
        }),
    );
    let peer = federation.idp.service_provider(&federation.sp);
    for (user, context, expected) in [
        ("other", MFA, StatusCode::OK),
        ("alice", PASSWORD, StatusCode::OK),
        ("alice", MFA, StatusCode::SEE_OTHER),
    ] {
        let required = RequestedAuthnContext::try_new(
            AuthnContextComparison::Exact,
            [AuthnContextReference::class(MFA)?],
        )?;
        let response = saml
            .login()
            .return_to("/billing")
            .context_id("invoice-42")
            .send(move |login| {
                login
                    .force_authentication()
                    .require_subject(account("alice"))
                    .require_exact_authn_context(required)
                    .post()
            })
            .await?;
        let cookie = browser_cookie(&response)?;
        let mut fields = login_form(response).await?;
        if user != "alice" {
            change_assertion_text(&mut fields, "SAMLRequest", "NameID", user)?;
        }
        if context != MFA {
            change_assertion_text(&mut fields, "SAMLRequest", "AuthnContextClassRef", context)?;
        }
        let request = peer
            .receive_login(REQUEST_AGE)
            .post(fields, &mut InMemoryReplayCache::with_clock(now))?;
        assert_eq!(request.message().force_authn(), Some(ForceAuthn::Required));
        let subject = request
            .message()
            .requested_subject()
            .ok_or("missing requested subject")?;
        assert_eq!(subject.name_id(), Some(&account(user)));
        let assertion = SsoAssertion::new(account(user), now())
            .authn_context(AuthnContextReference::class(context)?);
        let response = peer.respond_login(&request, assertion).post()?;
        let result = post(&app, ACS, response.post_form()?.fields(), Some(&cookie)).await?;
        assert_eq!(result.status(), expected, "user={user}, context={context}");
        if expected == StatusCode::SEE_OTHER {
            assert_eq!(
                result.headers()[header::LOCATION],
                "https://app.example.test/billing"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_fresh_assertion_cannot_extend_the_ten_minute_login_window() -> TestResult {
    let elapsed = Arc::new(AtomicU64::new(0));
    let seconds = Arc::clone(&elapsed);
    let clock = move || now() + Duration::from_secs(seconds.load(Ordering::SeqCst));
    let idp = identity_provider()?.with_clock(clock.clone());
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(clock)
        .in_memory()?;
    let federation = Federation::register(saml, idp)?;
    let app = federation.saml.routes(success);
    let live = federation.start(&app, LOGIN).await?;
    let expired = federation.start(&app, LOGIN).await?;
    for (seconds, login, expected) in [
        (599, live, StatusCode::SEE_OTHER),
        (600, expired, StatusCode::BAD_REQUEST),
    ] {
        elapsed.store(seconds, Ordering::SeqCst);
        let form = federation.answer(&login)?;
        let result = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
        assert_eq!(result.status(), expected, "elapsed {seconds}s");
    }
    Ok(())
}

#[tokio::test]
async fn unsolicited_login_requires_its_own_registered_endpoint_and_handler() -> TestResult {
    const PATH: &str = "/saml/unsolicited";
    const URL: &str = "https://app.example.test/saml/unsolicited";
    let idp = identity_provider()?;
    let disabled = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .in_memory()?;
    let route: Result<axum::routing::MethodRouter, _> = disabled.unsolicited_acs(success);
    assert!(matches!(route, Err(saml_axum::Error::Configuration(_))));
    let metadata = roxmltree::Document::parse(disabled.metadata_xml())?;
    assert!(!metadata
        .descendants()
        .any(|node| node.attribute("Location") == Some(URL)));

    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .allow_unsolicited_login()
        .in_memory()?;
    let federation = Federation::register(saml, idp)?;
    let saml = &federation.saml;
    let app = saml.routes(|| async { StatusCode::NO_CONTENT }).route(
        PATH,
        saml.unsolicited_acs(|login: VerifiedLogin| async move {
            assert_eq!(login.context_id(), None);
            assert_eq!(login.session().in_response_to(), None);
            assert_eq!(login.session().name_id(), Some(&account("alice")));
            login.redirect()
        })?,
    );

    let metadata = roxmltree::Document::parse(saml.metadata_xml())?;
    let endpoint = metadata
        .descendants()
        .find(|node| {
            node.has_tag_name((namespace::METADATA, "AssertionConsumerService"))
                && node.attribute("Location") == Some(URL)
        })
        .ok_or("unsolicited ACS missing from metadata")?;
    assert_eq!(
        endpoint.attribute("Binding"),
        Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST")
    );
    let target = ServiceProvider::builder(SP).acs_post(URL).build()?;
    let registered = sp_descriptor(target.metadata_xml())?;
    let response = federation
        .idp
        .service_provider(&registered)
        .initiate_login(SsoAssertion::new(account("alice"), now()))
        .relay_state(RelayState::try_new("https://other.example.test/")?)
        .post()?;
    let form = response.post_form()?;
    assert_eq!(form.action().as_str(), URL);
    let accepted = post(&app, PATH, form.fields(), None).await?;
    assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        accepted.headers()[header::LOCATION],
        "https://app.example.test/"
    );
    assert!(saml.replace_identity_provider(1, descriptor(&federation.idp)?)?);
    let replay = post(&app, PATH, form.fields(), None).await?;
    assert_eq!(replay.status(), StatusCode::OK);

    let login = federation.start(&app, LOGIN).await?;
    let relay = login.request.relay_state().ok_or("missing RelayState")?;
    let unsolicited = federation
        .idp
        .service_provider(&federation.sp)
        .initiate_login(SsoAssertion::new(account("alice"), now()))
        .relay_state(relay.clone())
        .post()?;
    let form = unsolicited.post_form()?;
    assert_eq!(form.action().as_str(), "https://app.example.test/saml/acs");
    let refused = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(refused.status(), StatusCode::OK);
    Ok(())
}
