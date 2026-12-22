#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use roxmltree::{Document, ParsingOptions};
use saml_axum::{Error, LocalLogout, Outcome, Saml, SamlBuilder, Stage, VerifiedLogout};
use saml_rs::{
    CertificatePem, Credentials, EndpointUrl, EntityId, FormField, IdentityProvider, IdpDescriptor,
    InMemoryReplayCache, Inbound, LogoutBinding, LogoutResponse, LogoutSubject,
    MetadataTrustPolicy, NameId, NameIdFormat, Outbound, OutboundDelivery, OutstandingLogout,
    PostMessage, PrivateKeyPem, RedirectMessage, RelayState, ReplayPolicy, RespondSlo, SamlError,
    SamlValidationContext, ServiceProvider, SessionIndex, SloEndpoint, SpDescriptor, SsoAssertion,
    StartSlo, Status, SubordinateStatusCode,
};
use tokio::sync::{Mutex, Notify};
use tower::ServiceExt as _;
use url::{form_urlencoded, Url};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Sessions = Arc<Mutex<Records>>;

const ORIGIN: &str = "https://sp.example.test";
const MOUNT: &str = "https://sp.example.test/auth/staff";
const SP: &str = "https://sp.example.test/auth/staff/metadata";
const IDP: &str = "https://idp.example.test/metadata";
const IDP_SLO: &str = "https://idp.example.test/slo";
const LOGOUT: &str = "/auth/staff/logout";
const SLO: &str = "/auth/staff/slo";
const SESSION: &str = "session=alice";
const DELETE: &str = "session=; Max-Age=0; Path=/; Secure; HttpOnly";

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(2_208_988_800)
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(now(), ReplayPolicy::NoCache)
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

fn subject(index: &str) -> Result<LogoutSubject, SamlError> {
    Ok(LogoutSubject::new(
        NameId::new("alice")
            .with_name_qualifier("staff")
            .with_format(NameIdFormat::Persistent),
    )
    .with_session_index(SessionIndex::try_new(index)?))
}

#[derive(Default)]
struct Records {
    active: Vec<LogoutSubject>,
    outstanding: Vec<OutstandingLogout>,
    local_calls: usize,
    remote_calls: usize,
}

async fn local(State(records): State<Sessions>, headers: HeaderMap) -> Result<LocalLogout, Error> {
    let mut records = records.lock().await;
    records.local_calls += 1;
    let revoked = if headers
        .get(header::COOKIE)
        .is_some_and(|cookie| cookie == SESSION)
        && !records.active.is_empty()
    {
        LocalLogout::federated(records.active.remove(0))
    } else {
        LocalLogout::local()
    };
    Ok(revoked.clear_cookie(HeaderValue::from_static(DELETE)))
}

async fn revoke(State(records): State<Sessions>, logout: VerifiedLogout) -> Result<(), Error> {
    let mut records = records.lock().await;
    records.remote_calls += 1;
    assert_eq!(logout.connection(), "staff");
    let issuer = EntityId::try_new(IDP)?;
    records
        .active
        .retain(|subject| !logout.request().matches_sp_session(&issuer, subject));
    if let Some(logout) = logout.outstanding_logout()? {
        records.outstanding.push(logout);
    }
    Ok(())
}

struct Federation {
    saml: Saml,
    idp: IdentityProvider,
    sp: SpDescriptor,
    sessions: Sessions,
    app: Router,
    binding: LogoutBinding,
}

impl Federation {
    fn new(binding: LogoutBinding) -> TestResult<Self> {
        Self::configured(binding, std::convert::identity)
    }

    fn configured(
        binding: LogoutBinding,
        configure: impl FnOnce(SamlBuilder) -> SamlBuilder,
    ) -> TestResult<Self> {
        let idp = IdentityProvider::builder(IDP)
            .sso_redirect("https://idp.example.test/sso")
            .slo_endpoint(SloEndpoint::new(binding, EndpointUrl::try_new(IDP_SLO)?))
            .credentials(idp_credentials())
            .build()?
            .with_clock(now);
        let descriptor = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let sessions = Arc::new(Mutex::new(Records {
            active: vec![subject("office")?, subject("phone")?],
            ..Records::default()
        }));
        let records = sessions.clone();
        let saml = configure(Saml::builder(MOUNT, descriptor))
            .connection("staff")
            .clock(now)
            .outstanding_logouts(move || {
                let records = records.clone();
                async move { Ok(records.lock().await.outstanding.clone()) }
            })
            .credentials(Credentials::signing(
                CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
                PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
            ))
            .slo(binding)
            .in_memory()?;
        let sp = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP)?,
            saml.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let app = saml
            .logout_routes(local, revoke)?
            .merge(saml.routes(StatusCode::NO_CONTENT))
            .with_state(sessions.clone());
        Ok(Self {
            saml,
            idp,
            sp,
            sessions,
            app,
            binding,
        })
    }

    async fn pending_login(&self) -> TestResult<(Request<Body>, LogoutSubject)> {
        let response = send(
            &self.app,
            Request::get("/auth/staff/login").body(Body::empty())?,
        )
        .await?;
        let (cookie, _) = response.headers()[header::SET_COOKIE]
            .to_str()?
            .split_once(';')
            .ok_or("missing login cookie")?;
        let destination = Url::parse(response.headers()[header::LOCATION].to_str()?)?;
        let peer = self.idp.service_provider(&self.sp);
        let request = peer.receive_login(Duration::from_secs(120)).redirect(
            destination.query().ok_or("missing login request")?,
            &mut InMemoryReplayCache::with_clock(now),
        )?;
        let name = subject("phone")?.name_id().clone();
        let assertion = peer
            .respond_login(&request, SsoAssertion::new(name.clone(), now()))
            .post()?;
        let index = assertion.session_index().ok_or("missing session index")?;
        Ok((
            callback(&assertion, Some(cookie))?,
            LogoutSubject::new(name).with_session_index(index.clone()),
        ))
    }

    async fn start(
        &self,
        status: Status,
        options: RespondSlo,
    ) -> TestResult<(String, Outbound<LogoutResponse>)> {
        let response = send(
            &self.app,
            Request::post(format!("{LOGOUT}?return_to=/goodbye"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, SESSION)
                .body(Body::from("NameID=mallory&SessionIndex=phone"))?,
        )
        .await?;
        let cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(HeaderValue::to_str)
            .collect::<Result<Vec<_>, _>>()?;
        assert!(cookies.contains(&DELETE));
        let pending = cookies
            .iter()
            .find(|cookie| cookie.starts_with("__Host-"))
            .ok_or("missing logout attempt cookie")?;
        assert!(pending.contains("Path=/;"));
        assert!(pending.contains("; Secure;"));
        assert!(!pending.to_ascii_lowercase().contains("domain="));
        let (pair, _) = pending.split_once(';').ok_or("missing cookie attributes")?;
        let cookie = pair.to_owned();
        let request = self.idp.receive_slo(
            &self.sp,
            inbound(response, self.binding).await?,
            validation(),
        )?;
        let expected = subject("office")?;
        assert_eq!(request.message().name_id(), Some(expected.name_id()));
        assert_eq!(
            request.message().session_indexes(),
            expected.session_indexes()
        );
        assert_eq!(self.sessions.lock().await.active, [subject("phone")?]);
        let reply = self.idp.respond_slo(&self.sp, &request, &status, options)?;
        Ok((cookie, reply))
    }
}

async fn send(app: &Router, request: Request<Body>) -> TestResult<Response> {
    let response = app.clone().oneshot(request).await?;
    assert!(response.headers()[header::CACHE_CONTROL]
        .to_str()?
        .contains("no-store"));
    Ok(response)
}

async fn inbound<M: PostMessage + RedirectMessage>(
    response: Response,
    binding: LogoutBinding,
) -> TestResult<Inbound<M>> {
    if binding == LogoutBinding::Redirect {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let url = Url::parse(response.headers()[header::LOCATION].to_str()?)?;
        assert_eq!(url.path(), "/slo");
        return Ok(Inbound::redirect(url.query().ok_or("no Redirect query")?));
    }
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 128 * 1024).await?;
    let page = Document::parse_with_options(
        std::str::from_utf8(&body)?,
        ParsingOptions {
            allow_dtd: true,
            ..ParsingOptions::default()
        },
    )?;
    let form = page
        .descendants()
        .find(|node| node.has_tag_name("form"))
        .ok_or("missing form")?;
    assert_eq!(form.attribute("action"), Some(IDP_SLO));
    let fields = form
        .descendants()
        .filter_map(|node| {
            Some(FormField::new(
                node.attribute("name")?,
                node.attribute("value")?,
            ))
        })
        .collect();
    Ok(match binding {
        LogoutBinding::Post => Inbound::post(fields),
        LogoutBinding::SimpleSign => Inbound::simple_sign(fields),
        _ => return Err("unsupported form binding".into()),
    })
}

fn callback<M>(out: &Outbound<M>, cookie: Option<&str>) -> TestResult<Request<Body>> {
    let mut request = match out.delivery() {
        OutboundDelivery::Redirect(url) => Request::get(url).body(Body::empty())?,
        OutboundDelivery::PostForm(form) => {
            let encoded = form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    form.fields()
                        .iter()
                        .map(|field| (field.name(), field.value())),
                )
                .finish();
            Request::post(form.action().as_str())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(encoded))?
        }
        _ => return Err("expected a browser message".into()),
    };
    if let Some(cookie) = cookie {
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse()?);
    }
    Ok(request)
}

#[test]
fn mounting_logout_requires_an_explicit_binding() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let login_only = Saml::builder(MOUNT, fed.saml.identity_provider().clone())
        .clock(now)
        .in_memory()?;
    assert!(matches!(
        login_only.logout_routes(local, revoke),
        Err(Error::Configuration(_))
    ));
    assert!(matches!(
        login_only.slo(revoke),
        Err(Error::Configuration(_))
    ));
    Ok(())
}

#[tokio::test]
async fn sp_logout_revokes_the_local_session_first_and_completes_once() -> TestResult {
    for (binding, options) in [
        (LogoutBinding::Redirect, RespondSlo::redirect()),
        (LogoutBinding::Post, RespondSlo::post()),
        (LogoutBinding::SimpleSign, RespondSlo::simple_sign()),
    ] {
        let (tx, events) = std::sync::mpsc::channel();
        let fed = Federation::configured(binding, |builder| {
            builder.on_event(move |event| {
                let _ = tx.send((event.stage, event.outcome));
            })
        })?;
        let (cookie, reply) = fed.start(Status::success(), options).await?;
        let missing = send(&fed.app, callback(&reply, None)?).await?;
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);
        let response = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[header::LOCATION],
            "https://sp.example.test/goodbye"
        );
        let cleared = response.headers()[header::SET_COOKIE].to_str()?;
        assert!(cleared.starts_with(cookie.split_once('=').ok_or("no cookie name")?.0));
        assert!(cleared.contains("Max-Age=0"));
        assert!(cleared.contains("Path=/;"));
        let repeated = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
        assert_eq!(repeated.status(), StatusCode::BAD_REQUEST);
        assert_eq!(fed.sessions.lock().await.remote_calls, 0);
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Logout, Outcome::Started),
                (Stage::Slo, Outcome::CorrelationFailed),
                (Stage::Slo, Outcome::Verified),
                (Stage::Slo, Outcome::CorrelationFailed)
            ]
        );
    }
    Ok(())
}

#[tokio::test]
async fn idp_logout_revokes_only_matching_sessions_and_answers_the_signed_request_once(
) -> TestResult {
    for (binding, options) in [
        (LogoutBinding::Redirect, StartSlo::redirect()),
        (LogoutBinding::Post, StartSlo::post()),
        (LogoutBinding::SimpleSign, StartSlo::simple_sign()),
    ] {
        let (tx, events) = std::sync::mpsc::channel();
        let fed = Federation::configured(binding, |builder| {
            builder.on_event(move |event| {
                let _ = tx.send((event.stage, event.outcome));
            })
        })?;
        let relay = RelayState::try_new("idp+state & %2B")?;
        let started = fed.idp.start_slo(
            &fed.sp,
            &subject("phone")?,
            options.relay_state(relay.clone()),
        )?;
        let reply = send(&fed.app, callback(&started.outbound, None)?).await?;
        let completed = fed.idp.finish_slo(
            &fed.sp,
            &started.pending,
            inbound(reply, binding).await?,
            validation(),
        )?;
        assert_eq!(completed.relay_state(), Some(&relay));
        let repeated = send(&fed.app, callback(&started.outbound, None)?).await?;
        assert_eq!(repeated.status(), StatusCode::OK);
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Slo, Outcome::Verified),
                (Stage::Slo, Outcome::ReplayRejected)
            ]
        );
        let records = fed.sessions.lock().await;
        assert_eq!(records.remote_calls, 1);
        assert_eq!(records.active, [subject("office")?]);
        assert_eq!(records.outstanding.len(), 1);
        assert_eq!(
            records.outstanding[0].session_indexes(),
            subject("phone")?.session_indexes()
        );
        assert_eq!(
            records.outstanding[0].name_id(),
            subject("phone")?.name_id()
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_logout_blocks_only_the_matching_login_already_in_flight() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let (matching, subject) = fed.pending_login().await?;
    let (other, _) = fed.pending_login().await?;
    let started = fed.idp.start_slo(&fed.sp, &subject, StartSlo::redirect())?;
    let reply = send(&fed.app, callback(&started.outbound, None)?).await?;
    assert_eq!(reply.status(), StatusCode::SEE_OTHER);
    assert_eq!(send(&fed.app, matching).await?.status(), StatusCode::OK);
    assert_eq!(
        send(&fed.app, other).await?.status(),
        StatusCode::NO_CONTENT
    );
    Ok(())
}

#[tokio::test]
async fn busy_logout_leaves_sessions_attempts_and_request_ids_available_for_retry() -> TestResult {
    let fed = Federation::configured(LogoutBinding::Redirect, |b| b.concurrency(1))?;
    let (cookie, reply) = fed.start(Status::success(), RespondSlo::redirect()).await?;
    let started = fed
        .idp
        .start_slo(&fed.sp, &subject("phone")?, StartSlo::redirect())?;
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let login = fed.saml.login();
    let worker = tokio::spawn(login.send(move |request| {
        let _ = entered.send(());
        let _ = blocked.recv_timeout(Duration::from_secs(10));
        request.redirect()
    }));
    ready.await?;
    for request in [
        callback(&reply, Some(&cookie))?,
        callback(&started.outbound, None)?,
        Request::post(LOGOUT)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, SESSION)
            .body(Body::empty())?,
    ] {
        let busy = send(&fed.app, request).await?;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!busy.headers().contains_key(header::SET_COOKIE));
    }
    release.send(())?;
    worker.await??;
    {
        let records = fed.sessions.lock().await;
        assert_eq!(records.local_calls, 1);
        assert_eq!(records.remote_calls, 0);
        assert_eq!(records.active, [subject("phone")?]);
    }
    let completed = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
    assert_eq!(completed.status(), StatusCode::SEE_OTHER);
    let saml = fed.saml.clone();
    let app = Router::new()
        .route(
            SLO,
            fed.saml.slo(move |state, request| async move {
                assert!(matches!(saml.login().redirect().await, Err(Error::Busy)));
                revoke(state, request).await
            })?,
        )
        .with_state(fed.sessions.clone());
    let response = send(&app, callback(&started.outbound, None)?).await?;
    fed.idp.finish_slo(
        &fed.sp,
        &started.pending,
        inbound(response, fed.binding).await?,
        validation(),
    )?;
    assert_eq!(fed.sessions.lock().await.remote_calls, 1);
    Ok(())
}

#[tokio::test]
async fn disconnecting_during_revocation_does_not_leave_a_live_session() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let started = fed
        .idp
        .start_slo(&fed.sp, &subject("phone")?, StartSlo::redirect())?;
    let entered = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let paused = {
        let entered = entered.clone();
        let resume = resume.clone();
        let finished = finished.clone();
        move |state, request| async move {
            entered.notify_one();
            resume.notified().await;
            revoke(state, request).await?;
            finished.notify_one();
            Ok(())
        }
    };
    let app = Router::new()
        .route(SLO, fed.saml.slo(paused)?)
        .with_state(fed.sessions.clone());
    let request = tokio::spawn(app.oneshot(callback(&started.outbound, None)?));
    let timeout = Duration::from_secs(5);
    tokio::time::timeout(timeout, entered.notified()).await?;
    request.abort();
    assert!(request.await.is_err_and(|e| e.is_cancelled()));
    resume.notify_one();
    tokio::time::timeout(timeout, finished.notified()).await?;
    let retry = send(&fed.app, callback(&started.outbound, None)?).await?;
    assert_eq!(retry.status(), StatusCode::OK);
    let records = fed.sessions.lock().await;
    assert_eq!(records.active, [subject("office")?]);
    assert_eq!(records.remote_calls, 1);
    Ok(())
}

#[tokio::test]
async fn local_logout_requires_a_single_trusted_origin_and_a_safe_return_path_before_revocation(
) -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    for (request, status) in [
        (Request::get(LOGOUT), StatusCode::METHOD_NOT_ALLOWED),
        (Request::post(LOGOUT), StatusCode::FORBIDDEN),
        (
            Request::post(LOGOUT)
                .header(header::ORIGIN, "https://evil.test")
                .header(header::HOST, "evil.test"),
            StatusCode::FORBIDDEN,
        ),
        (
            Request::post(LOGOUT)
                .header(header::ORIGIN, ORIGIN)
                .header(header::ORIGIN, ORIGIN),
            StatusCode::FORBIDDEN,
        ),
        (
            Request::post(format!("{LOGOUT}?return_to=//evil.test")).header(header::ORIGIN, ORIGIN),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = send(
            &fed.app,
            request
                .header(header::COOKIE, SESSION)
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(response.status(), status);
    }
    assert_eq!(fed.sessions.lock().await.local_calls, 0);
    let response = send(
        &fed.app,
        Request::post(LOGOUT)
            .header(header::ORIGIN, ORIGIN)
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        "https://sp.example.test/"
    );
    assert_eq!(response.headers()[header::SET_COOKIE], DELETE);
    Ok(())
}

#[tokio::test]
async fn logout_that_cannot_start_still_clears_the_revoked_session_cookie() -> TestResult {
    let fed = Federation::new(LogoutBinding::Post)?;
    fed.sessions.lock().await.active = vec![LogoutSubject::new(NameId::new("alice"))];
    let response = send(
        &fed.app,
        Request::post(LOGOUT)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, SESSION)
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::SET_COOKIE], DELETE);
    assert!(fed.sessions.lock().await.active.is_empty());
    Ok(())
}

#[tokio::test]
async fn partial_logout_reports_the_failure_and_consumes_the_attempt() -> TestResult {
    let render = |builder: SamlBuilder| {
        builder.on_logout_complete(|_| "Signed out everywhere".into_response())
    };
    for top_level in [Status::success(), Status::responder()] {
        let fed = Federation::configured(LogoutBinding::Redirect, render)?;
        let status = top_level.with_subordinate(SubordinateStatusCode::partial_logout());
        let (cookie, reply) = fed.start(status, RespondSlo::redirect()).await?;
        let response = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::LOCATION));
        assert!(response.headers()[header::SET_COOKIE]
            .to_str()?
            .contains("Max-Age=0"));
        let warning = to_bytes(response.into_body(), 1024).await?;
        assert!(std::str::from_utf8(&warning)?.contains("still be signed in"));
        let repeated = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
        assert_eq!(repeated.status(), StatusCode::BAD_REQUEST);
    }
    let fed = Federation::configured(LogoutBinding::Redirect, render)?;
    let (cookie, reply) = fed.start(Status::success(), RespondSlo::redirect()).await?;
    let response = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await?,
        "Signed out everywhere"
    );
    Ok(())
}

#[tokio::test]
async fn ambiguous_logout_fields_do_not_consume_a_pending_response() -> TestResult {
    for (binding, options) in [
        (LogoutBinding::Redirect, RespondSlo::redirect()),
        (LogoutBinding::Post, RespondSlo::post()),
        (LogoutBinding::SimpleSign, RespondSlo::simple_sign()),
    ] {
        let fed = Federation::new(binding)?;
        let (cookie, reply) = fed.start(Status::success(), options).await?;
        let mut ambiguous = callback(&reply, Some(&cookie))?;
        if binding == LogoutBinding::Redirect {
            *ambiguous.uri_mut() = format!("{}&S%41MLResponse=other", ambiguous.uri()).parse()?;
        } else {
            let (parts, body) = ambiguous.into_parts();
            let mut bytes = to_bytes(body, 128 * 1024).await?.to_vec();
            bytes.extend_from_slice(b"&SAMLRequest=other");
            ambiguous = Request::from_parts(parts, Body::from(bytes));
        }
        assert_eq!(
            send(&fed.app, ambiguous).await?.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&fed.app, callback(&reply, Some(&cookie))?)
                .await?
                .status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(fed.sessions.lock().await.remote_calls, 0);
    }
    Ok(())
}

#[tokio::test]
async fn a_bad_response_signature_consumes_the_attempt_without_redirecting() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let (cookie, reply) = fed.start(Status::success(), RespondSlo::redirect()).await?;
    let relay = reply.relay_state().ok_or("missing RelayState")?.as_str();
    let altered = reply.redirect_url()?.replace(
        &format!("RelayState={relay}"),
        &format!("RelayState=%{:02X}{}", relay.as_bytes()[0], &relay[1..]),
    );
    let request = Request::get(altered)
        .header(header::COOKIE, cookie.as_str())
        .body(Body::empty())?;
    let rejected = send(&fed.app, request).await?;
    assert_eq!(rejected.status(), StatusCode::OK);
    assert!(!rejected.headers().contains_key(header::LOCATION));
    assert!(rejected.headers()[header::SET_COOKIE]
        .to_str()?
        .contains("Max-Age=0"));
    let valid = send(&fed.app, callback(&reply, Some(&cookie))?).await?;
    assert_eq!(valid.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn invalid_redirect_signature_wrong_path_and_head_cannot_invoke_revocation() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let started = fed.idp.start_slo(
        &fed.sp,
        &subject("office")?,
        StartSlo::redirect().relay_state(RelayState::try_new("signed")?),
    )?;
    let mut head = callback(&started.outbound, None)?;
    *head.method_mut() = Method::HEAD;
    assert_eq!(
        send(&fed.app, head).await?.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    let other = Router::new()
        .route("/elsewhere", fed.saml.slo(revoke)?)
        .with_state(fed.sessions.clone());
    let query = Url::parse(started.outbound.redirect_url()?)?;
    let query = query.query().ok_or("no signed query")?;
    let misplaced = Request::get(format!("/elsewhere?{query}")).body(Body::empty())?;
    assert_eq!(
        send(&other, misplaced).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let unsigned = query
        .split('&')
        .filter(|field| !field.starts_with("Signature=") && !field.starts_with("SigAlg="))
        .collect::<Vec<_>>()
        .join("&");
    for invalid in [
        unsigned,
        query.replace("RelayState=signed", "RelayState=%73igned"),
    ] {
        let request = Request::get(format!("{SLO}?{invalid}")).body(Body::empty())?;
        let refused = send(&fed.app, request).await?;
        assert_eq!(refused.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(refused.into_body(), 1024).await?,
            "SAML request failed"
        );
        assert_eq!(fed.sessions.lock().await.remote_calls, 0);
    }
    let valid = send(&fed.app, callback(&started.outbound, None)?).await?;
    assert_eq!(valid.status(), StatusCode::SEE_OTHER);
    assert_eq!(fed.sessions.lock().await.remote_calls, 1);
    Ok(())
}

#[tokio::test]
async fn a_failed_revocation_returns_a_signed_responder_error() -> TestResult {
    let fed = Federation::new(LogoutBinding::Post)?;
    let app = Router::new().route(
        SLO,
        fed.saml
            .slo(|State(()), _| async { Err(Error::Unavailable) })?,
    );
    let started = fed
        .idp
        .start_slo(&fed.sp, &subject("office")?, StartSlo::post())?;
    let response = send(&app, callback(&started.outbound, None)?).await?;
    let result = fed.idp.finish_slo(
        &fed.sp,
        &started.pending,
        inbound(response, fed.binding).await?,
        validation(),
    );
    assert!(
        matches!(result, Err(SamlError::StatusNotSuccess { status, status_message: None, .. }) if status == Status::responder())
    );
    Ok(())
}

#[tokio::test]
async fn an_expired_signed_request_gets_a_signed_refusal_without_revocation() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let earlier = fed.idp.with_clock(|| now() - Duration::from_secs(3600));
    let started = earlier.start_slo(&fed.sp, &subject("office")?, StartSlo::redirect())?;
    let response = send(&fed.app, callback(&started.outbound, None)?).await?;
    let result = earlier.finish_slo(
        &fed.sp,
        &started.pending,
        inbound(response, fed.binding).await?,
        validation(),
    );
    let denied = Status::requester().with_subordinate(SubordinateStatusCode::request_denied());
    assert!(matches!(result, Err(SamlError::StatusNotSuccess { status, .. }) if status == denied));
    assert_eq!(fed.sessions.lock().await.remote_calls, 0);
    Ok(())
}

#[tokio::test]
async fn a_signed_request_without_not_on_or_after_has_a_finite_lifetime() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let recipient = IdentityProvider::builder(SP)
        .sso_post(format!("{MOUNT}/acs"))
        .slo_redirect(format!("{MOUNT}/slo"))
        .build()?;
    let recipient = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(SP)?,
        recipient.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    for (age, expected) in [(3600, StatusCode::OK), (0, StatusCode::SEE_OTHER)] {
        let signer = ServiceProvider::builder(IDP)
            .acs_post("https://idp.example.test/acs")
            .credentials(idp_credentials())
            .build()?
            .with_clock(move || now() - Duration::from_secs(age));
        let request = signer.start_slo(&recipient, &subject("office")?, StartSlo::redirect())?;
        assert_eq!(request.pending.not_on_or_after(), None);
        let reply = send(&fed.app, callback(&request.outbound, None)?).await?;
        assert_eq!(reply.status(), expected, "request age {age}");
    }
    let records = fed.sessions.lock().await;
    assert_eq!(records.remote_calls, 1);
    assert!(records.outstanding.is_empty());
    Ok(())
}

#[test]
fn logout_storage_uses_the_configured_not_on_or_after_skew() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect)?;
    let saml = Saml::builder(MOUNT, fed.saml.identity_provider().clone())
        .clock_skew(saml_rs::ClockSkew::from_millis(1000, 7500))
        .in_memory()?;
    let record = OutstandingLogout::try_new(
        EntityId::try_new(IDP)?,
        NameId::new("alice"),
        vec![],
        saml_rs::SamlInstant::try_new("1970-01-01T00:00:01Z")?,
    )?;
    assert_eq!(
        saml.outstanding_logout_expires_at(&record)?,
        UNIX_EPOCH + Duration::from_millis(8500)
    );
    Ok(())
}
