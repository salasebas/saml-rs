use std::{
    fmt::{Debug, Write as _},
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    extract::{RawQuery, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Form,
};
use saml_rs::{
    AttributeNameFormat, AuthnRequest, HttpHeader, Inbound, Login, OutboundDelivery,
    PendingAuthnRequest, PostForm, RelayState, ReplayPolicy, SamlError, SamlValidationContext,
    SsoSession, Started,
};
use saml_web::InvalidCookie;
use tracing::{info, warn};
use url::{form_urlencoded, Url};

use crate::{
    cookie, paths,
    return_url::same_origin_return_url,
    store::{Store, StoreUnavailable},
    AppState, Session, PENDING_LIFETIME,
};

type App = State<Arc<AppState>>;

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingLogin {
    pending: saml_rs::PendingAuthnRequestSnapshot,
    spid: Option<crate::spid::PendingSpid>,
    return_url: Url,
}

pub(crate) async fn metadata(State(app): App) -> Response {
    (
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        app.sp.metadata_xml().to_owned(),
    )
        .into_response()
}

pub(crate) async fn login(
    State(app): App,
    RawQuery(query): RawQuery,
    minimum: Option<u8>,
    send: impl FnOnce(Login<'_>) -> Result<Started<AuthnRequest>, SamlError> + Send + 'static,
) -> Result<Response, Failure> {
    const OPERATION: &str = "start_sso";
    let requested = query
        .as_deref()
        .and_then(|query| query_value(query, "return"));
    if requested.as_ref().is_some_and(|value| value.len() > 4096) {
        return Err(bad_request(OPERATION, "return URL exceeds 4096 bytes"));
    }
    let return_url = same_origin_return_url(&app.public_base_url, requested.as_deref());
    let relay_state = random_token(OPERATION)?;
    let relay =
        RelayState::try_new(relay_state.as_str()).map_err(|error| internal(OPERATION, error))?;
    let permit = app
        .stores
        .signing
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy(OPERATION, "all login signing slots are in use"))?;
    let signer = Arc::clone(&app);
    let started = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        send(
            signer
                .sp
                .identity_provider(&signer.idp)
                .login()
                .relay_state(relay),
        )
    })
    .await
    .map_err(|error| internal(OPERATION, error))?
    .map_err(|error| internal(OPERATION, error))?;
    let spid = minimum
        .map(|level| crate::spid::PendingSpid::from_request(&started, level))
        .transpose()
        .map_err(|error| internal(OPERATION, error))?;
    let mut response = match started.outbound.delivery() {
        OutboundDelivery::Redirect(location) => redirect(OPERATION, location)?,
        OutboundDelivery::PostForm(form) => {
            let action =
                Url::parse(form.action().as_str()).map_err(|error| internal(OPERATION, error))?;
            let policy = format!(
                "default-src 'none'; script-src {}; form-action {}",
                PostForm::AUTO_SUBMIT_SCRIPT_HASH,
                action.origin().ascii_serialization()
            );
            (
                [(header::CONTENT_SECURITY_POLICY, policy)],
                Html(form.to_html_document()),
            )
                .into_response()
        }
        _ => return Err(internal(OPERATION, "expected a browser login")),
    };
    add_headers(OPERATION, &mut response, started.outbound.headers())?;
    let secret = random_token(OPERATION)?;
    append_cookie(
        OPERATION,
        &mut response,
        cookie::pending_login(&relay_state).set(&secret, PENDING_LIFETIME),
    )?;

    app.logins
        .save(
            app.now(),
            &relay_state,
            &secret,
            &PendingLogin {
                pending: started.pending.snapshot(),
                spid,
                return_url,
            },
        )
        .await
        .map_err(|error| match error {
            saml_web::StoreError::Full => busy(OPERATION, "pending login store is full"),
            other => internal(OPERATION, other),
        })?;
    info!(
        operation = OPERATION,
        request_id = started.pending.request_id().as_str(),
        outcome = "sent"
    );
    Ok(response)
}

pub(crate) async fn acs(
    State(app): App,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response, Failure> {
    const OPERATION: &str = "finish_sso";
    let input = Inbound::post_pairs(fields);
    let relay_state = pending_key(OPERATION, &input)?;
    let key = relay_state.as_str();
    if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bad_request(OPERATION, "invalid login RelayState"));
    }
    let cookie = cookie::pending_login(key);
    let secret = cookie
        .read(&headers)?
        .ok_or_else(|| bad_request(OPERATION, "missing pending-login cookie"))?;
    let now = app.now();
    let PendingLogin {
        pending,
        spid,
        return_url,
    } = app
        .logins
        .take(now, key, secret)
        .await
        .map_err(|error| internal(OPERATION, error))?
        .ok_or_else(|| bad_request(OPERATION, "no live pending login has this RelayState"))?;
    let pending =
        PendingAuthnRequest::from_snapshot(pending).map_err(|error| internal(OPERATION, error))?;
    let request_id = pending.request_id().as_str();

    let mut replay_cache = Arc::clone(&app.replay_cache);
    let sso = app
        .sp
        .identity_provider(&app.idp)
        .finish_login(&pending)
        .recipient_endpoint(app.acs.clone())
        .inbound(input, &mut replay_cache)
        .map_err(|error| refused(OPERATION, request_id, error))?;
    if let Some(profile) = spid {
        profile
            .check(&sso, now)
            .map_err(|error| refused(OPERATION, request_id, error))?;
    }
    let mut response = issue_session(
        crate::Account::Unlinked,
        &app.stores.sessions,
        &sso,
        app.now(),
        app.max_session_lifetime,
        redirect(OPERATION, return_url.as_str())?,
    )?;
    append_cookie(OPERATION, &mut response, cookie.clear())?;
    info!(
        operation = OPERATION,
        request_id,
        outcome = "signed_in",
        issuer = sso.issuer().as_str(),
        assertion_id = sso.assertion_id().as_str()
    );
    Ok(response)
}

pub(crate) fn issue_session(
    account: crate::Account,
    sessions: &Store<Session>,
    sso: &SsoSession,
    now: SystemTime,
    max_lifetime: Duration,
    mut response: Response,
) -> Result<Response, Failure> {
    const OPERATION: &str = "finish_sso";
    let request_id = sso.in_response_to().ok_or(Failure::Refused)?.as_str();
    let Some(logout_subject) = sso.logout_subject() else {
        return Err(refused(
            OPERATION,
            request_id,
            "the assertion has no NameID, which this application shows and logs out",
        ));
    };
    let deadline = session_deadline(now, max_lifetime, sso.session_not_on_or_after())
        .map_err(|error| refused(OPERATION, request_id, error))?;

    let session_lifetime = session_cookie_lifetime(now, deadline)
        .map_err(|error| refused(OPERATION, request_id, error))?;

    let mail = sso
        .attributes()
        .in_format(&AttributeNameFormat::Uri)
        .get("urn:oid:0.9.2342.19200300.100.1.3")
        .map_err(|error| refused(OPERATION, request_id, error))?
        .into_iter()
        .flat_map(|attribute| attribute.values())
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect();
    let session = Session {
        account,
        logout_subject,
        mail,
    };
    let session_id = random_token(OPERATION)?;
    append_cookie(
        OPERATION,
        &mut response,
        cookie::SESSION.set(&session_id, session_lifetime),
    )?;
    sessions.insert(session_id, session, deadline, now)?;
    Ok(response)
}

pub(crate) async fn home(State(app): App, headers: HeaderMap) -> Result<Response, Failure> {
    account(&app.stores.sessions, app.now(), &headers)
}

pub(crate) fn account(
    sessions: &Store<Session>,
    now: SystemTime,
    headers: &HeaderMap,
) -> Result<Response, Failure> {
    let session = match cookie::SESSION.read(headers)? {
        Some(session_id) => sessions.get_live(session_id, now)?,
        None => None,
    };
    let Some(Session {
        account,
        logout_subject,
        mail,
    }) = session
    else {
        return redirect("home", paths::LOGIN);
    };
    let page = Html(format!(
        "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n<title>Signed in</title>\n\
         <p>Signed in as <strong>{}</strong>.</p>\n{}{}\
         <form method=\"post\" action=\"{}\"><button>Sign out</button></form>\n",
        escape_html(logout_subject.name_id().value()),
        match account {
            crate::Account::Unlinked => String::new(),
            #[cfg(feature = "adapter")]
            crate::Account::Demo {
                tenant,
                issuer,
                subject,
            } => format!(
                "<p>Account: {} / {} / {}</p>\n",
                escape_html(tenant.0),
                escape_html(issuer.as_str()),
                escape_html(&subject)
            ),
            #[cfg(feature = "adapter")]
            crate::Account::Linked(id) => format!("<p>Local account: {id}</p>\n"),
        },
        mail.iter()
            .map(|address| format!("<p>Mail: {}</p>\n", escape_html(address)))
            .collect::<String>(),
        paths::LOGOUT
    ));
    Ok(([(header::CACHE_CONTROL, "no-store")], page).into_response())
}

pub(crate) async fn logout(State(app): App, headers: HeaderMap) -> Result<Response, Failure> {
    const OPERATION: &str = "start_slo";
    let origin = headers.get(header::ORIGIN).map(HeaderValue::as_bytes);
    if origin
        != Some(
            app.public_base_url
                .origin()
                .ascii_serialization()
                .as_bytes(),
        )
    {
        return Err(forbidden(
            OPERATION,
            "the logout form was posted from another origin",
        ));
    }
    let now = app.now();
    let session = match cookie::SESSION.read(&headers)? {
        Some(session_id) => app.stores.sessions.take_live(session_id, now)?,
        None => None,
    };
    let Some(Session { logout_subject, .. }) = session else {
        let mut response = redirect(OPERATION, "/")?;
        append_cookie(OPERATION, &mut response, cookie::SESSION.clear())?;
        return Ok(response);
    };

    let relay_state = random_token(OPERATION)?;
    let started = app
        .sp
        .identity_provider(&app.idp)
        .logout_subject(&logout_subject)
        .relay_state(
            RelayState::try_new(relay_state.as_str())
                .map_err(|error| internal(OPERATION, error))?,
        )
        .redirect()
        .map_err(|error| internal(OPERATION, error))?;
    let location = started
        .outbound
        .redirect_url()
        .map_err(|error| internal(OPERATION, error))?;
    let mut response = redirect(OPERATION, location)?;
    add_headers(OPERATION, &mut response, started.outbound.headers())?;
    append_cookie(OPERATION, &mut response, cookie::SESSION.clear())?;

    info!(
        operation = OPERATION,
        request_id = started.pending.request_id().as_str(),
        outcome = "sent"
    );
    app.stores
        .pending_logouts
        .insert(relay_state, started.pending, now + PENDING_LIFETIME, now)?;
    Ok(response)
}

pub(crate) async fn slo(State(app): App, RawQuery(query): RawQuery) -> Result<Response, Failure> {
    const OPERATION: &str = "finish_slo";
    let query = query.ok_or_else(|| bad_request(OPERATION, "the request has no query"))?;
    let input = Inbound::redirect(query);
    let relay_state = pending_key(OPERATION, &input)?;
    let now = app.now();
    let pending = app
        .stores
        .pending_logouts
        .take_live(relay_state.as_str(), now)?
        .ok_or_else(|| bad_request(OPERATION, "no live pending logout has this RelayState"))?;
    let request_id = pending.request_id().as_str();

    app.sp
        .identity_provider(&app.idp)
        .finish_logout(
            &pending,
            SamlValidationContext::new(now, ReplayPolicy::NoCache),
        )
        .inbound(input)
        .map_err(|error| refused(OPERATION, request_id, error))?;
    info!(operation = OPERATION, request_id, outcome = "signed_out");
    Ok(signed_out())
}

pub(crate) fn signed_out() -> Response {
    Html(
        "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n<title>Signed out</title>\n\
         <p>Signed out.</p>\n<p><a href=\"/\">Sign in again</a></p>\n",
    )
    .into_response()
}

/// A refused request. The handler that refuses it logs why.
#[derive(Debug)]
pub(crate) enum Failure {
    Busy,
    BadRequest,
    Refused,
    Internal,
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Self::Busy => (StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.\n"),
            Self::BadRequest => (StatusCode::BAD_REQUEST, "Bad request.\n"),
            Self::Refused => (StatusCode::FORBIDDEN, "Request refused.\n"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error.\n"),
        };
        (status, body).into_response()
    }
}

impl From<StoreUnavailable> for Failure {
    fn from(_: StoreUnavailable) -> Self {
        warn!(
            outcome = "error",
            error = "an in-memory store lock is poisoned"
        );
        Self::Internal
    }
}

impl From<InvalidCookie> for Failure {
    fn from(error: InvalidCookie) -> Self {
        warn!(outcome = "bad_request", ?error);
        Self::BadRequest
    }
}

fn pending_key<Message>(
    operation: &'static str,
    input: &Inbound<Message>,
) -> Result<RelayState, Failure> {
    input
        .unverified_relay_state()
        .map_err(|error| {
            warn!(operation, outcome = "refused", ?error);
            Failure::Refused
        })?
        .ok_or_else(|| bad_request(operation, "the response has no RelayState"))
}

fn busy(operation: &'static str, reason: &'static str) -> Failure {
    warn!(operation, outcome = "busy", reason);
    Failure::Busy
}

fn bad_request(operation: &'static str, reason: &'static str) -> Failure {
    warn!(operation, outcome = "bad_request", reason);
    Failure::BadRequest
}

fn forbidden(operation: &'static str, reason: &'static str) -> Failure {
    warn!(operation, outcome = "forbidden", reason);
    Failure::Refused
}

fn refused(operation: &'static str, request_id: &str, error: impl Debug) -> Failure {
    warn!(operation, request_id, outcome = "refused", ?error);
    Failure::Refused
}

fn internal(operation: &'static str, error: impl Debug) -> Failure {
    warn!(operation, outcome = "error", ?error);
    Failure::Internal
}

fn redirect(operation: &'static str, location: &str) -> Result<Response, Failure> {
    let location = HeaderValue::from_str(location).map_err(|error| internal(operation, error))?;
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
}

fn add_headers(
    operation: &'static str,
    response: &mut Response,
    headers: &[HttpHeader],
) -> Result<(), Failure> {
    for http_header in headers {
        let name = HeaderName::from_bytes(http_header.name().as_bytes())
            .map_err(|error| internal(operation, error))?;
        let value = HeaderValue::from_str(http_header.value())
            .map_err(|error| internal(operation, error))?;
        response.headers_mut().insert(name, value);
    }
    Ok(())
}

fn append_cookie<E: Debug>(
    operation: &'static str,
    response: &mut Response,
    cookie: Result<HeaderValue, E>,
) -> Result<(), Failure> {
    let cookie = cookie.map_err(|error| internal(operation, error))?;
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(())
}

/// The end of a new session: the configured maximum lifetime, or the
/// identity provider's `SessionNotOnOrAfter` when that is earlier.
pub(crate) fn session_deadline(
    now: SystemTime,
    max_session_lifetime: Duration,
    session_not_on_or_after: Option<SystemTime>,
) -> Result<SystemTime, &'static str> {
    let lifetime_end = now
        .checked_add(max_session_lifetime)
        .ok_or("the maximum session lifetime overflows the clock")?;
    Ok(session_not_on_or_after.map_or(lifetime_end, |idp_end| lifetime_end.min(idp_end)))
}

pub(crate) fn session_cookie_lifetime(
    now: SystemTime,
    deadline: SystemTime,
) -> Result<Duration, &'static str> {
    let lifetime = deadline
        .duration_since(now)
        .map_err(|_| "SessionNotOnOrAfter has passed")?;
    if lifetime.as_secs() == 0 {
        return Err("less than one second remains for the session cookie");
    }
    Ok(lifetime)
}

pub(crate) fn query_value(query: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
}

/// 256 random bits, hex-encoded.
pub(crate) fn random_token(operation: &'static str) -> Result<String, Failure> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| internal(operation, error))?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(token, "{byte:02x}");
    }
    Ok(token)
}

fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(all(
    test,
    any(
        feature = "crypto-bergshamra",
        feature = "crypto-rustcrypto",
        feature = "crypto-aws-lc",
        feature = "crypto-fips"
    )
))]
mod tests {
    use super::*;
    use saml_rs::{CertificatePem, InMemoryReplayCache, PrivateKeyPem, X509Credential};
    use std::sync::Mutex;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn app() -> TestResult<Arc<AppState>> {
        let config = crate::Config {
            public_base_url: Url::parse("https://sp.example.test/")?,
            idp_entity_id: "http://127.0.0.1:8080/realms/saml-rs".into(),
            idp_metadata_xml: include_str!("../keycloak/idp-metadata.xml").into(),
            sp_signing_credential: X509Credential::new(
                CertificatePem::new(include_str!("../keys/sp-cert.pem")),
                PrivateKeyPem::new(include_str!("../keys/sp-key.pem")),
            ),
            max_session_lifetime: Duration::from_secs(3600),
        };
        let now = SystemTime::now();
        Ok(Arc::new(AppState::new(
            config,
            Arc::new(move || now),
            Arc::new(Mutex::new(InMemoryReplayCache::new())),
            Arc::default(),
            crate::sp_builder,
        )?))
    }

    #[tokio::test]
    async fn login_signs_off_the_executor() -> TestResult {
        let app = app()?;
        let executor = std::thread::current().id();
        let result = login(State(app), RawQuery(None), None, move |login| {
            assert_ne!(executor, std::thread::current().id());
            login.redirect()
        })
        .await;
        assert_eq!(result.into_response().status(), StatusCode::SEE_OTHER);
        Ok(())
    }

    #[tokio::test]
    async fn login_limits_the_decoded_return_value_before_signing() -> TestResult {
        let app = app()?;
        let query = format!("return=%2F{}", "a".repeat(4095));
        let response = login(
            State(Arc::clone(&app)),
            RawQuery(Some(query.clone())),
            None,
            |login| login.redirect(),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let _permits = app.stores.signing.clone().try_acquire_many_owned(8)?;
        let response = login(
            State(app),
            RawQuery(Some(format!("{query}b"))),
            None,
            |login| login.redirect(),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert!(!response.headers().contains_key(header::LOCATION));
        Ok(())
    }

    #[tokio::test]
    async fn busy_signers_refuse_login_before_signing() -> TestResult {
        let app = app()?;
        let _permits = app.stores.signing.clone().try_acquire_many_owned(8)?;
        let result = login(State(app), RawQuery(None), None, |login| login.redirect()).await;
        assert!(matches!(result, Err(Failure::Busy)));
        Ok(())
    }

    #[tokio::test]
    async fn full_store_refuses_login_without_a_cookie_or_redirect() -> TestResult {
        use saml_web::PendingStore;
        let app = app()?;
        let now = app.now();
        for i in 0..4096 {
            app.stores
                .pending_logins
                .insert(&i.to_string(), vec![], now, now + PENDING_LIFETIME)
                .await?;
        }
        let response = login(State(app), RawQuery(None), None, |login| login.redirect())
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert!(!response.headers().contains_key(header::LOCATION));
        Ok(())
    }
}
