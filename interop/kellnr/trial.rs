use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, Redirect};
use axum_extra::extract::PrivateCookieJar;
use kellnr_common::account_name::UserName;
use kellnr_common::util::generate_rand_string;
use kellnr_http::state::AppState;
use saml_rs::{
    CertificatePem, Credentials, EndpointUrl, EntityId, IdentityProvider, IdpDescriptor,
    InMemoryReplayCache, Inbound, MetadataTrustPolicy, NameId, Outbound, PendingAuthnRequest,
    PrivateKeyPem, SamlError, ServiceProvider, SpDescriptor, SsoAssertion, SsoOutcome, Status,
    SubordinateStatusCode,
};

const ACS: &str = "http://127.0.0.1:17853/api/v1/auth/acs";
const SSO: &str = "http://127.0.0.1:17853/api/v1/auth/idp";
const FLOW: &str = "trial_flow";

struct Trial {
    sp: ServiceProvider,
    idp: IdentityProvider,
    app: SpDescriptor,
    peer: IdpDescriptor,
    replay: InMemoryReplayCache,
    pending: Option<(String, PendingAuthnRequest, bool)>,
}

impl Trial {
    fn new() -> Result<Self, SamlError> {
        let sp = ServiceProvider::builder(ACS)
            .acs_post(ACS)
            .credentials(Credentials::signing(
                CertificatePem::new(include_str!("sp.crt")),
                PrivateKeyPem::new(include_str!("sp.key")),
            ))
            .build()?;
        let idp = IdentityProvider::builder(SSO)
            .sso_post(SSO)
            .credentials(Credentials::signing(
                CertificatePem::new(include_str!("idp.crt")),
                PrivateKeyPem::new(include_str!("idp.key")),
            ))
            .build()?;
        let app = SpDescriptor::from_metadata_xml(
            EntityId::try_new(ACS)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let peer = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(SSO)?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        Ok(Self {
            sp,
            idp,
            app,
            peer,
            replay: InMemoryReplayCache::new(),
            pending: None,
        })
    }
}

static TRIAL: LazyLock<Mutex<Trial>> =
    LazyLock::new(|| Mutex::new(Trial::new().expect("trial metadata")));

type Fields = Vec<(String, String)>;
type Page = ([(&'static str, &'static str); 2], Html<String>);

fn page<T>(message: &Outbound<T>) -> Page {
    (
        [
            ("cache-control", "no-cache, no-store"),
            ("pragma", "no-cache"),
        ],
        Html(
            message
                .post_form()
                .expect("POST binding")
                .to_html_document(),
        ),
    )
}

pub async fn start(
    jar: PrivateCookieJar,
    Path(mode): Path<String>,
) -> Result<(PrivateCookieJar, Page), StatusCode> {
    let deny = match mode.as_str() {
        "deny" => true,
        "allow" => false,
        _ => return Err(StatusCode::NOT_FOUND),
    };
    let mut trial = TRIAL.lock().unwrap();
    let started = trial
        .sp
        .identity_provider(&trial.peer)
        .login()
        .post()
        .unwrap();
    let nonce = generate_rand_string(32);
    trial.pending = Some((nonce.clone(), started.pending, deny));
    Ok((
        jar.add(crate::session::session_cookie(
            FLOW,
            nonce,
            Duration::from_secs(120),
            false,
        )),
        page(&started.outbound),
    ))
}

pub async fn idp(Form(fields): Form<Fields>) -> Result<Page, StatusCode> {
    let trial = &mut *TRIAL.lock().unwrap();
    let (_, _, deny) = trial.pending.as_ref().ok_or(StatusCode::BAD_REQUEST)?;
    let app = trial.idp.service_provider(&trial.app);
    let request = app
        .receive_login(Duration::from_secs(120))
        .inbound(Inbound::post_pairs(fields), &mut trial.replay)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let response = if *deny {
        app.respond_login(&request, SsoOutcome::request_denied())
            .post()
    } else {
        let assertion = SsoAssertion::new(
            NameId::email_address("alice@example.test"),
            SystemTime::now(),
        );
        app.respond_login(&request, assertion).post()
    }
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(page(&response))
}

fn account(jar: &PrivateCookieJar, fields: Fields) -> Result<UserName, StatusCode> {
    let trial = &mut *TRIAL.lock().unwrap();
    let cookie = jar.get(FLOW).ok_or(StatusCode::BAD_REQUEST)?;
    let (nonce, pending, _) = trial.pending.take().ok_or(StatusCode::BAD_REQUEST)?;
    if cookie.value() != nonce {
        return Err(StatusCode::BAD_REQUEST);
    }
    let session = trial
        .sp
        .identity_provider(&trial.peer)
        .finish_login(&pending)
        .recipient_endpoint(EndpointUrl::try_new(ACS).unwrap())
        .inbound(Inbound::post_pairs(fields), &mut trial.replay)
        .map_err(|error| {
            let denied =
                Status::responder().with_subordinate(SubordinateStatusCode::request_denied());
            if error.status() == Some(&denied) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            }
        })?;
    if session.name_id_value() != Some("alice@example.test") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(UserName::new("alice").unwrap())
}

pub async fn acs(
    jar: PrivateCookieJar,
    State(state): AppState,
    Form(fields): Form<Fields>,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    let name = account(&jar, fields)?;
    let user = state
        .db
        .get_user(&name)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let jar = crate::session::create_session_jar(jar, &state, &user.name)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((jar, Redirect::to("/api/v1/auth/state")))
}
