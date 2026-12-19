use super::{ACS, Fields, Page, credentials, denied, page, sign_in};
use axum::{
    Extension, Form, Router,
    extract::State,
    http::StatusCode,
    response::Redirect,
    routing::{get, post},
};
use axum_extra::extract::PrivateCookieJar;
use kellnr_common::util::generate_rand_string;
use kellnr_http::state::{AppState, AppStateData};
use saml_rs::{
    EndpointUrl, IdpDescriptor, InMemoryReplayCache, Inbound, PendingAuthnRequest, ServiceProvider,
    SsoSession,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

const FLOW: &str = "trial_flow";
struct Trial {
    sp: ServiceProvider,
    peer: IdpDescriptor,
    replay: InMemoryReplayCache,
    pending: Option<(String, PendingAuthnRequest)>,
}

type Shared = Arc<Mutex<Trial>>;

pub(super) fn routes(peer: IdpDescriptor) -> (Router<AppStateData>, String) {
    let sp = ServiceProvider::builder(ACS)
        .acs_post(ACS)
        .credentials(credentials())
        .build()
        .unwrap();
    let metadata = sp.metadata_xml().to_owned();
    let trial = Trial {
        sp,
        peer,
        replay: InMemoryReplayCache::new(),
        pending: None,
    };
    (
        Router::new()
            .route("/saml/login", get(start))
            .route("/saml/acs", post(acs))
            .layer(Extension(Arc::new(Mutex::new(trial)))),
        metadata,
    )
}

async fn start(
    Extension(shared): Extension<Shared>,
    jar: PrivateCookieJar,
) -> Result<(PrivateCookieJar, Page), StatusCode> {
    let mut trial = shared.lock().unwrap();
    let started = trial
        .sp
        .identity_provider(&trial.peer)
        .login()
        .post()
        .unwrap();
    let nonce = generate_rand_string(32);
    trial.pending = Some((nonce.clone(), started.pending));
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

fn verify(
    shared: &Shared,
    jar: &PrivateCookieJar,
    fields: Fields,
) -> Result<SsoSession, StatusCode> {
    let trial = &mut *shared.lock().unwrap();
    let cookie = jar.get(FLOW).ok_or(StatusCode::BAD_REQUEST)?;
    let (nonce, pending) = trial.pending.take().ok_or(StatusCode::BAD_REQUEST)?;
    if cookie.value() != nonce {
        return Err(StatusCode::BAD_REQUEST);
    }
    trial
        .sp
        .identity_provider(&trial.peer)
        .finish_login(&pending)
        .recipient_endpoint(EndpointUrl::try_new(ACS).unwrap())
        .inbound(Inbound::post_pairs(fields), &mut trial.replay)
        .map_err(|error| {
            if denied(&error) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            }
        })
}

async fn acs(
    Extension(shared): Extension<Shared>,
    jar: PrivateCookieJar,
    State(state): AppState,
    Form(fields): Form<Fields>,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    let session = verify(&shared, &jar, fields)?;
    sign_in(jar, state, session.name_id_value()).await
}
