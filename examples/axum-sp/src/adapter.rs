//! The same application with the protocol routes supplied by `saml-axum`.

use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};

use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use saml_axum::{Error, LocalLogout, Login, MemoryStore, Saml, VerifiedLogin, VerifiedLogout};
use saml_rs::{InMemoryReplayCache, LogoutBinding, OutstandingLogout};

use crate::{
    cookie, handlers, paths, return_url::same_origin_return_url, store::Store, Clock, Config,
    Session,
};

struct App {
    accounts: Option<(crate::Tenant, crate::accounts::Accounts)>,
    saml: Saml,
    base: url::Url,
    clock: Clock,
    max_lifetime: Duration,
    sessions: Store<Session>,
    logouts: Arc<Logouts>,
}

/// Run the example with signed requests, one trusted IdP and process-local sessions.
///
/// # Errors
///
/// Returns a configuration error if the keys, metadata, session lifetime or public URLs are invalid.
pub fn router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
) -> Result<Router, Error> {
    build_router(config, clock, replay_cache, None)
}

/// Require an active prelinked account before issuing a session for this tenant.
///
/// # Errors
///
/// Returns the same configuration errors as [`router`].
pub fn prelinked_router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    tenant: crate::Tenant,
    accounts: crate::accounts::Accounts,
) -> Result<Router, Error> {
    build_router(config, clock, replay_cache, Some((tenant, accounts)))
}

fn build_router(
    config: Config,
    clock: Clock,
    replay_cache: Arc<Mutex<InMemoryReplayCache>>,
    accounts: Option<(crate::Tenant, crate::accounts::Accounts)>,
) -> Result<Router, Error> {
    config
        .validate_session_lifetime(clock())
        .map_err(Error::Configuration)?;
    let acs = saml_rs::AcsEndpoint::post(crate::sp_url(&config.public_base_url, paths::ACS)?)?;
    let sp =
        crate::sp_builder(&config.public_base_url, config.sp_signing_credential, acs)?.build()?;
    let idp = crate::idp_descriptor(config.idp_entity_id, &config.idp_metadata_xml)?;
    let mount = config
        .public_base_url
        .join("/saml")
        .map_err(|_| Error::Configuration("invalid public base"))?;
    let logouts = Arc::new(Logouts::default());
    let mut builder = Saml::from_config(mount, sp, idp)
        .clock({
            let clock = clock.clone();
            move || clock()
        })
        .slo(LogoutBinding::Redirect)
        .on_logout_complete(|_| handlers::signed_out())
        .outstanding_logouts({
            let logouts = logouts.clone();
            let clock = clock.clone();
            move || {
                let active = logouts.active(clock());
                async move { active }
            }
        });
    if config.public_base_url.scheme() == "http" {
        builder = builder.allow_loopback_http();
    }
    let saml = builder.stores(MemoryStore::new(4096), replay_cache)?;
    let state = Arc::new(App {
        accounts,
        saml: saml.clone(),
        base: config.public_base_url,
        clock,
        max_lifetime: config.max_session_lifetime,
        sessions: Store::default(),
        logouts,
    });
    Ok(Router::new()
        .route("/", get(home))
        .route(paths::METADATA, get(|| async move { saml.metadata() }))
        .route(
            paths::LOGIN,
            get(|state, query| login(state, query).redirect()).head(StatusCode::METHOD_NOT_ALLOWED),
        )
        .route(
            paths::LOGIN_POST,
            get(|state, query| login(state, query).post()).head(StatusCode::METHOD_NOT_ALLOWED),
        )
        .route(paths::ACS, state.saml.acs(signed_in))
        .route(paths::LOGOUT, state.saml.logout(local_logout)?)
        .route(paths::SLO, state.saml.slo(revoke)?)
        .with_state(state))
}

fn login(State(app): State<Arc<App>>, RawQuery(query): RawQuery) -> Login {
    let requested = query
        .as_deref()
        .and_then(|query| handlers::query_value(query, "return"));
    let target = same_origin_return_url(&app.base, requested.as_deref());
    app.saml
        .login()
        .return_to(&target[url::Position::BeforePath..])
}

async fn home(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, handlers::Failure> {
    handlers::account(&app.sessions, (app.clock)(), &headers)
}

async fn signed_in(
    tenant: Option<axum::Extension<crate::Tenant>>,
    State(app): State<Arc<App>>,
    login: VerifiedLogin,
) -> Result<Response, handlers::Failure> {
    let session = login.session();
    if session.issuer() != app.saml.identity_provider().entity_id() {
        return Err(handlers::Failure::Refused);
    }
    let subject = session.logout_subject().ok_or(handlers::Failure::Refused)?;
    let account = match &app.accounts {
        Some((tenant, accounts)) => {
            crate::Account::Linked(accounts.resolve(*tenant, session).await?)
        }
        None => tenant.map_or(crate::Account::Unlinked, |axum::Extension(tenant)| {
            crate::Account::Demo {
                tenant,
                issuer: session.issuer().clone(),
                subject: subject.name_id().value().to_owned(),
            }
        }),
    };
    let active = app
        .logouts
        .lock((app.clock)())
        .map_err(|_| handlers::Failure::Internal)?;
    let now = (app.clock)();
    if active.iter().any(|record| {
        record
            .verified
            .request()
            .matches_sp_session(session.issuer(), &subject)
    }) {
        return Err(handlers::Failure::Refused);
    }
    handlers::issue_session(
        account,
        &app.sessions,
        session,
        now,
        app.max_lifetime,
        login.redirect().into_response(),
    )
}

pub(crate) fn session_id(headers: &HeaderMap) -> Result<Option<&str>, Error> {
    cookie::SESSION
        .read(headers)
        .map_err(|_| Error::Invalid("invalid session cookie"))
}

async fn local_logout(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<LocalLogout, Error> {
    let session = match session_id(&headers)? {
        Some(id) => app
            .sessions
            .take_live(id, (app.clock)())
            .map_err(|_| Error::Unavailable)?,
        None => None,
    };
    let logout = match session {
        Some(session) => LocalLogout::federated(session.logout_subject),
        None => LocalLogout::local(),
    };
    Ok(logout.clear_cookie(cookie::SESSION.clear().map_err(|_| Error::Unavailable)?))
}

async fn revoke(State(app): State<Arc<App>>, logout: VerifiedLogout) -> Result<(), Error> {
    let pending = if let Some(record) = logout.outstanding_logout()? {
        let expires = app.saml.outstanding_logout_expires_at(&record)?;
        Some((record, expires))
    } else {
        None
    };
    let mut active = app.logouts.lock((app.clock)())?;
    let issuer = app.saml.identity_provider().entity_id();
    app.sessions
        .remove_matching(|session| {
            logout
                .request()
                .matches_sp_session(issuer, &session.logout_subject)
        })
        .map_err(|_| Error::Unavailable)?;
    if let Some((record, expires)) = pending {
        active.push(Record {
            expires,
            verified: logout,
            logout: record,
        });
    }
    Ok(())
}

struct Record {
    expires: SystemTime,
    verified: VerifiedLogout,
    logout: OutstandingLogout,
}

#[derive(Default)]
struct Logouts(Mutex<Vec<Record>>);

impl Logouts {
    fn lock(&self, now: SystemTime) -> Result<MutexGuard<'_, Vec<Record>>, Error> {
        let mut records = self.0.lock().map_err(|_| Error::Unavailable)?;
        records.retain(|record| record.expires > now);
        Ok(records)
    }

    fn active(&self, now: SystemTime) -> Result<Vec<OutstandingLogout>, Error> {
        Ok(self
            .lock(now)?
            .iter()
            .map(|entry| entry.logout.clone())
            .collect())
    }
}
