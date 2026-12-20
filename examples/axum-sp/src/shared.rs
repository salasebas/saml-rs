//! Independent SP instances with shared pending requests, replay keys and sessions.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use saml_rs::{
    AuthnRequestSigningPolicy, Credentials, ServiceProvider, SpValidationPolicy, X509Credential,
};
use saml_rs_axum::{Error, RedisStore, Saml, VerifiedLogin};
use tokio_postgres::Client;
use url::Url;

use crate::{cookie, handlers, paths, Tenant};

struct App {
    db: Client,
    tenant: Tenant,
    origin: String,
    saml: Saml,
}

/// Mount one trusted tenant. Bind this router to the tenant's own listener.
///
/// # Errors
///
/// Fails if the tenant, metadata, signing material or store configuration is invalid.
pub async fn router(
    db: Client,
    redis: &str,
    tenant: Tenant,
    credential: X509Credential,
) -> Result<Router, Box<dyn std::error::Error>> {
    let (routes, _) = live_router(db, redis, tenant, credential, SystemTime::now).await?;
    Ok(routes)
}

/// Return the mounted connection so the host can replace trusted IdP metadata.
///
/// # Errors
///
/// Fails under the same conditions as [`router`].
pub async fn live_router(
    db: Client,
    redis: &str,
    tenant: Tenant,
    credential: X509Credential,
    clock: impl Fn() -> SystemTime + std::panic::RefUnwindSafe + Send + Sync + 'static,
) -> Result<(Router, Saml), Box<dyn std::error::Error>> {
    let row = db
        .query_one(
            "SELECT base_url, issuer, metadata FROM tenants WHERE tenant = $1",
            &[&tenant.0],
        )
        .await?;
    let base = Url::parse(row.try_get(0)?)?;
    let idp = crate::idp_descriptor(row.try_get(1)?, row.try_get(2)?)?;
    let mut validation = SpValidationPolicy::default();
    validation.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    let sp = ServiceProvider::builder(base.join(paths::METADATA)?.as_str())
        .acs_post(base.join(paths::ACS)?.as_str())
        .credentials(Credentials::default().with_signing_credential(credential))
        .validation(validation)
        .build_config()?;
    let store = RedisStore::new(redis, tenant.0, 4096)?;
    let saml = Saml::from_config(base.join("/saml")?, sp, idp)
        .connection(tenant.0)
        .clock(clock)
        .stores(store.clone(), store)?;
    let state = Arc::new(App {
        db,
        tenant,
        origin: base.origin().ascii_serialization(),
        saml: saml.clone(),
    });
    let connection = saml.clone();
    let routes = Router::new()
        .route(paths::METADATA, get(|| async move { saml.metadata() }))
        .route(
            paths::LOGIN,
            get(|State(app): State<Arc<App>>| async move { app.saml.login().redirect().await })
                .head(StatusCode::METHOD_NOT_ALLOWED),
        )
        .route(paths::ACS, state.saml.acs(signed_in))
        .route("/", get(account))
        .route(paths::LOGOUT, post(logout))
        .with_state(state);
    Ok((routes, connection))
}

async fn signed_in(State(app): State<Arc<App>>, login: VerifiedLogin) -> Result<Response, Error> {
    let session = login.session();
    let subject = session.logout_subject().ok_or(Error::Forbidden)?;
    let now = SystemTime::now();
    let deadline = handlers::session_deadline(
        now,
        Duration::from_secs(28800),
        session.session_not_on_or_after(),
    )
    .map_err(|_| Error::Forbidden)?;
    let lifetime =
        handlers::session_cookie_lifetime(now, deadline).map_err(|_| Error::Forbidden)?;
    let id = handlers::random_token("finish_sso").map_err(|_| Error::Unavailable)?;
    let cookie = cookie::SESSION
        .set(&id, lifetime)
        .map_err(|_| Error::Unavailable)?;
    let inserted = app
        .db
        .execute(
            "INSERT INTO sessions (tenant, id, issuer, subject, expires)
         SELECT $1, $2, $3, $4, $5 WHERE $5 > clock_timestamp()",
            &[
                &app.tenant.0,
                &id,
                &session.issuer().as_str(),
                &subject.name_id().value(),
                &deadline,
            ],
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    if inserted != 1 {
        return Err(Error::Forbidden);
    }
    let mut response = login.redirect().into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

async fn account(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Error> {
    if let Some(id) = cookie::SESSION.read(&headers) {
        if let Some(row) = app.db.query_opt(
            "SELECT issuer, subject FROM sessions WHERE tenant = $1 AND id = $2 AND expires > clock_timestamp()",
            &[&app.tenant.0, &id],
        ).await.map_err(|_| Error::Unavailable)? {
            let issuer: &str = row.try_get(0).map_err(|_| Error::Unavailable)?;
            let subject: &str = row.try_get(1).map_err(|_| Error::Unavailable)?;
            return Ok(([(header::CACHE_CONTROL, "no-store")], format!("{} {issuer} {subject}", app.tenant.0)).into_response());
        }
    }
    Ok(Redirect::to(paths::LOGIN).into_response())
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Error> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins
        .next()
        .is_none_or(|origin| origin != app.origin.as_str())
        || origins.next().is_some()
    {
        return Err(Error::Forbidden);
    }
    if let Some(id) = cookie::SESSION.read(&headers) {
        app.db
            .execute(
                "DELETE FROM sessions WHERE tenant = $1 AND id = $2",
                &[&app.tenant.0, &id],
            )
            .await
            .map_err(|_| Error::Unavailable)?;
    }
    let mut response = handlers::signed_out();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie::SESSION.clear().map_err(|_| Error::Unavailable)?,
    );
    Ok(response)
}
