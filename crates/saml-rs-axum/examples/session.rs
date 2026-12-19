//! Sign in to an existing account with the local Axum IdP.
//!
//! Use only on loopback. The keys are public and anyone can select Alice.
//! Run these commands in separate terminals from the repository root.
//!
//! ```sh
//! cargo run -p saml-rs-axum --example session
//! curl -fsS http://127.0.0.1:35100/saml/metadata | cargo run -p axum-idp -- --migration
//! ```
//!
//! Use a browser that accepts Secure cookies on loopback. The IdP prints a URL
//! for another client. Visit <http://127.0.0.1:35100/saml/login> and choose
//! "Keep Alice". To sign out, run
//! `fetch("/logout", {method: "POST"})` in the browser console on the account page.

use std::{
    convert::Infallible,
    error::Error,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Router,
};
use axum_login::{AuthManagerLayerBuilder, AuthSession, AuthUser, AuthnBackend};
use saml_rs::{
    constants::Binding,
    metadata::{self, Endpoint, IdpMetadataInput},
    CertificatePem, Credentials, EntityId, IdpDescriptor, MetadataTrustPolicy, NameId,
    PrivateKeyPem,
};
use saml_rs_axum::{Deployment, Saml, VerifiedLogin};
use tower_sessions::{cookie::SameSite, Expiry, MemoryStore, Session, SessionManagerLayer};

const ORIGIN: &str = "http://127.0.0.1:35100";
const SP: &str = "http://127.0.0.1:35100/metadata";
const IDP: &str = "http://127.0.0.1:35101/metadata";
const SSO: &str = "http://127.0.0.1:35101/sso";
const CONNECTION: &str = "staff";
const SESSION_LIMIT: Duration = Duration::from_secs(8 * 60 * 60);
const DEADLINE: &str = "expires_at";
const LOGIN_ERROR: (StatusCode, &str) = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "Could not start the session.",
);

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;
type Auth = AuthSession<Accounts>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let app = router(
        include_str!("../../../tests/fixtures/key/idp/cert.cer"),
        Arc::new(SystemTime::now),
    )?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 35100)).await?;
    println!("Sign in at {ORIGIN}/saml/login");
    axum::serve(listener, app).await?;
    Ok(())
}

fn router(idp_certificate: &str, clock: Clock) -> Result<Router, Box<dyn Error>> {
    let mut trusted = IdpMetadataInput::default();
    trusted.entity_id = IDP.to_owned();
    trusted.signing_certs = vec![idp_certificate.to_owned()];
    trusted.single_sign_on_services = vec![Endpoint::new(Binding::Redirect, SSO)];
    trusted.want_authn_requests_signed = true;
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        &metadata::generate_idp_metadata(&trusted)?,
        MetadataTrustPolicy::Unverified,
    )?;
    let saml = Saml::builder(format!("{ORIGIN}/saml"), idp)
        .entity_id(SP)
        .connection(CONNECTION)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ))
        .allow_loopback_http()
        .in_memory()?;
    for finding in saml.diagnostics(
        Deployment::SingleProcess,
        Duration::from_secs(7 * 86400),
        None,
    ) {
        eprintln!(
            "{CONNECTION} {:?} {:?} {}",
            finding.field,
            finding.kind,
            finding.action()
        );
    }

    let accounts = Accounts {
        subject: NameId::persistent("b527e1347f2a4c349f17d9b189a541b8")?
            .with_name_qualifier(IDP)
            .with_sp_name_qualifier(SP),
        account: Account {
            id: 1,
            session_version: "1",
        },
    };
    let sessions = SessionManagerLayer::new(MemoryStore::default())
        .with_name("demo_session")
        .with_same_site(SameSite::Lax);
    let auth = AuthManagerLayerBuilder::new(accounts, sessions).build();
    Ok(Router::new()
        .route("/", get(account))
        .route("/logout", post(logout))
        .route_layer(middleware::from_fn_with_state(
            clock.clone(),
            require_session,
        ))
        .merge(saml.routes(signed_in))
        .with_state(clock)
        .layer(auth))
}

#[derive(Clone, Copy, Debug)]
struct Account {
    id: u64,
    session_version: &'static str,
}

impl AuthUser for Account {
    type Id = u64;

    fn id(&self) -> Self::Id {
        self.id
    }

    fn session_auth_hash(&self) -> &[u8] {
        self.session_version.as_bytes()
    }
}

#[derive(Clone)]
struct Accounts {
    subject: NameId,
    account: Account,
}

impl AuthnBackend for Accounts {
    type User = Account;
    type Credentials = VerifiedLogin;
    type Error = Infallible;

    async fn authenticate(&self, login: VerifiedLogin) -> Result<Option<Account>, Infallible> {
        let linked = login.connection() == CONNECTION
            && login.session().issuer().as_str() == IDP
            && login.session().name_id() == Some(&self.subject);
        Ok(linked.then_some(self.account))
    }

    async fn get_user(&self, id: &u64) -> Result<Option<Account>, Infallible> {
        Ok((*id == self.account.id).then_some(self.account))
    }
}

async fn signed_in(
    State(clock): State<Clock>,
    auth: Auth,
    session: Session,
    login: VerifiedLogin,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let redirect = login.redirect();
    let idp_end = login.session().session_not_on_or_after();
    let user = auth
        .authenticate(login)
        .await
        .map_err(|_| LOGIN_ERROR)?
        .ok_or((StatusCode::FORBIDDEN, "No linked account."))?;
    let now = clock();
    let local_end = now + SESSION_LIMIT;
    let deadline = idp_end.map_or(local_end, |end| end.min(local_end));
    if deadline <= now {
        return Err((StatusCode::FORBIDDEN, "Sign-in expired."));
    }

    if session.id().is_some() {
        session.clear().await;
        session.cycle_id().await.map_err(|_| LOGIN_ERROR)?;
    }
    session.set_expiry(Some(Expiry::AtDateTime(deadline.into())));
    session
        .insert(DEADLINE, deadline)
        .await
        .map_err(|_| LOGIN_ERROR)?;
    auth.login(&user).await.map_err(|_| LOGIN_ERROR)?;
    Ok(redirect)
}

async fn require_session(
    State(clock): State<Clock>,
    auth: Auth,
    session: Session,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let user = auth.user().await.ok_or(StatusCode::UNAUTHORIZED)?;
    let deadline = session
        .get::<SystemTime>(DEADLINE)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if deadline.is_none_or(|end| clock() >= end) {
        auth.logout()
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        return Err(StatusCode::UNAUTHORIZED);
    }
    request.extensions_mut().insert(user);
    Ok(next.run(request).await)
}

async fn account(Extension(user): Extension<Account>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        format!("Signed in to account {}.", user.id),
    )
}

async fn logout(auth: Auth, headers: HeaderMap) -> Result<StatusCode, StatusCode> {
    if !headers.get_all(header::ORIGIN).iter().eq([ORIGIN]) {
        return Err(StatusCode::FORBIDDEN);
    }
    auth.logout()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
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
#[path = "session/tests.rs"]
mod tests;
