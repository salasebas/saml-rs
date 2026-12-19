use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::{
    Extension, Form, Router,
    http::StatusCode,
    response::{Html, Redirect},
    routing::post,
};
use axum_extra::extract::{CookieJar, PrivateCookieJar};
use kellnr_common::account_name::UserName;
use kellnr_http::state::AppStateData;
use saml_rs::{
    CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor, InMemoryReplayCache,
    Inbound, MetadataTrustPolicy, NameId, Outbound, PrivateKeyPem, SamlError, SpDescriptor,
    SsoAssertion, SsoOutcome, Status, SubordinateStatusCode,
};

#[path = "sp.rs"]
mod sp;

const ACS: &str = "http://127.0.0.1:17853/saml/acs";
const SSO: &str = "http://127.0.0.1:17853/api/v1/auth/idp";

struct TestIdp {
    idp: IdentityProvider,
    app: SpDescriptor,
    replay: InMemoryReplayCache,
}

fn credentials() -> Credentials {
    Credentials::signing(
        CertificatePem::new(include_str!("sp.crt")),
        PrivateKeyPem::new(include_str!("sp.key")),
    )
}

pub fn routes() -> Router<AppStateData> {
    let idp = IdentityProvider::builder(SSO)
        .sso_post(SSO)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("idp.crt")),
            PrivateKeyPem::new(include_str!("idp.key")),
        ))
        .build()
        .unwrap();
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(SSO).unwrap(),
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )
    .unwrap();
    let (routes, metadata) = sp::routes(peer);
    let app = SpDescriptor::from_metadata_xml(
        EntityId::try_new(ACS).unwrap(),
        &metadata,
        MetadataTrustPolicy::Unverified,
    )
    .unwrap();
    let fixture = TestIdp {
        idp,
        app,
        replay: InMemoryReplayCache::new(),
    };
    routes.route(
        "/api/v1/auth/idp",
        post(answer).layer(Extension(Arc::new(Mutex::new(fixture)))),
    )
}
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

async fn answer(
    Extension(fixture): Extension<Arc<Mutex<TestIdp>>>,
    jar: CookieJar,
    Form(fields): Form<Fields>,
) -> Result<Page, StatusCode> {
    let trial = &mut *fixture.lock().unwrap();
    let mode = jar.get("scenario").ok_or(StatusCode::BAD_REQUEST)?.value();
    let app = trial.idp.service_provider(&trial.app);
    let request = app
        .receive_login(Duration::from_secs(120))
        .inbound(Inbound::post_pairs(fields), &mut trial.replay)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let response = if mode == "deny" {
        app.respond_login(&request, SsoOutcome::request_denied())
            .post()
    } else {
        let assertion = SsoAssertion::new(
            NameId::email_address(match mode {
                "allow" => "alice@example.test",
                "unlinked" => "bob@example.test",
                _ => return Err(StatusCode::BAD_REQUEST),
            }),
            SystemTime::now(),
        );
        app.respond_login(&request, assertion).post()
    }
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(page(&response))
}

fn denied(error: &SamlError) -> bool {
    error.status()
        == Some(&Status::responder().with_subordinate(SubordinateStatusCode::request_denied()))
}

async fn sign_in(
    jar: PrivateCookieJar,
    state: AppStateData,
    subject: Option<&str>,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    if subject != Some("alice@example.test") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let name = UserName::new("alice").unwrap();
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
