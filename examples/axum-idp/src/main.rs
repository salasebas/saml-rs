use std::{
    collections::HashMap,
    io::{self, Read},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use axum::{
    extract::{RawQuery, State},
    http::StatusCode,
    response::{Html, Response},
    routing::{get, post},
    Form, Router,
};
use saml_rs::{
    Attribute, AttributeValue, Attributes, AuthnRequest, CertificatePem, Credentials, EntityId,
    IdentityProvider, InMemoryReplayCache, MetadataTrustPolicy, NameId, NameIdFormat,
    PrivateKeyPem, Received, SpDescriptor, SsoAssertion, SsoOutcome, Status, SubordinateStatusCode,
};

const MAX_AGE: Duration = Duration::from_secs(300);

struct Demo {
    idp: IdentityProvider,
    sp: SpDescriptor,
    replay: InMemoryReplayCache,
    pending: Option<Pending>,
}

struct Pending {
    token: String,
    started: Instant,
    request: Received<AuthnRequest>,
}

type App = Arc<Mutex<Demo>>;
type Page = Result<Html<String>, StatusCode>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new("http://127.0.0.1:3100/metadata")?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = IdentityProvider::builder("http://127.0.0.1:3101/metadata")
        .sso_redirect("http://127.0.0.1:3101/sso")
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .build()?;
    let metadata = idp.metadata_xml().to_owned();
    let app = Router::new()
        .route(
            "/metadata",
            get(move || async { ([("content-type", "application/xml")], metadata) }),
        )
        .route("/sso", get(login))
        .route("/decision", post(decide))
        .with_state(Arc::new(Mutex::new(Demo {
            idp,
            sp,
            replay: InMemoryReplayCache::new(),
            pending: None,
        })));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3101").await?;
    println!("IdP ready. Start the SP and visit http://127.0.0.1:3100/login");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn login(State(app): State<App>, RawQuery(query): RawQuery) -> Page {
    let mut demo = app.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let Demo {
        idp,
        sp,
        replay,
        pending,
    } = &mut *demo;
    let request = idp
        .service_provider(sp)
        .receive_login(MAX_AGE)
        .redirect(query.ok_or(StatusCode::BAD_REQUEST)?, replay)
        .map_err(|err| {
            eprintln!("{err}");
            StatusCode::BAD_REQUEST
        })?;
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let token = format!("{:032x}", u128::from_be_bytes(bytes));
    let page = format!(
        r#"<!doctype html>
<html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test sign-in</title>
<main>
<h1>Sign in to the service provider?</h1>
<p>This local demo shares the test account's NameID and mail attribute.</p>
<form action="/decision" method="post">
<input type="hidden" name="token" value="{token}">
<button name="choice" value="alice">Use alice@example.com</button>
<button name="choice" value="bob">Use bob@example.com</button>
<button name="choice" value="carol">Use carol@example.com</button>
<button name="choice" value="decline">Decline</button>
</form>
</main></html>"#
    );
    *pending = Some(Pending {
        token,
        started: Instant::now(),
        request,
    });
    Ok(Html(page))
}

async fn decide(
    State(app): State<App>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response, StatusCode> {
    let mut demo = app.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let pending = demo
        .pending
        .take_if(|p| form.get("token") == Some(&p.token))
        .filter(|p| p.started.elapsed() < MAX_AGE)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let outcome = match form.get("choice").map(String::as_str) {
        Some("alice") => account("alice@example.com", "alice@example.com"),
        Some("bob") => account("bob@example.com", "bob@example.com"),
        Some("carol") => account("carol@example.com", "carol.work@example.com"),
        Some("decline") => SsoOutcome::Failure(
            Status::responder().with_subordinate(SubordinateStatusCode::request_denied()),
        ),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let response = demo
        .idp
        .service_provider(&demo.sp)
        .respond_login(&pending.request, outcome)
        .post()
        .map_err(|err| {
            eprintln!("{err}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let mut page = Response::builder().header("content-type", "text/html; charset=utf-8");
    for header in response.headers() {
        page = page.header(header.name(), header.value());
    }
    let form = response
        .post_form()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    page.body(form.to_html_document().into())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn account(name_id: &str, email: &str) -> SsoOutcome {
    SsoAssertion::new(
        NameId::new(name_id).with_format(NameIdFormat::EmailAddress),
        SystemTime::now(),
    )
    .attributes(Attributes::new([Attribute::new(
        "mail",
        [AttributeValue::new(email)],
    )]))
    .into()
}
