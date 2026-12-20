mod policies;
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
    Attribute, Attributes, AuthnRequest, CertificatePem, Credentials, EndpointUrl, EntityId,
    IdentityProvider, InMemoryReplayCache, MetadataTrustPolicy, NameId, NameIdFormat,
    PrivateKeyPem, Received, SpDescriptor, SsoAssertion, SsoOutcome,
};

const MAX_AGE: Duration = Duration::from_secs(300);

const MIGRATION_IDP: &str = "http://127.0.0.1:35101/metadata";
const MIGRATION_SP: &str = "http://127.0.0.1:35100/metadata";

struct Demo {
    migration: bool,
    idp: IdentityProvider,
    login_url: EndpointUrl,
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
    if std::env::args().nth(1).as_deref() == Some("--policies") {
        return policies::run();
    }
    let migration = std::env::args().nth(1).as_deref() == Some("--migration");
    let (sp_id, idp_id, port) = if migration {
        (MIGRATION_SP, MIGRATION_IDP, 35101)
    } else {
        (
            "http://127.0.0.1:3100/metadata",
            "http://127.0.0.1:3101/metadata",
            3101,
        )
    };
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(sp_id)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let login_url = EndpointUrl::try_new(format!("http://127.0.0.1:{port}/sso"))?;
    let idp = IdentityProvider::builder(idp_id)
        .sso_redirect(login_url.as_str())
        .credentials(idp_credentials())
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
            login_url,
            sp,
            migration,
            replay: InMemoryReplayCache::new(),
            pending: None,
        })));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!(
        "IdP ready. Start the SP and visit http://127.0.0.1:{}/login",
        port - 1
    );
    axum::serve(listener, app).await?;
    Ok(())
}

async fn login(State(app): State<App>, RawQuery(query): RawQuery) -> Page {
    let mut demo = app.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let Demo {
        migration,
        idp,
        login_url,
        sp,
        replay,
        pending,
    } = &mut *demo;
    let request = idp
        .service_provider(sp)
        .receive_login(MAX_AGE)
        .recipient_endpoint(login_url.clone())
        .redirect(query.ok_or(StatusCode::BAD_REQUEST)?, replay)
        .map_err(|err| {
            eprintln!("{err}");
            StatusCode::BAD_REQUEST
        })?;
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let token = format!("{:032x}", u128::from_be_bytes(bytes));
    let choices = if *migration {
        r#"<button name="choice" value="keep">Keep Alice</button>
<button name="choice" value="rekey">Change Alice's identifier</button>
<button name="choice" value="restrict">Remove Alice's reports group</button>"#
    } else {
        r#"<button name="choice" value="alice">Use alice@example.com</button>
<button name="choice" value="bob">Use bob@example.com</button>
<button name="choice" value="carol">Use carol@example.com</button>"#
    };
    let page = format!(
        r#"<!doctype html>
<html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test sign-in</title>
<main>
<h1>Sign in to the service provider?</h1>
<p>This local demo shares the test account's NameID and mail attribute.</p>
<form action="/decision" method="post">
<input type="hidden" name="token" value="{token}">
{choices}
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
        Some(choice @ ("keep" | "rekey" | "restrict")) if demo.migration => {
            migrated_account(choice)
        }
        Some("alice") if !demo.migration => account("alice@example.com", "alice@example.com"),
        Some("bob") if !demo.migration => account("bob@example.com", "bob@example.com"),
        Some("carol") if !demo.migration => account("carol@example.com", "carol.work@example.com"),
        Some("decline") => SsoOutcome::request_denied(),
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
    SsoAssertion::new(NameId::email_address(name_id), SystemTime::now())
        .attributes(Attributes::new([Attribute::text("mail", [email])]))
        .into()
}

fn migrated_account(choice: &str) -> SsoOutcome {
    let subject = if choice == "rekey" {
        "cf50e449adb247ff88ca153c54d58871"
    } else {
        "b527e1347f2a4c349f17d9b189a541b8"
    };
    let mut groups = vec!["staff"];
    if choice != "restrict" {
        groups.push("reports");
    }
    SsoAssertion::new(
        NameId::new(subject)
            .with_format(NameIdFormat::Persistent)
            .with_name_qualifier(MIGRATION_IDP)
            .with_sp_name_qualifier(MIGRATION_SP),
        SystemTime::now(),
    )
    .attributes(Attributes::new([
        Attribute::text("mail", ["alice@example.com"]),
        Attribute::text("groups", groups),
    ]))
    .into()
}

fn idp_credentials() -> Credentials {
    let cert = CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer"));
    let key = PrivateKeyPem::new(include_str!(
        "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
    ));
    Credentials::signing(cert, key)
}
