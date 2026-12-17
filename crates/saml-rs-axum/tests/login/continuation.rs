use super::*;
use saml_rs::{AuthnRequestSigningPolicy, Inbound, MessageAuthentication, SpValidationPolicy};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tower_sessions::{
    cookie::SameSite, session::Id, Session, SessionManagerLayer, SessionStore as _,
};

const INVOICE: &str = "invoice-42";
const CONTINUE: &str = "/billing/continue";
const CONNECTION: &str = "billing";
const MAX_AUTHN_AGE: Duration = Duration::from_secs(5 * 60);
const REAUTH_REQUIRED: (StatusCode, &str) =
    (StatusCode::FORBIDDEN, "Fresh authentication required");

struct Invoice {
    session: Id,
    subject: NameId,
    now: SystemTime,
    approved_until: Option<SystemTime>,
}

type Billing = Arc<tokio::sync::Mutex<Invoice>>;

async fn verified(
    State(billing): State<Billing>,
    login: VerifiedLogin,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let mut invoice = billing.lock().await;
    if login.context_id() != Some(INVOICE)
        || login.connection() != CONNECTION
        || login.session().issuer().as_str() != IDP
        || login.session().name_id() != Some(&invoice.subject)
    {
        return Err((StatusCode::FORBIDDEN, "Billing account mismatch"));
    }
    let [statement] = login.session().authn_statements() else {
        return Err(REAUTH_REQUIRED);
    };
    let authenticated_at = OffsetDateTime::parse(statement.authn_instant().as_str(), &Rfc3339)
        .map(SystemTime::from)
        .map_err(|_| REAUTH_REQUIRED)?;
    let expires_at = authenticated_at + MAX_AUTHN_AGE;
    if invoice.now < authenticated_at || invoice.now >= expires_at {
        return Err(REAUTH_REQUIRED);
    }
    invoice.approved_until = Some(expires_at.min(invoice.now + Duration::from_secs(60)));
    Ok(login.redirect())
}

async fn resume(
    State(billing): State<Billing>,
    session: Session,
) -> Result<StatusCode, StatusCode> {
    let subject = session
        .get::<NameId>("subject")
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let mut invoice = billing.lock().await;
    if session.id() != Some(invoice.session) || subject != invoice.subject {
        return Err(StatusCode::FORBIDDEN);
    }
    let deadline = invoice.approved_until.take().ok_or(StatusCode::FORBIDDEN)?;
    if invoice.now >= deadline {
        return Err(StatusCode::GONE);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn local_session(store: &tower_sessions::MemoryStore) -> TestResult<Id> {
    let session = Session::new(None, Arc::new(store.clone()), None);
    session.insert("subject", account("alice")).await?;
    session.save().await?;
    session.id().ok_or_else(|| "missing session ID".into())
}

fn session_layer(
    store: tower_sessions::MemoryStore,
) -> SessionManagerLayer<tower_sessions::MemoryStore> {
    SessionManagerLayer::new(store)
        .with_name("local")
        .with_same_site(SameSite::Lax)
}

fn billing_sp(mount: &str, idp: IdpDescriptor) -> TestResult<saml_rs_axum::SamlBuilder> {
    let mut policy = SpValidationPolicy::default();
    policy.authn_request_signing = AuthnRequestSigningPolicy::Sign;
    let config = ServiceProvider::builder(SP)
        .acs_post(format!("{mount}/acs"))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../../examples/axum-sp/keys/sp-cert.pem"
            )),
            PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
        ))
        .validation(policy)
        .build_config()?;
    Ok(Saml::from_config(mount, config, idp)
        .connection(CONNECTION)
        .clock(now))
}

async fn step_up(saml: &Saml) -> Result<Response, saml_rs_axum::Error> {
    saml.login()
        .context_id(INVOICE)
        .return_to(CONTINUE)
        .send(|login| login.force_authentication().post())
        .await
}

async fn reauthenticate(
    federation: &Federation,
    app: &Router,
    subject: NameId,
    authenticated_at: SystemTime,
) -> TestResult<Response> {
    let start = step_up(&federation.saml).await?;
    let cookie = browser_cookie(&start)?;
    let peer = federation.idp.service_provider(&federation.sp);
    let request = peer.receive_login(REQUEST_AGE).post(
        login_form(start).await?,
        &mut InMemoryReplayCache::with_clock(now),
    )?;
    assert_eq!(
        request.authentication(),
        MessageAuthentication::Authenticated
    );
    let answer = peer
        .respond_login(&request, SsoAssertion::new(subject, authenticated_at))
        .post()?;
    post(app, ACS, answer.post_form()?.fields(), Some(&cookie)).await
}

#[tokio::test]
async fn only_the_original_session_can_use_a_fresh_approval_once() -> TestResult {
    let idp = identity_provider()?;
    let saml = billing_sp(MOUNT, descriptor(&idp)?)?.in_memory()?;
    let federation = Federation::register(saml, idp)?;
    let sessions = tower_sessions::MemoryStore::default();
    let original = local_session(&sessions).await?;
    let replacement = local_session(&sessions).await?;
    let billing = Arc::new(tokio::sync::Mutex::new(Invoice {
        session: original,
        subject: account("alice"),
        now: now(),
        approved_until: None,
    }));
    let app = Router::new()
        .route(ACS, federation.saml.acs(verified))
        .route(CONTINUE, get(resume))
        .with_state(billing.clone())
        .layer(session_layer(sessions.clone()));
    let follow = async |id: Id| -> TestResult<StatusCode> {
        let request = Request::get(CONTINUE)
            .header(header::COOKIE, format!("local={id}"))
            .body(Body::empty())?;
        Ok(app.clone().oneshot(request).await?.status())
    };

    let other = account("alice").with_sp_name_qualifier("https://other.example.test");
    let denied = reauthenticate(&federation, &app, other, now()).await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(body(denied).await?, "Billing account mismatch");
    assert_eq!(follow(original).await?, StatusCode::FORBIDDEN);

    for instant in [
        now() - Duration::from_secs(300),
        now() + Duration::from_secs(1),
    ] {
        let denied = reauthenticate(&federation, &app, account("alice"), instant).await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(body(denied).await?, "Fresh authentication required");
        assert_eq!(follow(original).await?, StatusCode::FORBIDDEN);
    }

    let recent = now() - Duration::from_secs(299);
    let approved = reauthenticate(&federation, &app, account("alice"), recent).await?;
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    billing.lock().await.now += Duration::from_secs(1);
    assert_eq!(follow(original).await?, StatusCode::GONE);

    let approved = reauthenticate(&federation, &app, account("alice"), now()).await?;
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        approved.headers()[header::LOCATION],
        "https://app.example.test/billing/continue"
    );
    assert_eq!(
        visit(&app, CONTINUE).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(follow(replacement).await?, StatusCode::FORBIDDEN);
    billing.lock().await.now += Duration::from_secs(59);
    assert_eq!(follow(original).await?, StatusCode::NO_CONTENT);
    assert_eq!(follow(original).await?, StatusCode::FORBIDDEN);

    let approved = reauthenticate(&federation, &app, account("alice"), now()).await?;
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    billing.lock().await.now += Duration::from_secs(60);
    assert_eq!(follow(original).await?, StatusCode::GONE);

    let approved = reauthenticate(&federation, &app, account("alice"), now()).await?;
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    sessions.delete(&original).await?;
    assert_eq!(follow(original).await?, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run examples/e2e/prepare first to install Playwright and Chromium"]
async fn a_cross_site_post_recovers_the_original_session_on_the_following_get() -> TestResult {
    use axum::{response::Html, Form};
    use tokio::net::TcpListener;

    let host = TcpListener::bind(("127.0.0.1", 0)).await?;
    let peer = TcpListener::bind(("127.0.0.1", 0)).await?;
    let origin = format!("http://localhost:{}", host.local_addr()?.port());
    let idp = IdentityProvider::builder(IDP)
        .sso_post(format!("http://{}/sso", peer.local_addr()?))
        .credentials(idp_credentials())
        .build()?
        .with_clock(now);
    let saml = billing_sp(&format!("{origin}/saml"), descriptor(&idp)?)?
        .allow_loopback_http()
        .in_memory()?;
    let sp = sp_descriptor(saml.metadata_xml())?;
    let idp = Arc::new(idp);
    let issuer = Router::new().route(
        "/sso",
        axum::routing::post(
            move |Form(fields): Form<Vec<(String, String)>>| async move {
                let app = idp.service_provider(&sp);
                let request = app.receive_login(REQUEST_AGE).inbound(
                    Inbound::post_pairs(fields),
                    &mut InMemoryReplayCache::with_clock(now),
                )?;
                let answer = app
                    .respond_login(&request, SsoAssertion::new(account("alice"), now()))
                    .post()?;
                Ok::<_, saml_rs_axum::Error>(Html(answer.post_form()?.to_html_document()))
            },
        ),
    );
    let billing = Arc::new(tokio::sync::Mutex::new(Invoice {
        session: Id::default(),
        subject: account("alice"),
        now: now(),
        approved_until: None,
    }));
    let site = Router::new()
        .route(ACS, saml.acs(verified))
        .route(
            "/account",
            get(
                |State(billing): State<Billing>, session: Session| async move {
                    session
                        .insert("subject", account("alice"))
                        .await
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    session
                        .save()
                        .await
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    billing.lock().await.session =
                        session.id().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
                    Ok::<_, StatusCode>("Ready")
                },
            ),
        )
        .route(
            "/confirm",
            get(
                move |State(billing): State<Billing>, session: Session| async move {
                    if session.id() != Some(billing.lock().await.session) {
                        return Err(saml_rs_axum::Error::Forbidden);
                    }
                    step_up(&saml).await
                },
            ),
        )
        .route(
            CONTINUE,
            get(|state, session| async move { resume(state, session).await.map(|_| "Approved") }),
        )
        .with_state(billing)
        .layer(session_layer(tower_sessions::MemoryStore::default()));
    let invoice_server = tokio::spawn(async move { axum::serve(host, site).await });
    let sign_in_server = tokio::spawn(async move { axum::serve(peer, issuer).await });
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new("./node_modules/.bin/playwright")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/e2e"))
            .args(["test", "continuation.spec.ts"])
            .env("SAML_RS_BILLING_ORIGIN", origin)
            .status()
    })
    .await?;
    invoice_server.abort();
    sign_in_server.abort();
    assert!(result?.success());
    Ok(())
}
