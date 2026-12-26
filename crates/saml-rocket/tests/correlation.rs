#![cfg(any(
    feature = "crypto-bergshamra",
    feature = "crypto-rustcrypto",
    feature = "crypto-aws-lc",
    feature = "crypto-fips"
))]
//! Send `Cookie` headers over HTTP. The local client fills Rocket's jar without a header.
use rocket::{
    fairing::AdHoc,
    get,
    http::{CookieJar, Status},
    post,
    response::Redirect,
    routes,
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    },
    State,
};
use saml_rocket::{Delivery, LoginOptions, Sp, VerifiedLogin};
use saml_rs::{
    CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor, InMemoryReplayCache,
    LogoutSubject, MetadataTrustPolicy, NameId, PrivateKeyPem, SessionIndex, SpDescriptor,
    SsoAssertion,
};
use std::{
    sync::mpsc,
    time::{Duration, SystemTime},
};
use url::{form_urlencoded, Url};

#[path = "../../saml-web/tests_support/correlation.rs"]
mod correlation;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ISSUER: &str = "https://idp.example/metadata";

#[post("/acs", data = "<login>")]
fn acs(login: VerifiedLogin) -> Redirect {
    login.redirect()
}

#[get("/leave")]
async fn leave(sp: &State<Sp>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    let subject = LogoutSubject::new(NameId::email_address("alice@example.com"))
        .with_session_index(SessionIndex::try_new("laptop").map_err(|_| Status::BadRequest)?);
    sp.logout_async(jar, &subject).await
}

fn provider() -> TestResult<IdentityProvider> {
    Ok(IdentityProvider::builder(ISSUER)
        .sso_redirect("https://idp.example/sso")
        .slo_redirect("https://idp.example/slo")
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
            )),
            PrivateKeyPem::new(include_str!(
                "../../../examples/axum-sp/keys/keycloak-realm-key.pem"
            )),
        ))
        .build()?)
}

fn service() -> TestResult<Sp> {
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(ISSUER)?,
        provider()?.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok(Sp::with_login_options(
        "https://sp.example/saml",
        idp,
        Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ),
        LoginOptions::default(),
    )?)
}

struct Reply(String);

impl Reply {
    fn status(&self) -> TestResult<u16> {
        Ok(self.0.split(' ').nth(1).ok_or("missing status")?.parse()?)
    }

    fn header(&self, name: &str) -> TestResult<&str> {
        self.0
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
            .ok_or_else(|| format!("missing {name} in {}", self.0).into())
    }

    fn cookie(&self) -> TestResult<String> {
        let pair = self.header("set-cookie")?.split(';').next();
        Ok(pair.ok_or("missing cookie")?.to_owned())
    }

    fn body(&self) -> &str {
        self.0.split_once("\r\n\r\n").map_or("", |(_, body)| body)
    }
}

async fn send(port: u16, line: &str, cookies: Vec<Vec<u8>>, body: &str) -> TestResult<Reply> {
    let mut request =
        format!("{line} HTTP/1.1\r\nHost: sp.example\r\nConnection: close\r\n").into_bytes();
    if !body.is_empty() {
        request.extend(
            format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                body.len()
            )
            .bytes(),
        );
    }
    for value in cookies {
        request.extend([&b"Cookie: "[..], &value, b"\r\n"].concat());
    }
    request.extend(b"\r\n");
    request.extend(body.as_bytes());
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(&request).await?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;
    Ok(Reply(String::from_utf8(reply)?))
}

fn query(url: &str) -> TestResult<String> {
    Ok(Url::parse(url)?.query().ok_or("missing query")?.to_owned())
}

async fn check(port: u16) -> TestResult {
    let metadata = send(port, "GET /saml/metadata", vec![], "").await?;
    let peer = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://sp.example/saml/metadata")?,
        metadata.body(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = provider()?;
    let service = idp.service_provider(&peer);
    let mut cache = InMemoryReplayCache::new();

    let start = send(port, "GET /saml/login", vec![], "").await?;
    let login = start.cookie()?;
    let request = service
        .receive_login(Duration::from_secs(120))
        .redirect(&query(start.header("location")?)?, &mut cache)?;
    let alice = NameId::email_address("alice@example.com");
    let answer = service
        .respond_login(&request, SsoAssertion::new(alice, SystemTime::now()))
        .post()?;
    let answer = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            answer
                .post_form()?
                .fields()
                .iter()
                .map(|f| (f.name(), f.value())),
        )
        .finish();

    let start = send(port, "GET /saml/leave", vec![], "").await?;
    let logout = start.cookie()?;
    let request = service
        .receive_logout(
            idp.validation_with_cache(&mut cache)
                .with_logout_request_fallback_max_age(Duration::from_secs(120)),
        )
        .redirect(&query(start.header("location")?)?)?;
    let status = saml_rs::Status::success();
    let reply = service.respond_logout(&request, &status).redirect()?;
    let callback = format!("GET /saml/slo?{}", query(reply.redirect_url()?)?);

    for (cookie, line, body, done) in [
        (&login, "POST /saml/acs", answer.as_str(), 303),
        (&logout, callback.as_str(), "", 200),
    ] {
        for (headers, status) in correlation::refused(cookie) {
            let shown = correlation::show(&headers);
            let reply = send(port, line, headers, body).await?;
            assert_eq!(reply.status()?, status, "{line}: {shown}");
        }
        let dropped_by_rocket = [cookie.as_bytes(), correlation::NON_ASCII].join(&b"; "[..]);
        let reply = send(port, line, vec![dropped_by_rocket], body).await?;
        assert_eq!(reply.status()?, 403, "{line}");

        let accepted = correlation::accepted(cookie, "lang=español".as_bytes());
        let reply = send(port, line, accepted, body).await?;
        assert_eq!(reply.status()?, done, "{line}");
    }
    Ok(())
}

#[rocket::async_test]
async fn only_the_exact_cookie_name_finishes_a_login_or_logout() -> TestResult {
    let sp = service()?;
    let (ready, port) = mpsc::channel();
    let app = rocket::custom(rocket::Config {
        port: 0,
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::debug_default()
    })
    .mount("/saml", sp.routes_with_logout())
    .mount("/saml", routes![acs, leave])
    .manage(sp)
    .attach(AdHoc::on_liftoff("port", move |rocket| {
        Box::pin(async move {
            let _ = ready.send(rocket.config().port);
        })
    }))
    .ignite()
    .await?;
    let shutdown = app.shutdown();
    let server = rocket::tokio::spawn(app.launch());
    let port = rocket::tokio::task::spawn_blocking(move || port.recv()).await??;
    let result = check(port).await;
    shutdown.notify();
    server.await??;
    result
}
