//! Loopback hosts with public keys and synthetic identities for browser tests only.
use rocket::{
    get,
    http::{Cookie, CookieJar, SameSite, Status},
    post,
    request::{self, FromRequest},
    response::{content::RawHtml, Redirect},
    routes, Build, Request, Rocket, State,
};
use saml_rs::{
    Attribute, Attributes, AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId,
    ForceAuthn, IdentityProvider, IdpDescriptor, IdpValidationPolicy, MetadataTrustPolicy, NameId,
    PrivateKeyPem, SpDescriptor, SsoAssertion, SsoEndpoint, SsoOutcome, SsoResponseBinding,
    StartSso,
};
use saml_rs_rocket::{
    Delivery, Idp, IdpLogin, IdpRequest, LocalLogout, LoginOptions, LogoutHooks, LogoutReply, Sp,
    UnsolicitedLogin, VerifiedLogin,
};
use std::{
    io::{self, Read},
    time::SystemTime,
};

#[path = "../../saml-rs-web/examples_support/sessions.rs"]
mod sessions;
use sessions::Sessions;
type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;
const ALICE: &str = "alice@example.com";

#[rocket::main]
pub(crate) async fn main() -> ResultOf<()> {
    #[cfg(not(feature = "redis"))]
    if std::env::var_os("SAML_REDIS_URL").is_some() {
        return Err("SAML_REDIS_URL requires the redis feature".into());
    }
    let offset = std::env::var("SAML_CONTRACT_OFFSET").map_or(Ok(0), |s| s.parse::<u16>())?;
    if offset > 50554 {
        return Err("invalid port offset".into());
    }
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let app = match std::env::args().nth(1).as_deref() {
        Some("sp") => service_provider(&xml, offset, LoginOptions::default())?,
        Some("sp-extended") => service_provider(
            &xml,
            offset,
            LoginOptions::default()
                .allow_simple_sign()
                .allow_unsolicited_login(),
        )?,
        Some("idp") => identity_provider(&xml, offset)?,
        _ => return Err("choose sp, sp-extended or idp and pipe in trusted peer metadata".into()),
    };
    app.launch().await?;
    Ok(())
}

fn host(port: u16) -> Rocket<Build> {
    let mut config = rocket::Config::debug_default();
    if std::env::var_os("SAML_HTTP_BENCH").is_some() {
        config.workers = 3;
        config.log_level = rocket::config::LogLevel::Off;
    }
    rocket::custom(rocket::Config {
        port,
        address: std::net::Ipv4Addr::LOCALHOST.into(),
        ..config
    })
}

fn sp_credentials() -> Credentials {
    Credentials::signing(
        CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
        PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
    )
}

#[cfg(feature = "redis")]
fn redis_store(namespace: &str) -> ResultOf<Option<saml_rs_rocket::RedisStore>> {
    match std::env::var("SAML_REDIS_URL") {
        Ok(url) => Ok(Some(saml_rs_rocket::RedisStore::new(
            &url, namespace, 10_000,
        )?)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("invalid SAML_REDIS_URL".into()),
    }
}

fn service_provider(xml: &str, offset: u16, options: LoginOptions) -> ResultOf<Rocket<Build>> {
    let sp = sp_state(xml, offset, options)?.on_event(|event| {
        eprintln!("SAML {:?} {:?}", event.stage, event.outcome);
    });
    #[cfg(feature = "redis")]
    let sp = match redis_store(&format!("rocket-sp-{offset}"))? {
        Some(store) => sp.with_stores(store.clone(), store),
        None => sp,
    };
    Ok(sp_host(sp, 14980 + offset))
}

fn sp_state(xml: &str, offset: u16, options: LoginOptions) -> ResultOf<Sp> {
    let port = 14980 + offset;
    let issuer = EntityId::try_new(format!("http://127.0.0.1:{}/metadata", 14981 + offset))?;
    let idp = IdpDescriptor::from_metadata_xml(issuer, xml, MetadataTrustPolicy::Unverified)?;
    let sp = Sp::with_login_options(
        &format!("http://localhost:{port}/saml"),
        idp,
        sp_credentials(),
        options,
    )?;
    Ok(sp)
}

fn sp_host(sp: Sp, port: u16) -> Rocket<Build> {
    let sessions = Sessions::default();
    let sp = sp.with_logout_hooks(LogoutHooks::new(sessions.clone()));
    let routes = sp.routes_with_logout();
    host(port)
        .manage(sessions)
        .manage(sp)
        .mount("/saml", routes)
        .mount(
            "/saml",
            routes![acs, logout, start_post, start_simple, simple, unsolicited],
        )
        .mount("/", routes![home, account, local, count])
}

#[get("/")]
fn home() -> RawHtml<&'static str> {
    RawHtml(
        r#"<a href="/saml/login?return_to=/account">Sign in</a> <a href="/account">Account</a>"#,
    )
}

#[get("/login/post")]
async fn start_post(sp: &State<Sp>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    sp.login_async(
        jar,
        "/account",
        StartSso::post().force_authn(ForceAuthn::Required),
    )
    .await
}

#[get("/login/simple-sign")]
async fn start_simple(sp: &State<Sp>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    sp.login_async(
        jar,
        "/account",
        StartSso::simple_sign().response_binding(SsoResponseBinding::SimpleSign),
    )
    .await
}

#[post("/simple-sign", data = "<login>")]
fn simple(
    login: VerifiedLogin,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
) -> Result<Redirect, Status> {
    acs(login, sessions, jar)
}

#[post("/unsolicited", data = "<login>")]
async fn unsolicited(
    login: UnsolicitedLogin,
    sp: &State<Sp>,
    jar: &CookieJar<'_>,
) -> Result<Delivery, Status> {
    if login.session().name_id_value() != Some(ALICE) {
        return Err(Status::Unauthorized);
    }
    sp.login_async(jar, "/account", StartSso::redirect()).await
}

#[post("/acs", data = "<login>")]
fn acs(
    login: VerifiedLogin,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
) -> Result<Redirect, Status> {
    if login.session().name_id_value() != Some(ALICE) {
        return Err(Status::Unauthorized);
    }

    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| Status::InternalServerError)?;
    let id = format!("{:032x}", u128::from_be_bytes(bytes));
    sessions
        .insert(id.clone(), login.session())
        .map_err(|error| match error {
            saml_rs_rocket::StoreError::Conflict => Status::Forbidden,
            _ => Status::ServiceUnavailable,
        })?;
    jar.add(
        Cookie::build(("account", id))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax),
    );
    Ok(login.redirect())
}

struct Account(String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Account {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        let Some(sessions) = req.rocket().state::<Sessions>() else {
            return request::Outcome::Error((Status::InternalServerError, ()));
        };
        let Some(cookie) = req.cookies().get("account") else {
            return request::Outcome::Error((Status::Unauthorized, ()));
        };
        match sessions.contains_key(cookie.value()) {
            Ok(true) => request::Outcome::Success(Self(cookie.value().into())),
            Ok(false) => request::Outcome::Error((Status::Unauthorized, ())),
            Err(_) => request::Outcome::Error((Status::ServiceUnavailable, ())),
        }
    }
}

#[get("/account")]
fn account(_account: Account) -> RawHtml<&'static str> {
    RawHtml(
        r#"alice@example.com<form method="post" action="/saml/logout"><button>Sign out</button></form>"#,
    )
}

#[get("/sessions")]
fn count(sessions: &State<Sessions>) -> Result<String, Status> {
    sessions
        .len()
        .map(|len| len.to_string())
        .map_err(|_| Status::ServiceUnavailable)
}

#[post("/local")]
fn local(
    account: Account,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
) -> Result<Redirect, Status> {
    sessions
        .remove(&account.0)
        .map_err(|_| Status::ServiceUnavailable)?
        .ok_or(Status::Unauthorized)?;
    jar.remove("account");
    Ok(Redirect::to("/"))
}

#[post("/logout")]
async fn logout(
    start: LocalLogout<'_>,
    account: Account,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
) -> LogoutReply {
    start
        .revoke(|| {
            let subject = sessions.remove(&account.0)?;
            jar.remove("account");
            Ok(subject)
        })
        .await
}

fn identity_provider(xml: &str, offset: u16) -> ResultOf<Rocket<Build>> {
    let base = format!("https://127.0.0.1:{}", 13101 + offset);
    let issuer = EntityId::try_new(format!("https://127.0.0.1:{}/metadata", 13100 + offset))?;
    let idp = idp_state(xml, &base, issuer)?;
    #[cfg(feature = "redis")]
    let idp = match redis_store(&format!("rocket-idp-{offset}"))? {
        Some(store) => idp.with_replay_cache(store),
        None => idp,
    };
    Ok(host(3101 + offset)
        .manage(idp)
        .mount("/", Idp::routes())
        .mount("/", routes![redirect, post_request, simple_request]))
}

fn idp_state(xml: &str, base: &str, issuer: EntityId) -> ResultOf<Idp> {
    let sp = SpDescriptor::from_metadata_xml(issuer, xml, MetadataTrustPolicy::Unverified)?;
    Ok(Idp::new(idp_config(base)?, sp)?.allow_simple_sign_responses())
}

fn idp_config(base: &str) -> ResultOf<saml_rs::IdpConfig> {
    let mut policy = IdpValidationPolicy::default();
    policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let config = IdentityProvider::builder(format!("{base}/metadata"))
        .sso_redirect(format!("{base}/sso"))
        .sso_post(format!("{base}/post"))
        .sso_endpoint(SsoEndpoint::simple_sign(format!("{base}/simple-sign"))?)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .validation(policy)
        .build_config()?;
    Ok(config)
}

#[get("/sso")]
fn redirect(request: IdpRequest<'_>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    request.decide(|login| decide(login, jar))
}

#[post("/post", data = "<request>")]
fn post_request(request: IdpRequest<'_>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    request.decide(|login| decide(login, jar))
}

#[post("/simple-sign", data = "<request>")]
fn simple_request(request: IdpRequest<'_>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    request.decide(|login| decide(login, jar))
}

fn decide(login: IdpLogin<'_>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    if jar.get("decision").map(Cookie::value) != Some("allow") {
        return login.respond(SsoOutcome::request_denied());
    }
    login.respond(SsoOutcome::Success(
        SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now())
            .attributes(Attributes::new([Attribute::text("mail", [ALICE])])),
    ))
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
#[path = "rocket_contract/tests.rs"]
mod tests;
