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
    IdentityProvider, IdpDescriptor, IdpValidationPolicy, LogoutSubject, MetadataTrustPolicy,
    NameId, PrivateKeyPem, SpDescriptor, SsoAssertion, SsoOutcome,
};
use saml_rs_rocket::{Delivery, Idp, IdpLogin, Sp, VerifiedLogin};
use std::{
    collections::HashMap,
    io::{self, Read},
    sync::Mutex,
    time::SystemTime,
};

type Sessions = Mutex<HashMap<String, LogoutSubject>>;
type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;
const ALICE: &str = "alice@example.com";

#[rocket::main]
async fn main() -> ResultOf<()> {
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let app = match std::env::args().nth(1).as_deref() {
        Some("sp") => service_provider(&xml)?,
        Some("idp") => identity_provider(&xml)?,
        _ => return Err("choose sp or idp and pipe in trusted peer metadata".into()),
    };
    app.launch().await?;
    Ok(())
}

fn host(port: u16) -> Rocket<Build> {
    rocket::custom(rocket::Config {
        port,
        address: std::net::Ipv4Addr::LOCALHOST.into(),
        ..rocket::Config::debug_default()
    })
}

fn service_provider(xml: &str) -> ResultOf<Rocket<Build>> {
    let issuer = EntityId::try_new("http://127.0.0.1:14981/metadata")?;
    let idp = IdpDescriptor::from_metadata_xml(issuer, xml, MetadataTrustPolicy::Unverified)?;
    let sp = Sp::new(
        "http://localhost:14980/saml",
        idp,
        Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ),
    )?;
    Ok(host(14980)
        .manage(Sessions::default())
        .manage(sp)
        .mount("/saml", Sp::routes())
        .mount("/saml", routes![acs, logout])
        .mount("/", routes![home, account, local, count]))
}

#[get("/")]
fn home() -> RawHtml<&'static str> {
    RawHtml(
        r#"<a href="/saml/login?return_to=/account">Sign in</a> <a href="/account">Account</a>"#,
    )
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
    let subject = login.session().logout_subject().ok_or(Status::Forbidden)?;
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| Status::InternalServerError)?;
    let id = format!("{:032x}", u128::from_be_bytes(bytes));
    sessions
        .lock()
        .map_err(|_| Status::InternalServerError)?
        .insert(id.clone(), subject);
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
        let Ok(store) = sessions.lock() else {
            return request::Outcome::Error((Status::InternalServerError, ()));
        };
        match req.cookies().get("account") {
            Some(c) if store.contains_key(c.value()) => {
                request::Outcome::Success(Self(c.value().into()))
            }
            _ => request::Outcome::Error((Status::Unauthorized, ())),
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
    Ok(sessions
        .lock()
        .map_err(|_| Status::InternalServerError)?
        .len()
        .to_string())
}

fn revoke(
    account: Account,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
) -> Result<LogoutSubject, Status> {
    let subject = sessions
        .lock()
        .map_err(|_| Status::InternalServerError)?
        .remove(&account.0)
        .ok_or(Status::Unauthorized)?;
    jar.remove("account");
    Ok(subject)
}

#[post("/local")]
fn local(
    account: Account,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
) -> Result<Redirect, Status> {
    revoke(account, sessions, jar)?;
    Ok(Redirect::to("/"))
}

#[post("/logout")]
fn logout(
    account: Account,
    sessions: &State<Sessions>,
    jar: &CookieJar<'_>,
    sp: &State<Sp>,
) -> Result<Delivery, Status> {
    sp.logout(jar, &revoke(account, sessions, jar)?)
}

fn identity_provider(xml: &str) -> ResultOf<Rocket<Build>> {
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://127.0.0.1:13100/metadata")?,
        xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let mut policy = IdpValidationPolicy::default();
    policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    let config = IdentityProvider::builder("https://127.0.0.1:13101/metadata")
        .sso_redirect("https://127.0.0.1:13101/sso")
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .validation(policy)
        .build_config()?;
    Ok(host(3101)
        .manage(Idp::new(config, sp)?)
        .mount("/", Idp::routes())
        .mount("/", routes![decide]))
}

#[get("/sso")]
fn decide(login: IdpLogin<'_>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    if jar.get("decision").map(Cookie::value) != Some("allow") {
        return login.respond(SsoOutcome::request_denied());
    }
    login.respond(SsoOutcome::Success(
        SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now())
            .attributes(Attributes::new([Attribute::text("mail", [ALICE])])),
    ))
}

#[cfg(test)]
#[path = "rocket_contract/tests.rs"]
mod tests;
