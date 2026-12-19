//! Loopback browser contract. All credentials and account decisions are public test data.
use saml_rs::{
    Attribute, Attributes, AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId,
    IdentityProvider, IdpDescriptor, IdpValidationPolicy, LogoutSubject, MetadataTrustPolicy,
    NameId, PrivateKeyPem, SpDescriptor, SsoAssertion, SsoOutcome,
};
use saml_rs_warp::VerifiedLogin;
use saml_rs_warp::{Idp, Sp};
use std::sync::Arc;
use std::{
    collections::HashMap,
    io::{self, Read},
    sync::Mutex,
    time::SystemTime,
};
use warp::{
    http::{header, StatusCode},
    reply::Response,
    Filter, Reply,
};

const ALICE: &str = "alice@example.com";
type Sessions = Arc<Mutex<HashMap<String, LogoutSubject>>>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "redis"))]
    if std::env::var_os("SAML_REDIS_URL").is_some() {
        return Err("SAML_REDIS_URL requires the redis feature".into());
    }
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let offset = std::env::var("SAML_CONTRACT_OFFSET").map_or(Ok(0), |s| s.parse::<u16>())?;
    if offset > 50554 {
        return Err("invalid port offset".into());
    }
    match std::env::args().nth(1).as_deref() {
        Some("sp") => {
            let sp = service_provider(&xml, offset)?;
            #[cfg(feature = "redis")]
            let sp = match redis_store("sp", offset)? {
                Some(store) => sp.with_stores(store.clone(), store),
                None => sp,
            };
            warp::serve(routes(Arc::new(sp), Sessions::default()))
                .run(([127, 0, 0, 1], 14980 + offset))
                .await;
        }
        Some("idp") => {
            let base = format!("https://127.0.0.1:{}", 13101 + offset);
            let sp = SpDescriptor::from_metadata_xml(
                EntityId::try_new(format!("https://127.0.0.1:{}/metadata", 13100 + offset))?,
                &xml,
                MetadataTrustPolicy::Unverified,
            )?;
            let idp = Idp::new(identity_provider(&base)?, sp);
            #[cfg(feature = "redis")]
            let idp = match redis_store("idp", offset)? {
                Some(store) => idp.with_replay_cache(store),
                None => idp,
            };
            let state = Arc::new(idp);
            let sso = state.sso(|_, headers| async move {
                let allow = headers
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.split(';').any(|c| c.trim() == "decision=allow"));
                if allow {
                    SsoOutcome::Success(
                        SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now())
                            .attributes(Attributes::new([Attribute::text("mail", [ALICE])])),
                    )
                } else {
                    SsoOutcome::request_denied()
                }
            });
            warp::serve(state.metadata().or(sso))
                .run(([127, 0, 0, 1], 3101 + offset))
                .await;
        }
        _ => return Err("choose sp or idp and pipe in trusted peer metadata".into()),
    }
    Ok(())
}

fn identity_provider(base: &str) -> Result<IdentityProvider, saml_rs::SamlError> {
    let mut policy = IdpValidationPolicy::default();
    policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
    IdentityProvider::builder(format!("{base}/metadata"))
        .sso_redirect(format!("{base}/sso"))
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .validation(policy)
        .build()
}

fn routes(
    sp: Arc<Sp>,
    sessions: Sessions,
) -> impl Filter<Extract = (impl Reply,), Error = warp::Rejection> + Clone {
    let store = sessions.clone();
    let acs = sp.acs(move |login| {
        let store = store.clone();
        async move { sign_in(login, &store).unwrap_or_else(Reply::into_response) }
    });
    let saml = warp::path("saml").and(sp.metadata().or(sp.login()).or(acs).or(sp.slo()));
    let store = sessions.clone();
    let count = warp::path!("sessions")
        .and(warp::get())
        .map(move || match store.lock() {
            Ok(entries) => entries.len().to_string().into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        });
    let session = warp::cookie::optional::<String>("account").map(move |id| (id, sessions.clone()));
    let account = warp::path!("account")
        .and(warp::get())
        .and(session.clone())
        .map(account);
    let local = warp::path!("local")
        .and(warp::post())
        .and(session.clone())
        .map(|session| match revoke(session) {
            Ok(_) => clear(
                warp::reply::with_header(StatusCode::SEE_OTHER, header::LOCATION, "/account")
                    .into_response(),
            ),
            Err(status) => status.into_response(),
        });
    let logout = warp::path!("saml" / "logout")
        .and(warp::post())
        .and(session)
        .then(move |session| {
            let sp = sp.clone();
            async move {
                match revoke(session) {
                    Ok(subject) => clear(
                        sp.logout(subject)
                            .await
                            .unwrap_or_else(Reply::into_response),
                    ),
                    Err(status) => status.into_response(),
                }
            }
        });
    saml.or(count).or(account).or(local).or(logout)
}

fn sign_in(login: VerifiedLogin, sessions: &Sessions) -> Result<Response, StatusCode> {
    if login.session().name_id_value() != Some(ALICE) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let subject = login
        .session()
        .logout_subject()
        .ok_or(StatusCode::FORBIDDEN)?;
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let id = format!("{:032x}", u128::from_be_bytes(bytes));
    let cookie = format!("account={id}; Path=/; HttpOnly; SameSite=Lax");
    sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .insert(id, subject);
    Ok(warp::reply::with_header(login.redirect(), header::SET_COOKIE, cookie).into_response())
}

fn account((id, sessions): (Option<String>, Sessions)) -> Response {
    let Ok(entries) = sessions.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if !id.is_some_and(|id| entries.contains_key(&id)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    warp::reply::html(r#"alice@example.com<form method="post" action="/saml/logout"><button>Sign out</button></form>"#).into_response()
}

fn revoke((id, sessions): (Option<String>, Sessions)) -> Result<LogoutSubject, StatusCode> {
    let mut entries = sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    id.and_then(|id| entries.remove(&id))
        .ok_or(StatusCode::FORBIDDEN)
}

fn clear(mut response: Response) -> Response {
    response.headers_mut().append(
        header::SET_COOKIE,
        header::HeaderValue::from_static("account=; Path=/; Max-Age=0"),
    );
    response
}

fn service_provider(xml: &str, offset: u16) -> Result<Sp, Box<dyn std::error::Error>> {
    let base = format!("http://localhost:{}/saml", 14980 + offset);
    let issuer = EntityId::try_new(format!("http://127.0.0.1:{}/metadata", 14981 + offset))?;
    let idp = IdpDescriptor::from_metadata_xml(issuer, xml, MetadataTrustPolicy::Unverified)?;
    Ok(Sp::new(base.parse()?, idp, sp_credentials())?)
}

fn sp_credentials() -> Credentials {
    Credentials::signing(
        CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
        PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
    )
}

#[cfg(feature = "redis")]
fn redis_store(
    role: &str,
    offset: u16,
) -> Result<Option<saml_rs_warp::RedisStore>, Box<dyn std::error::Error>> {
    let Some(url) = std::env::var_os("SAML_REDIS_URL") else {
        return Ok(None);
    };
    let namespace = format!("warp-contract-{role}-{offset}");
    Ok(Some(saml_rs_warp::RedisStore::new(
        url.to_str().ok_or("invalid SAML_REDIS_URL")?,
        &namespace,
        4096,
    )?))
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
#[path = "warp_contract/tests.rs"]
mod tests;
