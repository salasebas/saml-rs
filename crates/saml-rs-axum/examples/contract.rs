//! Loopback hosts for the adapter browser tests. All identities and keys are public.

use std::{
    collections::HashMap,
    io::{self, Read},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use saml_rs::{
    Attribute, Attributes, CertificatePem, Credentials, EntityId, IdentityProvider, IdpDescriptor,
    IdpValidationPolicy, InMemoryReplayCache, LogoutBinding, LogoutSubject, MetadataTrustPolicy,
    NameId, PrivateKeyPem, SpDescriptor, SsoAssertion, Status,
};
use saml_rs_axum::{Error, Idp, IdpLogin, LocalLogout, Saml, VerifiedLogin, VerifiedLogout};
use tower_sessions::cookie::Cookie;

type Sessions = Arc<Mutex<HashMap<String, LogoutSubject>>>;
type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;
const ALICE: &str = "alice@example.com";

#[tokio::main]
pub(crate) async fn main() -> ResultOf<()> {
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let (port, app) = match std::env::args().nth(1).as_deref() {
        Some("sp") => (
            14980,
            service_provider(&xml, std::env::var_os("SAML_REDIS_URL"))?,
        ),
        Some("idp") => (3101, identity_provider(&xml)?),
        _ => return Err("choose sp or idp and pipe in trusted peer metadata".into()),
    };
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn service_provider(xml: &str, redis_url: Option<std::ffi::OsString>) -> ResultOf<Router> {
    let issuer = EntityId::try_new("http://127.0.0.1:14981/metadata")?;
    let idp =
        IdpDescriptor::from_metadata_xml(issuer.clone(), xml, MetadataTrustPolicy::Unverified)?;
    let saml = Saml::builder("http://localhost:14980/saml", idp)
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
            PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
        ))
        .allow_loopback_http()
        .slo(LogoutBinding::Redirect)
        .on_logout_complete(|_| "Signed out".into_response())
        .on_error(|error| match error {
            Error::Saml(source)
                if source.status() == Some(&Status::responder().with_request_denied()) =>
            {
                StatusCode::FORBIDDEN.into_response()
            }
            _ => error.status().into_response(),
        });
    let saml = match redis_url {
        None => saml.in_memory()?,
        #[cfg(not(feature = "redis"))]
        Some(_) => return Err("SAML_REDIS_URL requires the redis feature".into()),
        #[cfg(feature = "redis")]
        Some(url) => {
            let url = url.to_str().ok_or("invalid SAML_REDIS_URL")?;
            let store = saml_rs_axum::RedisStore::new(url, "axum-sp", 4096)
                .map_err(|_| "invalid SAML_REDIS_URL")?;
            saml.stores(store.clone(), store)?
        }
    };
    Ok(saml
        .routes(sign_in)
        .merge(saml.logout_routes(
            |state, headers| async move {
                Ok(clear(LocalLogout::federated(revoke(state, headers).await?)))
            },
            move |State(sessions): State<Sessions>, logout: VerifiedLogout| async move {
                sessions
                    .lock()
                    .map_err(|_| Error::Unavailable)?
                    .retain(|_, subject| !logout.request().matches_sp_session(&issuer, subject));
                Ok(())
            },
        )?)
        .route(
            "/local",
            saml.logout(|state, headers| async move {
                revoke(state, headers).await?;
                Ok(clear(LocalLogout::local()))
            })?,
        )
        .route("/account", get(account))
        .route(
            "/sessions",
            get(|State(sessions): State<Sessions>| async move {
                Ok::<_, Error>(
                    sessions
                        .lock()
                        .map_err(|_| Error::Unavailable)?
                        .len()
                        .to_string(),
                )
            }),
        )
        .with_state(Sessions::default()))
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(Cookie::split_parse)
        .flatten()
        .find(|c| c.name() == name)
        .map(|c| c.value().to_owned())
}

async fn sign_in(
    State(sessions): State<Sessions>,
    login: VerifiedLogin,
) -> Result<Response, StatusCode> {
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
    let value = format!("account={id}; Path=/; HttpOnly; SameSite=Lax");
    sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .insert(id, subject);
    Ok(([(header::SET_COOKIE, value)], login.redirect()).into_response())
}

async fn account(
    State(sessions): State<Sessions>,
    headers: HeaderMap,
) -> Result<Html<&'static str>, StatusCode> {
    let id = cookie(&headers, "account").unwrap_or_default();
    if !sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .contains_key(&id)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Html(
        r#"alice@example.com<form method="post" action="/saml/logout"><button>Sign out</button></form>"#,
    ))
}

fn clear(logout: LocalLogout) -> LocalLogout {
    logout.clear_cookie(HeaderValue::from_static("account=; Path=/; Max-Age=0"))
}

async fn revoke(
    State(sessions): State<Sessions>,
    headers: HeaderMap,
) -> Result<LogoutSubject, Error> {
    let id = cookie(&headers, "account").ok_or(Error::Forbidden)?;
    let subject = sessions
        .lock()
        .map_err(|_| Error::Unavailable)?
        .remove(&id)
        .ok_or(Error::Forbidden)?;
    Ok(subject)
}

fn identity_provider(xml: &str) -> ResultOf<Router> {
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new("https://127.0.0.1:13100/metadata")?,
        xml,
        MetadataTrustPolicy::Unverified,
    )?;
    let config = IdentityProvider::builder("https://127.0.0.1:13101/metadata")
        .sso_redirect("https://127.0.0.1:13101/sso")
        .credentials(Credentials::signing(
            CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
            PrivateKeyPem::new(include_str!(
                "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
            )),
        ))
        .validation(IdpValidationPolicy::default().require_signed_authn_requests())
        .build_config()?;
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(64)));
    let idp = Idp::new("https://127.0.0.1:13101", config, sp, replay)?;
    Ok(idp.routes(decide))
}

async fn decide(headers: HeaderMap, login: IdpLogin) -> Result<Response, Error> {
    if cookie(&headers, "decision").as_deref() != Some("allow") {
        return login.deny(Status::responder().with_request_denied()).await;
    }
    login
        .accept(
            SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now())
                .attributes(Attributes::new([Attribute::text("mail", [ALICE])])),
        )
        .await
}

#[test]
fn sp_startup_uses_memory_only_when_redis_is_unset() -> ResultOf<()> {
    use saml_rs::{
        constants::Binding,
        metadata::{generate_idp_metadata, Endpoint, IdpMetadataInput},
    };

    let mut idp = IdpMetadataInput::default();
    idp.entity_id = "http://127.0.0.1:14981/metadata".to_owned();
    idp.signing_certs = vec![saml_rs_test::IDP_CERTIFICATE.to_owned()];
    idp.single_sign_on_services = vec![Endpoint::new(
        Binding::Redirect,
        "http://127.0.0.1:14981/sso",
    )];
    idp.single_logout_services = vec![Endpoint::new(
        Binding::Redirect,
        "http://127.0.0.1:14981/slo",
    )];
    let xml = generate_idp_metadata(&idp)?;
    let _ = service_provider(&xml, None)?;

    #[cfg(feature = "redis")]
    let _ = service_provider(&xml, Some("redis://127.0.0.1/".into()))?;

    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    for value in [
        #[cfg(not(feature = "redis"))]
        "redis://127.0.0.1/".into(),
        "".into(),
        "invalid://private".into(),
        #[cfg(unix)]
        std::ffi::OsStr::from_bytes(b"private\xff").to_owned(),
    ] {
        let error = service_provider(&xml, Some(value))
            .err()
            .ok_or("SP accepted invalid Redis configuration")?;
        let expected = if cfg!(feature = "redis") {
            "invalid SAML_REDIS_URL"
        } else {
            "SAML_REDIS_URL requires the redis feature"
        };
        assert_eq!(error.to_string(), expected);
    }
    Ok(())
}
