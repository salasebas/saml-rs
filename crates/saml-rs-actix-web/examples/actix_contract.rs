//! Loopback browser contract. All credentials and account decisions are public test data.
use actix_web::{
    error::{ErrorForbidden, ErrorServiceUnavailable},
    http::header,
    middleware::DefaultHeaders,
    web, App, HttpRequest, HttpResponse, HttpServer, Result,
};
use saml_rs::{
    Attribute, Attributes, AuthnRequestValidationPolicy, CertificatePem, Credentials, EntityId,
    ForceAuthn, IdentityProvider, IdpDescriptor, IdpValidationPolicy, LogoutSubject,
    MetadataTrustPolicy, NameId, PrivateKeyPem, SpDescriptor, SsoAssertion, SsoEndpoint,
    SsoOutcome, SsoResponseBinding, StartSso, Status, SubordinateStatusCode,
};
use saml_rs_actix_web::{Idp, LoginOptions, LogoutHooks, Sp, VerifiedLogin};
use std::{
    io::{self, Read},
    time::SystemTime,
};

const ALICE: &str = "alice@example.com";
#[path = "../../saml-rs-web/examples_support/sessions.rs"]
mod sessions;
type Sessions = web::Data<sessions::Sessions>;

#[cfg(feature = "redis")]
fn redis_store(
    namespace: &str,
) -> Result<Option<saml_rs_actix_web::RedisStore>, Box<dyn std::error::Error>> {
    match std::env::var("SAML_REDIS_URL") {
        Ok(url) => Ok(Some(saml_rs_actix_web::RedisStore::new(
            &url, namespace, 4096,
        )?)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("invalid SAML_REDIS_URL".into()),
    }
}

#[actix_web::main]
pub(crate) async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
    let extra = std::env::var_os("SAML_EXTRA_BINDINGS").is_some();
    match std::env::args().nth(1).as_deref() {
        Some("sp") => {
            let base = format!("http://localhost:{}/saml", 14980 + offset);
            let issuer =
                EntityId::try_new(format!("http://127.0.0.1:{}/metadata", 14981 + offset))?;
            let idp =
                IdpDescriptor::from_metadata_xml(issuer, &xml, MetadataTrustPolicy::Unverified)?;
            let credentials = Credentials::signing(
                CertificatePem::new(include_str!("../../../examples/axum-sp/keys/sp-cert.pem")),
                PrivateKeyPem::new(include_str!("../../../examples/axum-sp/keys/sp-key.pem")),
            );
            let mut options = LoginOptions::default();
            if extra {
                options = options.allow_simple_sign().allow_unsolicited_login();
            }
            let sp = Sp::with_login_options(base.parse()?, idp, credentials, options)?
                .on_event(|event| eprintln!("SAML {:?} {:?}", event.stage, event.outcome));
            #[cfg(feature = "redis")]
            let sp = match redis_store(&format!("actix-sp-{offset}"))? {
                Some(store) => sp.with_stores(store.clone(), store),
                None => sp,
            };
            let sessions = sessions::Sessions::default();
            let sp = web::Data::new(sp.with_logout_hooks(LogoutHooks::new(sessions.clone())));
            let sessions = Sessions::new(sessions);
            HttpServer::new(move || {
                App::new()
                    .wrap(
                        DefaultHeaders::new()
                            .add(("x-worker", format!("{:?}", std::thread::current().id()))),
                    )
                    .app_data(sessions.clone())
                    .app_data(sp.clone())
                    .route("/account", web::get().to(account))
                    .route("/sessions", web::get().to(count))
                    .route("/local", web::post().to(local))
                    .service(
                        web::scope("/saml")
                            .route("/metadata", web::get().to(Sp::metadata))
                            .route("/login", web::get().to(Sp::login))
                            .route("/acs", web::post().to(acs))
                            .configure(|routes| {
                                if extra {
                                    routes
                                        .route("/post", web::get().to(post_login))
                                        .route("/simple", web::get().to(simple_login))
                                        .route("/simple-sign", web::post().to(simple_acs))
                                        .route("/unsolicited", web::post().to(unsolicited));
                                }
                            })
                            .route("/logout", web::post().to(logout))
                            .route("/slo", web::get().to(Sp::slo)),
                    )
            })
            .workers(3)
            .bind(("127.0.0.1", 14980 + offset))?
            .run()
            .await?;
        }
        Some("idp") => {
            let base = format!("https://127.0.0.1:{}", 13101 + offset);
            let sp = SpDescriptor::from_metadata_xml(
                EntityId::try_new(format!("https://127.0.0.1:{}/metadata", 13100 + offset))?,
                &xml,
                MetadataTrustPolicy::Unverified,
            )?;
            let mut policy = IdpValidationPolicy::default();
            policy.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
            let idp = IdentityProvider::builder(format!("{base}/metadata"))
                .sso_redirect(format!("{base}/sso"))
                .credentials(Credentials::signing(
                    CertificatePem::new(include_str!("../../../tests/fixtures/key/idp/cert.cer")),
                    PrivateKeyPem::new(include_str!(
                        "../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
                    )),
                ))
                .validation(policy);
            let idp = if extra {
                idp.sso_post(format!("{base}/post"))
                    .sso_endpoint(SsoEndpoint::simple_sign(format!("{base}/simple"))?)
            } else {
                idp
            };
            let state = Idp::with_mount(base.parse()?, idp.build_config()?, sp)?;
            #[cfg(feature = "redis")]
            let state = match redis_store(&format!("actix-idp-{offset}"))? {
                Some(store) => state.with_replay_cache(store),
                None => state,
            };
            let state = web::Data::new(if extra {
                state.allow_simple_sign_responses()
            } else {
                state
            });
            HttpServer::new(move || {
                App::new()
                    .app_data(state.clone())
                    .route("/metadata", web::get().to(Idp::metadata))
                    .route("/sso", web::get().to(sso))
                    .configure(|routes| {
                        if extra {
                            routes
                                .route("/post", web::post().to(sso_form))
                                .route("/simple", web::post().to(sso_form));
                        }
                    })
            })
            .workers(2)
            .bind(("127.0.0.1", 3101 + offset))?
            .run()
            .await?;
        }
        _ => return Err("choose sp or idp and pipe in trusted peer metadata".into()),
    }
    Ok(())
}

fn unavailable<T>(_: T) -> actix_web::Error {
    ErrorServiceUnavailable("Session unavailable")
}

async fn acs(
    sp: web::Data<Sp>,
    req: HttpRequest,
    fields: web::Form<Vec<(String, String)>>,
    sessions: Sessions,
) -> Result<HttpResponse> {
    Sp::acs(sp, &req, fields, async |login| sign_in(login, sessions)).await
}

async fn post_login(sp: web::Data<Sp>, req: HttpRequest) -> Result<HttpResponse> {
    Sp::login_with(sp, req, StartSso::post().force_authn(ForceAuthn::Required)).await
}

async fn simple_login(sp: web::Data<Sp>, req: HttpRequest) -> Result<HttpResponse> {
    Sp::login_with(
        sp,
        req,
        StartSso::simple_sign().response_binding(SsoResponseBinding::SimpleSign),
    )
    .await
}

async fn simple_acs(
    sp: web::Data<Sp>,
    req: HttpRequest,
    fields: web::Form<Vec<(String, String)>>,
    sessions: Sessions,
) -> Result<HttpResponse> {
    Sp::simple_sign_acs(sp, &req, fields, async |login| sign_in(login, sessions)).await
}

async fn unsolicited(
    sp: web::Data<Sp>,
    req: HttpRequest,
    fields: web::Form<Vec<(String, String)>>,
) -> Result<HttpResponse> {
    Sp::unsolicited_acs(sp, &req, fields, async |session| {
        if session.name_id_value() != Some(ALICE) {
            return Err(ErrorForbidden("Unknown account"));
        }
        Ok(HttpResponse::SeeOther()
            .insert_header((header::LOCATION, "/saml/login?return_to=/account"))
            .finish())
    })
    .await
}

fn sign_in(login: VerifiedLogin, sessions: Sessions) -> Result<HttpResponse> {
    if login.session().name_id_value() != Some(ALICE) {
        return Ok(HttpResponse::Unauthorized().finish());
    }
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(unavailable)?;
    let id = format!("{:032x}", u128::from_be_bytes(bytes));
    let cookie = format!("account={id}; Path=/; HttpOnly; SameSite=Lax");
    sessions
        .insert(id, login.session())
        .map_err(|error| match error {
            saml_rs_actix_web::StoreError::Conflict => ErrorForbidden("Login refused"),
            _ => unavailable(error),
        })?;
    Ok(login
        .redirect()
        .append_header((header::SET_COOKIE, cookie))
        .insert_header(("x-account", "linked"))
        .finish())
}

async fn count(sessions: Sessions) -> Result<String> {
    Ok(sessions.len().map_err(unavailable)?.to_string())
}

async fn account(req: HttpRequest, sessions: Sessions) -> Result<HttpResponse> {
    let Some(cookie) = req.cookie("account") else {
        return Ok(HttpResponse::Unauthorized().finish());
    };
    if !sessions.contains_key(cookie.value()).map_err(unavailable)? {
        return Ok(HttpResponse::Unauthorized().finish());
    }
    Ok(HttpResponse::Ok().content_type("text/html").body(r#"alice@example.com<form method="post" action="/saml/logout"><button>Sign out</button></form>"#))
}

fn revoke(req: &HttpRequest, sessions: &Sessions) -> Result<LogoutSubject> {
    let cookie = req
        .cookie("account")
        .ok_or_else(|| ErrorForbidden("No session"))?;
    sessions
        .remove(cookie.value())
        .map_err(unavailable)?
        .ok_or_else(|| ErrorForbidden("No session"))
}

fn clear(mut response: HttpResponse) -> HttpResponse {
    response.headers_mut().append(
        header::SET_COOKIE,
        header::HeaderValue::from_static("account=; Path=/; Max-Age=0"),
    );
    response
}

async fn local(req: HttpRequest, sessions: Sessions) -> Result<HttpResponse> {
    revoke(&req, &sessions)?;
    Ok(clear(
        HttpResponse::SeeOther()
            .insert_header((header::LOCATION, "/account"))
            .finish(),
    ))
}

async fn logout(sp: web::Data<Sp>, req: HttpRequest, sessions: Sessions) -> Result<HttpResponse> {
    Ok(clear(
        Sp::local_logout(sp, &req, async || revoke(&req, &sessions).map(Some)).await?,
    ))
}

async fn sso(idp: web::Data<Idp>, req: HttpRequest) -> Result<HttpResponse> {
    let allow = req.cookie("decision").is_some_and(|c| c.value() == "allow");
    Idp::sso(idp, req, async |_| decision(allow)).await
}

async fn sso_form(
    idp: web::Data<Idp>,
    req: HttpRequest,
    fields: web::Form<Vec<(String, String)>>,
) -> Result<HttpResponse> {
    let allow = req.cookie("decision").is_some_and(|c| c.value() == "allow");
    Idp::sso_form(idp, &req, fields, async |_| decision(allow)).await
}

fn decision(allow: bool) -> SsoOutcome {
    if allow {
        SsoOutcome::Success(
            SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now())
                .attributes(Attributes::new([Attribute::text("mail", [ALICE])])),
        )
    } else {
        SsoOutcome::Failure(
            Status::responder().with_subordinate(SubordinateStatusCode::request_denied()),
        )
    }
}
