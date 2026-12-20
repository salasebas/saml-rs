#[path = "context.rs"]
mod context;
#[path = "limits.rs"]
mod limits;
#[path = "logout.rs"]
mod logout_tests;
#[path = "test_idp.rs"]
mod test_idp;
use super::*;
use rocket::{
    data::{Limits, ToByteUnit},
    http::ContentType,
    local::asynchronous::Client,
};
use saml_rs::{
    constants::Binding,
    metadata::{self, Endpoint, IdpMetadataInput},
    FormField, InMemoryReplayCache, RelayState, ServiceProvider,
};
use saml_rs_rocket::{Event, MemoryStore, Outcome, Stage};
use saml_rs_test::{TestIdp, IDP_CERTIFICATE};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use url::{form_urlencoded, Url};

const ISSUER: &str = "http://127.0.0.1:14981/metadata";
const SSO: &str = "http://127.0.0.1:14981/sso";
const SP_ID: &str = "http://localhost:14980/saml/metadata";

#[post("/acs", rank = 20)]
fn fallback() -> &'static str {
    "granted"
}

fn observed(sp: Sp) -> (Sp, Receiver<(Stage, Outcome)>) {
    let (send, events) = mpsc::channel();
    (
        sp.on_event(move |event: Event| {
            let _ = send.send((event.stage, event.outcome));
        }),
        events,
    )
}

fn sp() -> ResultOf<Sp> {
    let mut trusted = IdpMetadataInput::default();
    trusted.entity_id = ISSUER.to_owned();
    trusted.signing_certs = vec![IDP_CERTIFICATE.to_owned()];
    trusted.single_sign_on_services = vec![Endpoint::new(Binding::Redirect, SSO)];
    trusted.want_authn_requests_signed = true;
    sp_state(
        &metadata::generate_idp_metadata(&trusted)?,
        0,
        LoginOptions::default(),
    )
}

async fn sp_metadata(client: &Client) -> ResultOf<String> {
    client
        .get("/saml/metadata")
        .dispatch()
        .await
        .into_string()
        .await
        .ok_or_else(|| "missing metadata".into())
}

async fn signed_response(client: &Client, location: &str) -> ResultOf<String> {
    let mut idp = TestIdp::new(
        ISSUER,
        SSO,
        EntityId::try_new(SP_ID)?,
        &sp_metadata(client).await?,
    )?;
    let form = idp.respond_to_redirect(
        location,
        SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now()),
    )?;
    Ok(body(form.fields()))
}

#[rocket::async_test]
async fn only_a_complete_verified_callback_reaches_the_host() -> ResultOf<()> {
    let (state, events) = observed(sp()?);
    let app = sp_host(state, 14980)
        .mount("/saml", routes![fallback])
        .configure(rocket::Config {
            limits: Limits::default().limit("saml", 16.kibibytes()),
            ..rocket::Config::debug_default()
        });
    let client = Client::tracked(app).await?;
    let invalid = client
        .get("/saml/login?return_to=%2Faccount%7Cx")
        .dispatch()
        .await;
    assert_eq!(invalid.status(), Status::BadRequest);
    assert!(invalid.cookies().iter().next().is_none());
    let start = client.get("/saml/login").dispatch().await;
    let location = start.headers().get_one("Location").ok_or("no redirect")?;
    let correlation = start.cookies().iter().next().ok_or("missing cookie")?;
    assert!(correlation.name().starts_with("__Host-saml_"));
    assert_eq!(correlation.path(), Some("/"));
    assert_eq!(correlation.secure(), Some(true));
    assert_eq!(correlation.http_only(), Some(true));
    assert_eq!(correlation.same_site(), Some(SameSite::None));
    let mut body = signed_response(&client, location).await?;
    let other = "0".repeat(64);
    let relay = correlation
        .name()
        .strip_prefix("__Host-saml_")
        .ok_or("missing relay")?;
    let mismatch = client
        .post("/saml/acs")
        .header(ContentType::Form)
        .cookie(rocket::http::Cookie::new(
            format!("__Host-saml_{other}"),
            correlation.value().to_owned(),
        ))
        .body(body.replace(relay, &other))
        .dispatch()
        .await;
    assert_eq!(mismatch.status(), Status::Forbidden);
    assert!(body.len() < 16384);
    body.extend(std::iter::repeat_n('&', 16384 - body.len()));
    for (content, data, expected) in [
        (
            ContentType::Plain,
            body.clone(),
            Status::UnsupportedMediaType,
        ),
        (
            ContentType::Form,
            "SAMLResponse=bad".into(),
            Status::BadRequest,
        ),
        (
            ContentType::Form,
            format!("{body}x"),
            Status::PayloadTooLarge,
        ),
    ] {
        let response = client
            .post("/saml/acs")
            .header(content)
            .body(data)
            .dispatch()
            .await;
        assert_eq!(response.status(), expected);
        assert_eq!(
            client.get("/account").dispatch().await.status(),
            Status::Unauthorized
        );
        assert_eq!(
            client
                .get("/sessions")
                .dispatch()
                .await
                .into_string()
                .await
                .as_deref(),
            Some("0")
        );
    }
    let response = client
        .post("/saml/acs")
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::SeeOther);
    let cleared = response
        .cookies()
        .get(correlation.name())
        .ok_or("missing removal")?;
    assert_eq!(cleared.max_age(), Some(rocket::time::Duration::ZERO));
    assert_eq!(cleared.secure(), Some(true));
    assert_eq!(cleared.path(), Some("/"));
    assert!(response.cookies().get("account").is_some());
    assert_eq!(client.get("/account").dispatch().await.status(), Status::Ok);
    let local = client.post("/local").dispatch().await;
    assert_eq!(local.status(), Status::SeeOther);
    for redirect in [response, local] {
        let target = redirect
            .headers()
            .get_one("Location")
            .ok_or("missing redirect")?;
        let url = Url::parse("http://localhost:14980")?.join(target)?;
        assert_eq!(url.as_str(), "http://localhost:14980/");
        assert_eq!(client.get(url.path()).dispatch().await.status(), Status::Ok);
    }
    assert_eq!(
        client.get("/account").dispatch().await.status(),
        Status::Unauthorized
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Failed),
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::CorrelationFailed),
            (Stage::Acs, Outcome::Failed),
            (Stage::Acs, Outcome::CorrelationFailed),
            (Stage::Acs, Outcome::Failed),
            (Stage::Acs, Outcome::Verified),
        ]
    );
    Ok(())
}

#[test]
fn local_login_can_complete_outside_tokio() -> ResultOf<()> {
    use rocket::futures::FutureExt;

    let (sp, events) = observed(sp()?);
    let client = rocket::local::blocking::Client::untracked(sp_host(sp.clone(), 14980))?;
    let request = client.get("/");
    let login = sp.login_async(request.inner().cookies(), "/", StartSso::redirect());
    assert!(login.now_or_never().ok_or("login stalled")?.is_ok());
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [(Stage::Login, Outcome::Started)]
    );
    Ok(())
}

async fn competing_callbacks(replica: impl Fn() -> ResultOf<Sp>) -> ResultOf<()> {
    let (origin, starts) = observed(replica()?);
    let (left, refusals) = observed(replica()?);
    let origin = Client::untracked(sp_host(origin, 14980)).await?;
    let left = Client::untracked(sp_host(left, 14980)).await?;
    let right = Client::untracked(sp_host(replica()?, 14980)).await?;
    let start = origin
        .get("/saml/login?return_to=/account")
        .dispatch()
        .await;
    let location = start.headers().get_one("Location").ok_or("no redirect")?;
    let correlation = start.cookies().iter().next().ok_or("missing cookie")?;
    let body = signed_response(&origin, location).await?;

    let full = left.get("/saml/login").dispatch().await;
    assert_eq!(full.status(), Status::ServiceUnavailable);
    assert!(full.cookies().iter().next().is_none());
    assert!(full.headers().get_one("Location").is_none());
    assert_eq!(
        starts.try_iter().collect::<Vec<_>>(),
        [(Stage::Login, Outcome::Started)]
    );
    assert_eq!(
        refusals.try_iter().collect::<Vec<_>>(),
        [(Stage::Login, Outcome::StorageFailed)]
    );

    let [a, b] = [&left, &right].map(|client| {
        client
            .post("/saml/acs")
            .cookie(correlation.clone())
            .header(ContentType::Form)
            .body(body.clone())
            .dispatch()
    });
    let (a, b) = rocket::tokio::join!(a, b);
    let (winner, loser) = if a.status() == Status::SeeOther {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(winner.status(), Status::SeeOther);
    assert!(winner.cookies().get("account").is_some());
    let target = winner
        .headers()
        .get_one("Location")
        .ok_or("missing target")?;
    assert_eq!(
        Url::parse("http://localhost:14980")?.join(target)?.path(),
        "/account"
    );
    assert_eq!(loser.status(), Status::BadRequest);
    assert!(loser.cookies().get("account").is_none());
    assert_eq!(
        origin.get("/saml/login").dispatch().await.status(),
        Status::SeeOther
    );
    Ok(())
}

#[rocket::async_test]
async fn replicas_share_one_pending_slot_and_redeem_it_once() -> ResultOf<()> {
    let pending = MemoryStore::new(1);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    competing_callbacks(|| Ok(sp()?.with_stores(pending.clone(), replay.clone()))).await
}

#[rocket::async_test]
async fn a_full_replay_cache_prevents_session_creation() -> ResultOf<()> {
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(0)));
    let (state, events) = observed(sp()?.with_stores(MemoryStore::new(1), replay));
    let client = Client::tracked(sp_host(state, 14980)).await?;
    let start = client.get("/saml/login").dispatch().await;
    let location = start.headers().get_one("Location").ok_or("no redirect")?;
    let response = client
        .post("/saml/acs")
        .header(ContentType::Form)
        .body(signed_response(&client, location).await?)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::ServiceUnavailable);
    assert!(response.cookies().get("account").is_none());
    assert_eq!(
        client
            .get("/sessions")
            .dispatch()
            .await
            .into_string()
            .await
            .as_deref(),
        Some("0")
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::StorageFailed)
        ]
    );
    Ok(())
}

#[cfg(feature = "redis")]
#[rocket::async_test]
#[ignore = "requires SAML_RS_REDIS_URL"]
async fn redis_replicas_share_one_pending_slot_and_redeem_it_once() -> ResultOf<()> {
    let url = std::env::var("SAML_RS_REDIS_URL")?;
    let namespace = format!("rocket-test-{:016x}", getrandom::u64()?);
    competing_callbacks(|| {
        let store = saml_rs_rocket::RedisStore::new(&url, &namespace, 1)?;
        Ok(sp()?.with_stores(store.clone(), store))
    })
    .await
}

#[cfg(feature = "redis")]
#[rocket::async_test]
async fn unavailable_storage_issues_neither_redirect_nor_cookie() -> ResultOf<()> {
    let store = saml_rs_rocket::RedisStore::new("redis://127.0.0.1:0/", "rocket-test", 1)?;
    let client = Client::untracked(sp_host(sp()?.with_stores(store.clone(), store), 14980)).await?;
    let start = client.get("/saml/login").dispatch().await;
    assert_eq!(start.status(), Status::ServiceUnavailable);
    assert!(start.headers().get_one("Location").is_none());
    assert!(start.cookies().iter().next().is_none());
    Ok(())
}

#[rocket::async_test]
async fn a_second_idp_refuses_the_same_signed_request() -> ResultOf<()> {
    let client = Client::untracked(sp_host(sp()?, 14980)).await?;
    let xml = sp_metadata(&client).await?;
    let start = client.get("/saml/login").dispatch().await;
    let location = Url::parse(start.headers().get_one("Location").ok_or("no redirect")?)?;
    let path = format!("/sso?{}", location.query().ok_or("no request")?);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    for expected in [Status::Ok, Status::BadRequest] {
        let idp = idp_state(&xml, "http://127.0.0.1:14981", EntityId::try_new(SP_ID)?)?
            .with_replay_cache(replay.clone());
        let instance =
            Client::untracked(host(14981).manage(idp).mount("/", routes![redirect])).await?;
        assert_eq!(
            instance.get(path.clone()).dispatch().await.status(),
            expected
        );
    }
    Ok(())
}

#[rocket::async_test]
async fn idp_advertises_separate_post_bindings() -> ResultOf<()> {
    let sp = saml_rs::ServiceProvider::builder("https://127.0.0.1:13100/metadata")
        .acs_post("https://127.0.0.1:13100/acs")
        .build()?;
    let client = Client::tracked(identity_provider(sp.metadata_xml(), 0)?).await?;
    let xml = client
        .get("/metadata")
        .dispatch()
        .await
        .into_string()
        .await
        .ok_or("no metadata")?;
    assert!(xml.contains("https://127.0.0.1:13101/post"));
    assert!(xml.contains("https://127.0.0.1:13101/simple-sign"));
    Ok(())
}

const IDP: &str = "https://idp.example/federation";
const SP: &str = "https://app.example/tenant";

fn descriptor(xml: &str) -> ResultOf<SpDescriptor> {
    Ok(SpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{SP}/metadata"))?,
        xml,
        MetadataTrustPolicy::Unverified,
    )?)
}

fn trusted_idp() -> ResultOf<IdpDescriptor> {
    Ok(IdpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{IDP}/metadata"))?,
        IdentityProvider::new(idp_config(IDP)?).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?)
}

#[get("/start/<binding>")]
fn start(binding: &str, sp: &State<Sp>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    let options = match binding {
        "redirect" => StartSso::redirect(),
        "post" => StartSso::post(),
        "simple-sign" => StartSso::simple_sign(),
        _ => return Err(Status::BadRequest),
    }
    .relay_state(RelayState::try_new("caller").map_err(|_| Status::InternalServerError)?)
    .force_authn(ForceAuthn::Required);
    sp.login(
        jar,
        "/account",
        if binding == "simple-sign" {
            options
        } else {
            options.response_binding(SsoResponseBinding::SimpleSign)
        },
    )
}

#[post("/post", data = "<request>")]
fn require_fresh_login(request: IdpRequest, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    request.decide(|login| {
        if login.request().message().force_authn() != Some(ForceAuthn::Required) {
            return Err(Status::ImATeapot);
        }
        decide(login, jar)
    })
}

async fn app(options: LoginOptions) -> ResultOf<Client> {
    let sp = Sp::with_login_options(SP, trusted_idp()?, sp_credentials(), options)?;
    tenant_client(sp).await
}

async fn tenant_client(sp: Sp) -> ResultOf<Client> {
    Ok(Client::tracked(
        rocket::build()
            .manage(sp)
            .manage(Sessions::default())
            .mount("/tenant", Sp::routes())
            .mount(
                "/tenant",
                routes![start, acs, simple, unsolicited, start_post, start_simple],
            )
            .mount("/wrong", routes![acs, unsolicited])
            .mount("/", routes![count]),
    )
    .await?)
}

fn submit<'a>(
    client: &'a Client,
    path: &str,
    body: &str,
) -> rocket::local::asynchronous::LocalRequest<'a> {
    client
        .post(path.to_owned())
        .header(ContentType::Form)
        .body(body)
}

async fn metadata_xml(client: &Client) -> ResultOf<String> {
    Ok(client
        .get("/tenant/metadata")
        .dispatch()
        .await
        .into_string()
        .await
        .ok_or("no metadata")?)
}

fn body(fields: &[FormField]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().map(|f| (f.name(), f.value())))
        .finish()
}

async fn fields(
    response: rocket::local::asynchronous::LocalResponse<'_>,
    action: &str,
) -> ResultOf<Vec<FormField>> {
    assert_eq!(response.status(), Status::Ok);
    assert!(response
        .headers()
        .get_one("Content-Security-Policy")
        .is_some_and(|policy| policy.contains(saml_rs::PostForm::AUTO_SUBMIT_SCRIPT_HASH)));
    let html = response.into_string().await.ok_or("no form")?;
    let doc = roxmltree::Document::parse_with_options(
        &html,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let form = doc
        .descendants()
        .find(|n| n.has_tag_name("form"))
        .ok_or("missing form")?;
    assert_eq!(form.attribute("action"), Some(action));
    Ok(form
        .descendants()
        .filter(|n| n.has_tag_name("input"))
        .filter_map(|n| Some(FormField::new(n.attribute("name")?, n.attribute("value")?)))
        .collect())
}

#[rocket::async_test]
async fn browser_bindings_use_the_advertised_callback_and_one_browser_attempt() -> ResultOf<()> {
    let client = app(LoginOptions::default()
        .allow_simple_sign()
        .allow_unsolicited_login())
    .await?;
    let idp = Idp::new(idp_config(IDP)?, descriptor(&metadata_xml(&client).await?)?)?
        .allow_simple_sign_responses();
    let authority = Client::tracked(rocket::build().manage(idp).mount(
        "/federation",
        routes![redirect, require_fresh_login, simple_request],
    ))
    .await?;
    for (login, callback) in [
        ("start/redirect", "simple-sign"),
        ("start/post", "simple-sign"),
        ("start/simple-sign", "acs"),
        ("login/post", "acs"),
        ("login/simple-sign", "simple-sign"),
    ] {
        let response = client.get(format!("/tenant/{login}")).dispatch().await;
        let request = if login == "start/redirect" {
            let location = Url::parse(
                response
                    .headers()
                    .get_one("Location")
                    .ok_or("missing redirect")?,
            )?;
            authority.get(format!(
                "/federation/sso?{}",
                location.query().ok_or("missing query")?
            ))
        } else {
            let path = login.split_once('/').ok_or("missing binding")?.1;
            let input = fields(response, &format!("{IDP}/{path}")).await?;
            assert!(input
                .iter()
                .any(|f| f.name() == "RelayState" && f.value() != "caller"));
            authority
                .post(format!("/federation/{path}"))
                .header(ContentType::Form)
                .body(body(&input))
        };
        let answer = request
            .cookie(Cookie::new("decision", "allow"))
            .dispatch()
            .await;
        let reply = body(&fields(answer, &format!("{SP}/{callback}")).await?);
        let path = format!("/tenant/{callback}");
        for wrong in ["/wrong/acs", "/tenant/unsolicited"] {
            assert_eq!(
                submit(&client, wrong, &reply).dispatch().await.status(),
                Status::BadRequest
            );
        }
        let result = submit(&client, &path, &reply).dispatch().await;
        assert_eq!(result.status(), Status::SeeOther);
        assert_eq!(
            result.headers().get_one("Location"),
            Some("https://app.example/account")
        );
        assert_eq!(
            submit(&client, &path, &reply).dispatch().await.status(),
            Status::Forbidden
        );
    }
    Ok(())
}

fn unsolicited_response(url: &str, relay: RelayState) -> ResultOf<String> {
    let registered = ServiceProvider::builder(format!("{SP}/metadata"))
        .acs_post(url)
        .build()?;
    let issued = IdentityProvider::new(idp_config(IDP)?)
        .service_provider(&descriptor(registered.metadata_xml())?)
        .initiate_login(SsoAssertion::new(
            NameId::email_address(ALICE),
            SystemTime::now(),
        ))
        .relay_state(relay)
        .post()?;
    Ok(body(issued.post_form()?.fields()))
}

#[rocket::async_test]
async fn ambiguous_mounts_and_external_returns_cannot_start_login() -> ResultOf<()> {
    let disabled = app(LoginOptions::default()).await?;
    assert!(matches!(
        Sp::new(
            "https://app.example/tenant?callback=",
            trusted_idp()?,
            sp_credentials()
        ),
        Err(saml_rs::SamlError::Invalid(_))
    ));
    let unsafe_return = disabled
        .get("/tenant/login?return_to=%2F%2Fother.example")
        .dispatch()
        .await;
    assert_eq!(unsafe_return.status(), Status::BadRequest);
    assert!(unsafe_return.cookies().iter().next().is_none());
    Ok(())
}

#[rocket::async_test]
async fn unsolicited_policy_is_separate_and_never_follows_relay_state() -> ResultOf<()> {
    let disabled = app(LoginOptions::default()).await?;
    let metadata = metadata_xml(&disabled).await?;
    assert!(!metadata.contains("/unsolicited"));
    assert!(!metadata.contains("/simple-sign"));
    assert_eq!(
        disabled
            .get("/tenant/login/simple-sign")
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );
    let response = unsolicited_response(
        &format!("{SP}/unsolicited"),
        RelayState::try_new("https://other.example/")?,
    )?;
    assert_eq!(
        submit(&disabled, "/tenant/unsolicited", &response)
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );
    let client = app(LoginOptions::default().allow_unsolicited_login()).await?;
    let login = client.get("/tenant/login/post").dispatch().await;
    let input = fields(login, &format!("{IDP}/post")).await?;
    let relay = input
        .iter()
        .find(|f| f.name() == "RelayState")
        .ok_or("no relay")?;
    let uncorrelated =
        unsolicited_response(&format!("{SP}/acs"), RelayState::try_new(relay.value())?)?;
    assert_eq!(
        submit(&client, "/tenant/acs", &uncorrelated)
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );
    let accepted = submit(&client, "/tenant/unsolicited", &response)
        .dispatch()
        .await;
    assert_eq!(accepted.status(), Status::SeeOther);
    assert!(accepted.cookies().get("account").is_none());
    let next = Url::parse(
        accepted
            .headers()
            .get_one("Location")
            .ok_or("missing correlated login")?,
    )?;
    assert_eq!(&next[..url::Position::AfterPath], format!("{IDP}/sso"));
    assert!(next.query_pairs().any(|(name, _)| name == "SAMLRequest"));
    let fresh = unsolicited_response(&format!("{SP}/unsolicited"), RelayState::try_new("second")?)?;
    let second = submit(&client, "/tenant/unsolicited", &fresh)
        .dispatch()
        .await;
    assert_eq!(second.status(), Status::SeeOther);
    assert!(second.cookies().get("account").is_none());
    assert_eq!(
        submit(&client, "/tenant/unsolicited", &response)
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );
    assert_eq!(
        client
            .get("/sessions")
            .dispatch()
            .await
            .into_string()
            .await
            .as_deref(),
        Some("0")
    );
    Ok(())
}

#[rocket::async_test]
async fn idp_refuses_unsigned_requests_before_policy_and_rejects_disabled_responses() -> ResultOf<()>
{
    let mut policy = saml_rs::SpValidationPolicy::default();
    policy.authn_request_signing = saml_rs::AuthnRequestSigningPolicy::DoNotSign;
    let sp = ServiceProvider::builder(format!("{SP}/metadata"))
        .acs_post(format!("{SP}/acs"))
        .acs_endpoint(saml_rs::AcsEndpoint::simple_sign(format!(
            "{SP}/simple-sign"
        ))?)
        .credentials(sp_credentials())
        .validation(policy)
        .build()?;
    let peer = trusted_idp()?;
    let idp = Idp::new(idp_config(IDP)?, descriptor(sp.metadata_xml())?)?;
    let client = Client::tracked(
        rocket::build()
            .manage(idp)
            .mount("/federation", routes![require_fresh_login]),
    )
    .await?;
    let started = sp.identity_provider(&peer).login().post()?;
    let response = client
        .post("/federation/post")
        .header(ContentType::Form)
        .body(body(started.outbound.post_form()?.fields()))
        .dispatch()
        .await;
    let reply = fields(response, &format!("{SP}/acs")).await?;
    let result = sp
        .identity_provider(&peer)
        .finish_login(&started.pending)
        .post(reply, &mut InMemoryReplayCache::new());
    let Err(saml_rs::SamlError::StatusNotSuccess { status, .. }) = result else {
        return Err("expected signed refusal".into());
    };
    assert_eq!(
        status,
        saml_rs::Status::requester()
            .with_subordinate(saml_rs::SubordinateStatusCode::request_denied())
    );

    let signed = LoginOptions::default()
        .allow_simple_sign()
        .provider(SP, sp_credentials())?;
    let disabled = signed
        .identity_provider(&peer)
        .login()
        .response_binding(SsoResponseBinding::SimpleSign)
        .post()?;
    let response = client
        .post("/federation/post")
        .header(ContentType::Form)
        .body(body(disabled.outbound.post_form()?.fields()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    Ok(())
}

#[rocket::async_test]
async fn simple_sign_denial_consumes_the_attempt_without_creating_a_session() -> ResultOf<()> {
    let (state, events) = observed(Sp::with_login_options(
        SP,
        trusted_idp()?,
        sp_credentials(),
        LoginOptions::default().allow_simple_sign(),
    )?);
    let client = tenant_client(state).await?;
    let idp = Idp::new(idp_config(IDP)?, descriptor(&metadata_xml(&client).await?)?)?
        .allow_simple_sign_responses();
    let authority = Client::tracked(
        rocket::build()
            .manage(idp)
            .mount("/federation", routes![simple_request]),
    )
    .await?;
    let login = client.get("/tenant/login/simple-sign").dispatch().await;
    let input = body(&fields(login, &format!("{IDP}/simple-sign")).await?);
    let post_request_form = || submit(&authority, "/federation/simple-sign", &input);
    let denied = post_request_form().dispatch().await;
    let reply = body(&fields(denied, &format!("{SP}/simple-sign")).await?);
    assert_eq!(
        post_request_form()
            .cookie(Cookie::new("decision", "allow"))
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );
    let callback = || submit(&client, "/tenant/simple-sign", &reply);
    assert_eq!(callback().dispatch().await.status(), Status::Forbidden);
    assert_eq!(callback().dispatch().await.status(), Status::BadRequest);
    assert_eq!(
        client
            .get("/sessions")
            .dispatch()
            .await
            .into_string()
            .await
            .as_deref(),
        Some("0")
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::PeerRefused),
            (Stage::Acs, Outcome::CorrelationFailed),
        ]
    );
    Ok(())
}

#[rocket::async_test]
async fn idp_echoes_an_explicitly_empty_relay_state() -> ResultOf<()> {
    let sp = LoginOptions::default().provider(SP, sp_credentials())?;
    let peer = trusted_idp()?;
    let idp = Idp::new(idp_config(IDP)?, descriptor(sp.metadata_xml())?)?;
    let client = Client::tracked(
        rocket::build()
            .manage(idp)
            .mount("/federation", routes![post_request, simple_request]),
    )
    .await?;
    for (options, path) in [
        (StartSso::post(), "/federation/post"),
        (StartSso::simple_sign(), "/federation/simple-sign"),
    ] {
        let started = sp.start_sso(&peer, options.relay_state(RelayState::try_new("")?))?;
        let response = submit(&client, path, &body(started.outbound.post_form()?.fields()))
            .dispatch()
            .await;
        let reply = fields(response, &format!("{SP}/acs")).await?;
        assert_eq!(
            reply
                .iter()
                .find(|f| f.name() == "RelayState")
                .map(FormField::value),
            Some("")
        );
    }
    Ok(())
}

#[rocket::async_test]
async fn idp_preserves_a_redirect_endpoint_query() -> ResultOf<()> {
    let sp = LoginOptions::default().provider(SP, sp_credentials())?;
    let template = idp_config(IDP)?;
    let config = IdentityProvider::builder(format!("{IDP}/metadata"))
        .sso_redirect(format!("{IDP}/sso?tenant=a"))
        .credentials(template.credentials().clone())
        .validation(template.validation().clone())
        .build_config()?;
    let peer = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{IDP}/metadata"))?,
        IdentityProvider::new(config.clone()).metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp = Idp::new(config, descriptor(sp.metadata_xml())?)?;
    let client = Client::tracked(
        rocket::build()
            .manage(idp)
            .mount("/federation", routes![redirect]),
    )
    .await?;
    let relay = "from SP +/=%26";
    let started = sp
        .identity_provider(&peer)
        .login()
        .relay_state(RelayState::try_new(relay)?)
        .redirect()?;
    test_idp::check_redirect(&sp, started.outbound.redirect_url()?, relay)?;
    let url = Url::parse(started.outbound.redirect_url()?)?;
    let response = client
        .get(url[url::Position::BeforePath..].to_owned())
        .cookie(Cookie::new("decision", "allow"))
        .dispatch()
        .await;
    let reply = fields(response, &format!("{SP}/acs")).await?;
    let session = sp
        .identity_provider(&peer)
        .finish_login(&started.pending)
        .post(reply, &mut InMemoryReplayCache::new())?;
    assert_eq!(session.name_id_value(), Some(ALICE));
    Ok(())
}

#[rocket::async_test]
async fn another_replica_rejects_an_unsolicited_response_already_accepted() -> ResultOf<()> {
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let pending = MemoryStore::new(2);
    let response =
        unsolicited_response(&format!("{SP}/unsolicited"), RelayState::try_new("first")?)?;
    for (expected, outcomes) in [
        (
            Status::SeeOther,
            vec![
                (Stage::Acs, Outcome::Verified),
                (Stage::Login, Outcome::Started),
            ],
        ),
        (
            Status::BadRequest,
            vec![(Stage::Acs, Outcome::ReplayRejected)],
        ),
    ] {
        let sp = Sp::with_login_options(
            SP,
            trusted_idp()?,
            sp_credentials(),
            LoginOptions::default().allow_unsolicited_login(),
        )?
        .with_stores(pending.clone(), replay.clone());
        let (sp, events) = observed(sp);
        let client = Client::untracked(
            rocket::build()
                .manage(sp)
                .mount("/tenant", routes![unsolicited]),
        )
        .await?;
        assert_eq!(
            submit(&client, "/tenant/unsolicited", &response)
                .dispatch()
                .await
                .status(),
            expected
        );
        assert_eq!(events.try_iter().collect::<Vec<_>>(), outcomes);
    }
    Ok(())
}

#[path = "decision.rs"]
mod decision;
