use super::*;
use saml_rs::{
    constants::Binding,
    metadata::{self, Endpoint, IdpMetadataInput},
    InMemoryReplayCache,
};
use saml_rs_test::{TestIdp, IDP_CERTIFICATE};
use saml_rs_warp::{MemoryStore, Outcome, Stage};
use std::sync::Mutex;
use url::{form_urlencoded, Url};
use warp::test::request;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ISSUER: &str = "http://127.0.0.1:14981/metadata";
const SSO: &str = "http://127.0.0.1:14981/sso";

fn provider() -> TestResult<Sp> {
    let mut trusted = IdpMetadataInput::default();
    trusted.entity_id = ISSUER.to_owned();
    trusted.signing_certs = vec![IDP_CERTIFICATE.to_owned()];
    trusted.single_sign_on_services = vec![Endpoint::new(Binding::Redirect, SSO)];
    trusted.want_authn_requests_signed = true;
    service_provider(&metadata::generate_idp_metadata(&trusted)?, 0)
}

#[tokio::test]
async fn callbacks_end_routing_before_permissive_host_fallbacks() -> TestResult {
    let pending = MemoryStore::new(1);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    check_replicas(|| Ok(provider()?.with_stores(pending.clone(), replay.clone()))).await
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "requires SAML_RS_REDIS_URL pointing to a test database"]
async fn redis_replicas_share_capacity_and_accept_only_one_callback() -> TestResult {
    let url = std::env::var("SAML_RS_REDIS_URL")?;
    let namespace = format!("warp-test-{:016x}", getrandom::u64()?);
    check_replicas(|| {
        let store = saml_rs_warp::RedisStore::new(&url, &namespace, 1)?;
        Ok(provider()?.with_stores(store.clone(), store))
    })
    .await
}

#[cfg(feature = "redis")]
#[tokio::test]
async fn unavailable_store_issues_neither_a_redirect_nor_a_cookie() -> TestResult {
    let store = saml_rs_warp::RedisStore::new("redis://127.0.0.1:0/", "warp-test", 1)?;
    let sp = Arc::new(provider()?.with_stores(store.clone(), store));
    let response = request().path("/login").reply(&sp.login()).await;
    assert_eq!(response.status(), 503);
    assert!(!response.headers().contains_key(header::LOCATION));
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    Ok(())
}

async fn check_replicas(replica: impl Fn() -> TestResult<Sp>) -> TestResult {
    let (tx, events) = std::sync::mpsc::channel();
    let observed = || -> TestResult<_> {
        let tx = tx.clone();
        Ok(replica()?.on_event(move |event| {
            let _ = tx.send((event.stage, event.outcome));
        }))
    };
    let starter = Arc::new(observed()?).login();

    let sessions = Sessions::default();
    let receiver = || -> TestResult<_> {
        Ok(routes(observed()?, sessions.clone())?
            .or(warp::post().map(|| "granted"))
            .recover(|_| async { Ok::<_, std::convert::Infallible>("granted") }))
    };
    let app = receiver()?;
    let competitor = receiver()?;
    let xml = request().path("/saml/metadata").reply(&app).await;
    let mut idp = TestIdp::new(
        ISSUER,
        SSO,
        EntityId::try_new("http://localhost:14980/saml/metadata")?,
        std::str::from_utf8(xml.body())?,
    )?;
    let acs = "/saml/acs";
    assert_eq!(request().path(acs).reply(&app).await.status(), 405);
    assert_eq!(request().path("/account").reply(&app).await.status(), 401);
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [(Stage::Acs, Outcome::Failed)]
    );
    for denied in [true, false] {
        let start = request()
            .path("/login?return_to=/account")
            .reply(&starter)
            .await;
        let location = start.headers()[header::LOCATION].to_str()?;
        let cookie = start.headers()[header::SET_COOKIE]
            .to_str()?
            .split_once(';')
            .ok_or("missing attributes")?
            .0;
        let outcome = if denied {
            SsoOutcome::request_denied()
        } else {
            SsoOutcome::Success(SsoAssertion::new(
                NameId::email_address(ALICE),
                SystemTime::now(),
            ))
        };
        let form = idp.respond_to_redirect(location, outcome)?;
        let mut body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.fields().iter().rev().map(|f| (f.name(), f.value())))
            .finish();
        let post = || {
            request()
                .method("POST")
                .path(acs)
                .header("cookie", format!("theme=dark; {cookie}"))
                .header("content-type", "application/x-www-form-urlencoded")
        };
        if denied {
            let response = post().body(body).reply(&app).await;
            assert_eq!(response.status(), 403);
            assert_eq!(sessions.len()?, 0);
            assert_eq!(
                events.try_iter().collect::<Vec<_>>(),
                [
                    (Stage::Login, Outcome::Started),
                    (Stage::Acs, Outcome::PeerRefused),
                ]
            );

            continue;
        }
        assert_eq!(
            post()
                .body(format!("{body}&{body}"))
                .reply(&app)
                .await
                .status(),
            400
        );
        body.extend(std::iter::repeat_n('&', 1024 * 1024 - body.len()));
        assert_eq!(
            post().body(format!("{body}x")).reply(&app).await.status(),
            413
        );

        let full = request().path("/saml/login").reply(&app).await;
        assert_eq!(full.status(), 503);
        assert!(!full.headers().contains_key(header::SET_COOKIE));
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Login, Outcome::Started),
                (Stage::Acs, Outcome::Failed),
                (Stage::Acs, Outcome::Failed),
                (Stage::Login, Outcome::StorageFailed),
            ]
        );
        let (first, second) = tokio::join!(
            post().body(&body).reply(&app),
            post().body(&body).reply(&competitor)
        );
        let (winner, loser) = if first.status() == 303 {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(loser.status(), 400);
        assert_eq!(winner.status(), 303);
        assert_eq!(
            winner.headers()[header::LOCATION],
            "http://localhost:14980/account"
        );
        let cookies = winner
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str())
            .collect::<Result<Vec<_>, _>>()?;
        assert!(cookies.iter().any(|v| v.starts_with("account=")));
        assert!(cookies
            .iter()
            .any(|v| v.starts_with("__Host-saml-") && v.contains("Max-Age=0")));
        assert_eq!(sessions.len()?, 1);
        let results = events.try_iter().collect::<Vec<_>>();
        assert_eq!(results.len(), 2);
        assert!(results.contains(&(Stage::Acs, Outcome::Verified)));
        assert!(results.contains(&(Stage::Acs, Outcome::CorrelationFailed)));
    }
    Ok(())
}

#[tokio::test]
async fn idp_replicas_refuse_replayed_requests_and_unavailable_replay_storage() -> TestResult {
    let base = "https://idp.example.test";
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(format!("{base}/metadata"))?,
        identity_provider(base)?.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let sp = Arc::new(Sp::new(
        "https://sp.example.test/saml".parse()?,
        idp,
        sp_credentials(),
    )?);
    let xml = request().path("/metadata").reply(&sp.metadata()).await;
    let replica = |cache| -> TestResult<_> {
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new("https://sp.example.test/saml/metadata")?,
            std::str::from_utf8(xml.body())?,
            MetadataTrustPolicy::Unverified,
        )?;
        let idp = Idp::new(identity_provider(base)?, peer).with_replay_cache(cache);
        Ok(Arc::new(idp).sso(|_, _| async { SsoOutcome::request_denied() }))
    };
    let login = request().path("/login").reply(&sp.login()).await;
    let redirect = Url::parse(login.headers()[header::LOCATION].to_str()?)?;
    let path = &redirect[url::Position::BeforePath..];
    let full = Arc::new(Mutex::new(InMemoryReplayCache::new().with_max_entries(0)));
    assert_eq!(
        request().path(path).reply(&replica(full)?).await.status(),
        503
    );
    let cache = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    assert_eq!(
        request()
            .path(path)
            .reply(&replica(cache.clone())?)
            .await
            .status(),
        200
    );
    assert_eq!(
        request().path(path).reply(&replica(cache)?).await.status(),
        403
    );
    Ok(())
}

use saml_rs::{
    EndpointUrl, Inbound, LogoutBinding, LogoutSubject, Outbound, OutboundDelivery, RespondSlo,
    SloEndpoint, StartSlo, Status, SubordinateStatusCode,
};
use saml_rs_warp::LoginOptions;
use warp::test::RequestBuilder;

const ORIGIN: &str = "https://app.example";
const PEER: &str = "https://idp.example";

struct Federation {
    sessions: Sessions,
    events: std::sync::mpsc::Receiver<(Stage, Outcome)>,
    app: warp::filters::BoxedFilter<(Response,)>,
    idp: IdentityProvider,
    sp: SpDescriptor,
}

impl Federation {
    async fn new(binding: LogoutBinding, capacity: usize) -> TestResult<Self> {
        Self::configured(binding, capacity, std::convert::identity).await
    }

    async fn configured(
        binding: LogoutBinding,
        capacity: usize,
        configure: impl FnOnce(Sp) -> Sp,
    ) -> TestResult<Self> {
        let idp = IdentityProvider::builder(format!("{PEER}/metadata"))
            .sso_redirect(format!("{PEER}/sso"))
            .slo_endpoint(SloEndpoint::new(
                binding,
                EndpointUrl::try_new(format!("{PEER}/slo"))?,
            ))
            .credentials(idp_credentials())
            .build()?;
        let peer = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(format!("{PEER}/metadata"))?,
            idp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let (tx, events) = std::sync::mpsc::channel();
        let provider = Sp::with_login_options(
            format!("{ORIGIN}/saml").parse()?,
            peer,
            sp_credentials(),
            LoginOptions::default().with_logout_binding(binding),
        )?
        .on_event(move |event| {
            let _ = tx.send((event.stage, event.outcome));
        })
        .with_stores(
            MemoryStore::new(capacity),
            Arc::new(Mutex::new(InMemoryReplayCache::new())),
        );
        let sessions = Sessions::default();
        let app = routes(configure(provider), sessions.clone())?
            .map(Reply::into_response)
            .or(warp::any().map(|| "granted".into_response()))
            .unify()
            .boxed();
        let xml = request().path("/saml/metadata").reply(&app).await;
        let sp = SpDescriptor::from_metadata_xml(
            EntityId::try_new(format!("{ORIGIN}/saml/metadata"))?,
            std::str::from_utf8(xml.body())?,
            MetadataTrustPolicy::Unverified,
        )?;
        Ok(Self {
            app,
            idp,
            sp,
            events,
            sessions,
        })
    }

    async fn pending(&self) -> TestResult<(RequestBuilder, LogoutSubject)> {
        let start = request().path("/saml/login").reply(&self.app).await;
        let url = Url::parse(start.headers()[header::LOCATION].to_str()?)?;
        let peer = self.idp.service_provider(&self.sp);
        let login = peer
            .receive_login(std::time::Duration::from_secs(120))
            .redirect(
                url.query().ok_or("login query")?,
                &mut InMemoryReplayCache::new(),
            )?;
        let name = NameId::email_address(ALICE);
        let response = peer
            .respond_login(&login, SsoAssertion::new(name.clone(), SystemTime::now()))
            .post()?;
        let subject = LogoutSubject::new(name)
            .with_session_index(response.session_index().ok_or("index")?.clone());
        Ok((
            callback(&response)?.header("cookie", cookie(start.headers(), "__Host-")?),
            subject,
        ))
    }

    async fn login(&self) -> TestResult<(String, LogoutSubject)> {
        let (post, subject) = self.pending().await?;
        let response = post.reply(&self.app).await;
        assert_eq!(response.status(), 303);
        Ok((cookie(response.headers(), "account=")?, subject))
    }

    async fn account(&self, id: &str) -> StatusCode {
        request()
            .path("/account")
            .header("cookie", id)
            .reply(&self.app)
            .await
            .status()
    }
}

fn cookie(headers: &warp::http::HeaderMap, prefix: &str) -> TestResult<String> {
    Ok(headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(prefix))
        .ok_or("missing cookie")?
        .split_once(';')
        .ok_or("cookie attributes")?
        .0
        .to_owned())
}

fn callback<M>(message: &Outbound<M>) -> TestResult<RequestBuilder> {
    Ok(match message.delivery() {
        OutboundDelivery::Redirect(url) => {
            request().path(&Url::parse(url)?[url::Position::BeforePath..])
        }
        OutboundDelivery::PostForm(form) => request()
            .method("POST")
            .path(Url::parse(form.action().as_str())?.path())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(
                        form.fields()
                            .iter()
                            .map(|field| (field.name(), field.value())),
                    )
                    .finish(),
            ),
        _ => return Err("expected browser delivery".into()),
    })
}

#[tokio::test]
async fn peer_revokes_only_selected_sessions_and_blocks_late_login() -> TestResult {
    for (binding, options, expected) in [
        (LogoutBinding::Redirect, StartSlo::redirect(), 303),
        (LogoutBinding::Post, StartSlo::post(), 200),
        (LogoutBinding::SimpleSign, StartSlo::simple_sign(), 200),
    ] {
        let fed = Federation::new(binding, 4).await?;
        let (active, subject) = fed.login().await?;
        let (other, _) = fed.login().await?;
        let (late, pending) = fed.pending().await?;
        let selected = subject.with_session_indexes(pending.session_indexes().iter().cloned());
        let relay = saml_rs::RelayState::try_new("from IdP +/")?;
        let started = fed
            .idp
            .start_slo(&fed.sp, &selected, options.relay_state(relay.clone()))?;
        let logout = || callback(&started.outbound);
        assert_eq!(logout()?.method("HEAD").reply(&fed.app).await.status(), 405);
        assert_eq!(fed.account(&active).await, 200);
        let response = logout()?.reply(&fed.app).await;
        assert_eq!(response.status(), expected);
        let completed = fed.idp.finish_slo(
            &fed.sp,
            &started.pending,
            inbound(binding, response.headers(), response.body())?,
            fed.idp
                .validation_with_cache(&mut InMemoryReplayCache::new())
                .with_replay_retention(std::time::Duration::from_secs(300)),
        )?;
        assert_eq!(completed.relay_state(), Some(&relay));
        assert_eq!(logout()?.reply(&fed.app).await.status(), 400);
        let slo = fed
            .events
            .try_iter()
            .filter(|(stage, _)| *stage == Stage::Slo)
            .map(|(_, outcome)| outcome)
            .collect::<Vec<_>>();
        assert_eq!(
            slo,
            [Outcome::Failed, Outcome::Verified, Outcome::ReplayRejected]
        );
        assert_eq!(fed.account(&active).await, 401);
        assert_eq!(fed.account(&other).await, 200);
        assert_eq!(late.reply(&fed.app).await.status(), 400);
    }
    Ok(())
}

fn local(cookie: &str) -> RequestBuilder {
    request()
        .method("POST")
        .path("/saml/logout?return_to=/bye")
        .header("origin", ORIGIN)
        .header("cookie", cookie)
}

#[tokio::test]
async fn invalid_local_request_keeps_session_but_failed_start_leaves_it_revoked() -> TestResult {
    let fed = Federation::new(LogoutBinding::Redirect, 1).await?;
    let (active, _) = fed.login().await?;
    let _pending = fed.pending().await?;
    for query in ["return_to=//other", "return_to=/bye&return_to=/again"] {
        let response = local(&active)
            .path(&format!("/saml/logout?{query}"))
            .reply(&fed.app)
            .await;
        assert_eq!(response.status(), 400);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    assert_eq!(
        local(&active)
            .header("origin", PEER)
            .reply(&fed.app)
            .await
            .status(),
        403
    );
    assert_eq!(fed.account(&active).await, 200);
    let failure = local(&active).reply(&fed.app).await;
    assert_eq!(failure.status(), 503);
    assert_eq!(failure.headers()[header::SET_COOKIE], CLEAR);
    assert_eq!(local("theme=dark").reply(&fed.app).await.status(), 303);
    assert_eq!(
        fed.events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Login, Outcome::Started),
            (Stage::Acs, Outcome::Verified),
            (Stage::Login, Outcome::Started),
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::StorageFailed),
            (Stage::Logout, Outcome::LocalLogout),
        ]
    );

    assert_eq!(fed.account(&active).await, 401);
    Ok(())
}

#[tokio::test]
async fn only_complete_logout_redirects_to_the_stored_path() -> TestResult {
    for (binding, options, status, outcome, custom) in [
        (
            LogoutBinding::Redirect,
            RespondSlo::redirect(),
            Status::success().with_subordinate(SubordinateStatusCode::partial_logout()),
            Outcome::PartialLogout,
            true,
        ),
        (
            LogoutBinding::Redirect,
            RespondSlo::redirect(),
            Status::responder(),
            Outcome::PeerRefused,
            true,
        ),
        (
            LogoutBinding::Redirect,
            RespondSlo::redirect(),
            Status::success(),
            Outcome::Verified,
            true,
        ),
        (
            LogoutBinding::Redirect,
            RespondSlo::redirect(),
            Status::success(),
            Outcome::Verified,
            false,
        ),
        (
            LogoutBinding::Post,
            RespondSlo::post(),
            Status::success(),
            Outcome::Verified,
            false,
        ),
        (
            LogoutBinding::SimpleSign,
            RespondSlo::simple_sign(),
            Status::success(),
            Outcome::Verified,
            false,
        ),
    ] {
        let (tx, rendered) = std::sync::mpsc::channel();
        let fed = Federation::configured(binding, 2, |sp| {
            if !custom {
                return sp;
            }
            sp.on_logout_complete(move |url| {
                let _ = tx.send(url);
                warp::reply::with_header("Goodbye", header::SET_COOKIE, "theme=dark")
                    .into_response()
            })
        })
        .await?;
        let (active, _) = fed.login().await?;
        let start = local(&active).reply(&fed.app).await;
        assert!(start
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|cookie| cookie == CLEAR));
        let browser = cookie(start.headers(), "__Host-")?;
        let logout = fed.idp.receive_slo(
            &fed.sp,
            inbound(binding, start.headers(), start.body())?,
            fed.idp
                .validation_with_cache(&mut InMemoryReplayCache::new())
                .with_replay_retention(std::time::Duration::from_secs(300)),
        )?;

        let answer = fed.idp.respond_slo(&fed.sp, &logout, &status, options)?;
        let finish = || -> TestResult<_> { Ok(callback(&answer)?.header("cookie", &browser)) };
        let ambiguous = match answer.delivery() {
            OutboundDelivery::Redirect(url) => finish()?.path(&format!(
                "{}&SAMLRequest=other",
                &Url::parse(url)?[url::Position::BeforePath..]
            )),
            OutboundDelivery::PostForm(_) => finish()?.path("/saml/slo?SAMLRequest=other"),
            _ => return Err("expected browser delivery".into()),
        };
        assert_eq!(ambiguous.reply(&fed.app).await.status(), 400);
        assert_eq!(fed.sessions.completions(), 0);
        assert_eq!(rendered.try_iter().count(), 0);
        let response = finish()?.reply(&fed.app).await;
        let cookies = response.headers().get_all(header::SET_COOKIE);
        let name = browser.split_once('=').ok_or("cookie name")?.0;
        let clear = format!("{name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=None");
        assert!(cookies.iter().any(|value| value == clear.as_str()));
        if outcome != Outcome::Verified {
            if outcome == Outcome::PartialLogout {
                assert_eq!(response.status(), 403);
                assert_eq!(response.body(), "Sign-in or logout was denied.");
            } else {
                assert_eq!(response.status(), 400);
                assert_eq!(response.body(), "Invalid sign-in or logout request.");
            }
            assert!(!response.headers().contains_key(header::LOCATION));
        } else if custom {
            assert_eq!(response.status(), 200);
            assert_eq!(response.body(), "Goodbye");
            assert!(cookies.iter().any(|value| value == "theme=dark"));
            assert_eq!(
                rendered.try_recv()?,
                Some(Url::parse("https://app.example/bye")?)
            );
        } else {
            assert_eq!(response.status(), 303);
            assert_eq!(
                response.headers()[header::LOCATION],
                "https://app.example/bye"
            );
        }
        assert_eq!(
            fed.sessions.completions(),
            usize::from(outcome == Outcome::Verified)
        );
        let replay = finish()?.reply(&fed.app).await;
        assert_eq!(replay.status(), 400);
        assert!(!replay.headers().contains_key(header::SET_COOKIE));
        assert_eq!(rendered.try_iter().count(), 0);
        assert_eq!(
            fed.sessions.completions(),
            usize::from(outcome == Outcome::Verified)
        );
        assert_eq!(
            fed.events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Login, Outcome::Started),
                (Stage::Acs, Outcome::Verified),
                (Stage::Logout, Outcome::Started),
                (Stage::Slo, Outcome::Failed),
                (Stage::Slo, outcome),
                (Stage::Slo, Outcome::CorrelationFailed),
            ]
        );

        assert_eq!(fed.account(&active).await, 401);
    }
    Ok(())
}

fn inbound<M: saml_rs::PostMessage + saml_rs::RedirectMessage>(
    binding: LogoutBinding,
    headers: &warp::http::HeaderMap,
    body: &[u8],
) -> TestResult<Inbound<M>> {
    if binding == LogoutBinding::Redirect {
        let location = Url::parse(headers[header::LOCATION].to_str()?)?;
        return Ok(Inbound::redirect(
            location.query().ok_or("missing SLO query")?,
        ));
    }
    let doc = roxmltree::Document::parse_with_options(
        std::str::from_utf8(body)?,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )?;
    let fields = doc
        .descendants()
        .filter_map(|node| {
            Some(saml_rs::FormField::new(
                node.attribute("name")?,
                node.attribute("value")?,
            ))
        })
        .collect();
    Ok(match binding {
        LogoutBinding::Post => Inbound::post(fields),
        LogoutBinding::SimpleSign => Inbound::simple_sign(fields),
        _ => return Err("expected POST binding".into()),
    })
}
