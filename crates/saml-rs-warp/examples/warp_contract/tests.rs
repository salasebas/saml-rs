use super::*;
use saml_rs::{
    constants::Binding,
    metadata::{self, Endpoint, IdpMetadataInput},
    InMemoryReplayCache,
};
use saml_rs_test::{TestIdp, IDP_CERTIFICATE};
use saml_rs_warp::MemoryStore;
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
    let starter = Arc::new(replica()?).login();
    let sessions = Sessions::default();
    let receiver = || -> TestResult<_> {
        Ok(routes(Arc::new(replica()?), sessions.clone())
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
    for denied in [true, false] {
        let start = request()
            .path("/login?return_to=/account")
            .reply(&starter)
            .await;
        let location = Url::parse(start.headers()[header::LOCATION].to_str()?)?;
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
        let form = idp.respond(location.query().ok_or("missing query")?, outcome)?;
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
            assert!(sessions.lock().map_err(|_| "session lock")?.is_empty());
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
        assert_eq!(sessions.lock().map_err(|_| "session lock")?.len(), 1);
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
