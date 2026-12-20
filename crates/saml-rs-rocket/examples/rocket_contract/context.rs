use super::*;
use saml_rs_rocket::SpSetup;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const OPERATIONS: [(&str, &str); 4] = [
    ("private-invoice-913", ALICE),
    ("private-order-527", ALICE),
    ("private-invoice-004", "bob@example.org"),
    ("", ALICE),
];

#[get("/begin/<index>")]
async fn begin(index: usize, sp: &State<Sp>, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    let (id, _) = OPERATIONS.get(index).ok_or(Status::NotFound)?;
    sp.login_with_context(jar, "/account", StartSso::redirect(), id.to_string())
        .await
}

#[post("/acs", data = "<login>")]
fn complete(
    login: VerifiedLogin,
    completed: &State<Mutex<Vec<String>>>,
) -> Result<Redirect, Status> {
    let id = login.context_id().ok_or(Status::Forbidden)?;
    let (_, owner) = OPERATIONS
        .iter()
        .find(|(key, _)| *key == id)
        .ok_or(Status::Forbidden)?;
    if login.session().name_id_value() != Some(*owner) {
        return Err(Status::Forbidden);
    }
    completed
        .lock()
        .map_err(|_| Status::InternalServerError)?
        .push(id.to_owned());
    Ok(login.redirect())
}

async fn client(state: Sp) -> ResultOf<Client> {
    Ok(Client::untracked(
        rocket::build()
            .manage(state)
            .manage(Mutex::new(Vec::<String>::new()))
            .mount("/saml", Sp::routes())
            .mount("/saml", routes![begin, complete]),
    )
    .await?)
}

struct Attempt {
    cookie: Cookie<'static>,
    form: String,
}

async fn attempt(client: &Client, index: usize) -> ResultOf<Attempt> {
    let start = client.get(format!("/saml/begin/{index}")).dispatch().await;
    assert_eq!(start.status(), Status::SeeOther);
    let location = start
        .headers()
        .get_one("Location")
        .ok_or("missing redirect")?;
    let cookie = start
        .cookies()
        .iter()
        .next()
        .ok_or("missing cookie")?
        .clone()
        .into_owned();
    let form = signed_response(client, location).await?;
    for (id, _) in OPERATIONS.iter().filter(|(id, _)| !id.is_empty()) {
        assert!(start.headers().iter().all(|h| !h.value().contains(id)));
        assert!(!form.contains(id));
    }
    Ok(Attempt { cookie, form })
}

#[rocket::async_test]
async fn concurrent_operations_follow_the_verified_login_once_across_replicas() -> ResultOf<()> {
    let pending = MemoryStore::new(3);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::new()));
    let replica = |tenant: &str| -> ResultOf<Sp> {
        Ok(sp()?
            .with_connection(tenant)?
            .with_stores(pending.clone(), replay.clone()))
    };
    let origin = client(replica("alpha")?).await?;
    let receiver = client(replica("alpha")?).await?;
    let wrong = client(replica("beta")?).await?;
    let rejected = origin.get("/saml/begin/3").dispatch().await;
    assert_eq!(rejected.status(), Status::BadRequest);
    assert!(rejected.cookies().iter().next().is_none());
    let first = attempt(&origin, 0).await?;
    let second = attempt(&origin, 1).await?;
    assert_ne!(first.cookie.name(), second.cookie.name());
    let swapped = Cookie::new(
        first.cookie.name().to_owned(),
        second.cookie.value().to_owned(),
    );
    for (app, cookie) in [(&wrong, first.cookie.clone()), (&receiver, swapped)] {
        let response = submit(app, "/saml/acs", &first.form)
            .cookie(cookie)
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);
    }
    for item in [&second, &first] {
        let response = submit(&receiver, "/saml/acs", &item.form)
            .cookie(first.cookie.clone())
            .cookie(second.cookie.clone())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::SeeOther);
        assert_eq!(
            response.headers().get_one("Location"),
            Some("http://localhost:14980/account")
        );
    }
    let replayed = submit(&receiver, "/saml/acs", &first.form)
        .cookie(first.cookie)
        .dispatch()
        .await;
    assert_eq!(replayed.status(), Status::BadRequest);
    let other = attempt(&origin, 2).await?;
    let denied = submit(&receiver, "/saml/acs", &other.form)
        .cookie(other.cookie)
        .dispatch()
        .await;
    assert_eq!(denied.status(), Status::Forbidden);
    let completed = receiver
        .rocket()
        .state::<Mutex<Vec<String>>>()
        .ok_or("missing completed operations")?;
    assert_eq!(
        *completed.lock().map_err(|_| "completion lock")?,
        [OPERATIONS[1].0, OPERATIONS[0].0]
    );
    Ok(())
}

#[rocket::async_test]
async fn mismatched_and_expired_operations_cannot_complete() -> ResultOf<()> {
    let elapsed = Arc::new(AtomicU64::new(0));
    let clock = elapsed.clone();
    let now = SystemTime::now();
    let lifetime = Duration::from_secs(30);
    let setup = SpSetup::new(sp_credentials())
        .pending_lifetime(lifetime)
        .clock(move || now + Duration::from_secs(clock.load(Ordering::Relaxed)));
    let state = Sp::from_config(
        "http://localhost:14980/saml",
        (*sp()?.current_identity_provider()).clone(),
        setup,
    )?;
    let (state, events) = observed(state);
    let client = client(state).await?;
    let first = attempt(&client, 0).await?;
    let second = attempt(&client, 1).await?;
    let mismatch = second.form.replace(
        second.cookie.name().trim_start_matches("__Host-saml_"),
        first.cookie.name().trim_start_matches("__Host-saml_"),
    );
    for form in [&mismatch, &first.form] {
        let refused = submit(&client, "/saml/acs", form)
            .cookie(first.cookie.clone())
            .dispatch()
            .await;
        assert_eq!(refused.status(), Status::BadRequest);
    }
    elapsed.store(lifetime.as_secs(), Ordering::Relaxed);
    let expired = submit(&client, "/saml/acs", &second.form)
        .cookie(second.cookie)
        .dispatch()
        .await;
    assert_eq!(expired.status(), Status::Forbidden);
    assert_eq!(
        events
            .try_iter()
            .filter(|(stage, _)| *stage == Stage::Acs)
            .collect::<Vec<_>>(),
        [
            (Stage::Acs, Outcome::CorrelationFailed),
            (Stage::Acs, Outcome::CorrelationFailed),
            (Stage::Acs, Outcome::CorrelationFailed),
        ]
    );
    Ok(())
}
