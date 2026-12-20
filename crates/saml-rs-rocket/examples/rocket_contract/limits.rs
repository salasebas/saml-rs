use super::*;
use saml_rs_rocket::SpSetup;
use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

#[rocket::async_test]
async fn busy_login_refuses_work_and_releases_the_slot_after_an_error() -> ResultOf<()> {
    let (ready, mut blocked) = rocket::tokio::sync::mpsc::channel(1);
    let (resume, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    let pause = Arc::new(AtomicBool::new(false));
    let gate = pause.clone();
    let setup = SpSetup::new(sp_credentials())
        .concurrency(1)
        .clock(move || {
            if gate.swap(false, Ordering::SeqCst) {
                let _ = ready.try_send(());
                if let Ok(rx) = wait.lock() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
            }
            SystemTime::now()
        });
    let sp = Sp::from_config(SP, trusted_idp()?, setup)?;
    let client = tenant_client(sp.clone()).await?;
    pause.store(true, Ordering::SeqCst);
    let (first, busy) =
        rocket::futures::future::join(client.get("/tenant/login").dispatch(), async {
            rocket::tokio::time::timeout(Duration::from_secs(5), blocked.recv())
                .await?
                .ok_or("login did not start")?;
            let busy = client.get("/tenant/login").dispatch().await;
            resume.send(())?;
            ResultOf::Ok(busy)
        })
        .await;
    assert_eq!(first.status(), Status::SeeOther);
    assert_eq!(busy?.status(), Status::ServiceUnavailable);
    assert!(matches!(
        sp.login(
            &client.cookies(),
            "//external.example",
            StartSso::redirect()
        ),
        Err(Status::BadRequest)
    ));
    assert_eq!(
        client.get("/tenant/login").dispatch().await.status(),
        Status::SeeOther
    );
    Ok(())
}

#[rocket::async_test]
async fn custom_cookie_and_pending_expiry() -> ResultOf<()> {
    let now = SystemTime::now();
    let seconds = Arc::new(AtomicU64::new(0));
    let elapsed = seconds.clone();
    let setup = SpSetup::new(sp_credentials())
        .pending_lifetime(Duration::from_secs(20))
        .clock(move || now + Duration::from_secs(elapsed.load(Ordering::SeqCst)));
    let client = tenant_client(Sp::from_config(SP, trusted_idp()?, setup)?).await?;
    let idp = Idp::new(idp_config(IDP)?, descriptor(&metadata_xml(&client).await?)?)?;
    let authority = Client::tracked(
        rocket::build()
            .manage(idp)
            .mount("/federation", routes![redirect]),
    )
    .await?;
    let mut replies = Vec::new();
    for _ in 0..2 {
        let login = client.get("/tenant/login").dispatch().await;
        let cookie = login.cookies().iter().next().ok_or("missing cookie")?;
        assert_eq!(cookie.max_age(), Some(rocket::time::Duration::seconds(20)));
        let location = Url::parse(
            login
                .headers()
                .get_one("Location")
                .ok_or("missing redirect")?,
        )?;
        let answer = authority
            .get(format!(
                "/federation/sso?{}",
                location.query().ok_or("missing query")?
            ))
            .cookie(Cookie::new("decision", "allow"))
            .dispatch()
            .await;
        replies.push(body(&fields(answer, &format!("{SP}/acs")).await?));
    }
    for (reply, (age, status)) in replies
        .iter()
        .zip([(19, Status::SeeOther), (20, Status::Forbidden)])
    {
        seconds.store(age, Ordering::SeqCst);
        assert_eq!(
            submit(&client, "/tenant/acs", reply)
                .dispatch()
                .await
                .status(),
            status
        );
    }
    Ok(())
}
