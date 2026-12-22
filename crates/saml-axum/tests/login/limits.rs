use super::*;
use saml_axum::{Error as AdapterError, StoreError};

#[test]
fn the_public_mount_is_a_static_https_path_or_an_explicit_loopback_exception() -> TestResult {
    let peer = descriptor(&identity_provider()?)?;
    for invalid in [
        "http://app.example.test/saml",
        "https:app.example.test/saml",
        "https://user:password@app.example.test/saml",
        "https://app.example.test/tenant/../saml",
        "https://app.example.test/saml/%2e%2e",
        "https://app.example.test/{tenant}/saml",
        "https://app.example.test/saml?tenant=company",
        "https://app.example.test/saml#tenant",
    ] {
        assert!(
            matches!(
                Saml::builder(invalid, peer.clone())
                    .allow_loopback_http()
                    .in_memory(),
                Err(AdapterError::Configuration(_))
            ),
            "{invalid}"
        );
    }
    let local = "http://127.0.0.1:3000/saml";
    assert!(matches!(
        Saml::builder(local, peer.clone()).in_memory(),
        Err(AdapterError::Configuration(_))
    ));
    Saml::builder(local, peer)
        .allow_loopback_http()
        .in_memory()?;
    Ok(())
}

#[tokio::test]
async fn media_type_body_and_field_limits_apply_before_consumption() -> TestResult {
    let federation = Federation::new()?;
    let app = federation.saml.routes(success);
    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let content_type = "application/x-www-form-urlencoded";
    let fields = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            form.fields()
                .iter()
                .map(|field| (field.name(), field.value())),
        )
        .finish();
    let submit = || Request::post(ACS).header(header::COOKIE, &login.cookie);
    for request in [
        submit(),
        submit().header(header::CONTENT_TYPE, "text/plain"),
        submit()
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_TYPE, "text/plain"),
        submit()
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_ENCODING, "gzip"),
    ] {
        let response = app
            .clone()
            .oneshot(request.body(Body::from(fields.clone()))?)
            .await?;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    let too_many = format!("{fields}{}", "&field=value".repeat(63));
    let too_large = format!("{fields}&field={}", "x".repeat(2 * 1024 * 1024));
    for body in [too_many, too_large] {
        let request = submit()
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))?;
        let response = app.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    let response = post(
        &app,
        &format!("{ACS}?RelayState=second"),
        form.fields(),
        Some(&login.cookie),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let request = submit()
        .header(
            header::CONTENT_TYPE,
            "Application/X-Www-Form-Urlencoded; charset=UTF-8",
        )
        .body(Body::from(fields))?;
    assert_eq!(app.oneshot(request).await?.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn full_pending_and_replay_stores_do_not_bypass_checks_or_issue_a_session() -> TestResult {
    let idp = identity_provider()?;
    let (tx, events) = std::sync::mpsc::channel();
    let replay = InMemoryReplayCache::with_clock(now).with_max_entries(0);
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .on_event(move |event| {
            let _ = tx.send(event.outcome);
        })
        .on_error(|error| {
            let reason = match error {
                AdapterError::Storage(StoreError::Full) => "Cannot start login",
                AdapterError::Saml(cause)
                    if matches!(**cause, SamlError::ReplayCacheUnavailable { .. }) =>
                {
                    "Cannot complete login"
                }
                _ => "Unexpected error",
            };
            (error.status(), reason).into_response()
        })
        .stores(MemoryStore::new(1), Arc::new(Mutex::new(replay)))?;
    let federation = Federation::register(saml, idp)?;
    let app = federation.saml.routes(success);
    let login = federation.start(&app, LOGIN).await?;
    let rejected = visit(&app, LOGIN).await?;
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!rejected.headers().contains_key(header::SET_COOKIE));
    assert!(!rejected.headers().contains_key(header::LOCATION));
    assert_eq!(body(rejected).await?, "Cannot start login");
    let form = federation.answer(&login)?;
    let denied = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    check_cleared(&denied, &login.cookie)?;
    assert!(!denied.headers().contains_key(header::LOCATION));
    assert!(denied.headers()[header::CACHE_CONTROL]
        .to_str()?
        .contains("no-store"));
    assert_eq!(body(denied).await?, "Cannot complete login");
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            Outcome::Started,
            Outcome::StorageFailed,
            Outcome::StorageFailed
        ]
    );
    assert_eq!(visit(&app, LOGIN).await?.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn cancelling_a_handler_does_not_release_its_busy_worker() -> TestResult {
    let idp = identity_provider()?;
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .clock(now)
        .concurrency(1)
        .in_memory()?;
    let federation = Federation::register(saml.clone(), idp)?;
    let app = saml.routes(success);
    let pending = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&pending)?;
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let login = saml.login();
    let owner = tokio::spawn(async move {
        login
            .send(move |request| {
                let _ = entered.send(());
                let _ = blocked.recv_timeout(Duration::from_secs(10));
                request.redirect()
            })
            .await
    });
    ready.await?;
    owner.abort();
    assert!(matches!(owner.await, Err(error) if error.is_cancelled()));
    let busy = visit(&app, LOGIN).await?;
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!busy.headers().contains_key(header::SET_COOKIE));
    let callback = || post(&app, ACS, form.fields(), Some(&pending.cookie));
    let refused = callback().await?;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!refused.headers().contains_key(header::SET_COOKIE));
    release.send(())?;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match saml.login().redirect().await {
                Err(AdapterError::Busy) => tokio::task::yield_now().await,
                result => break result,
            }
        }
    })
    .await??;
    assert_eq!(callback().await?.status(), StatusCode::SEE_OTHER);
    Ok(())
}
