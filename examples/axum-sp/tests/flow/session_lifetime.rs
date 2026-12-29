use super::*;

#[tokio::test]
async fn manual_session_lifetime() -> TestResult {
    check_session_lifetime(|config, clock, replay| {
        Ok(axum_sp::router(config, clock, replay).inspect_err(|error| {
            assert!(matches!(error, saml_rs::SamlError::Invalid(_)), "{error}");
        })?)
    })
    .await
}

#[cfg(feature = "adapter")]
#[tokio::test]
async fn adapter_session_lifetime() -> TestResult {
    check_session_lifetime(|config, clock, replay| {
        Ok(
            axum_sp::adapter_router(config, clock, replay).inspect_err(|error| {
                assert!(
                    matches!(error, saml_axum::Error::Configuration(_)),
                    "{error}"
                );
            })?,
        )
    })
    .await
}

async fn check_session_lifetime(
    mount: impl Fn(Config, axum_sp::Clock, Arc<Mutex<InMemoryReplayCache>>) -> TestResult<Router>,
) -> TestResult {
    let harness = Harness::serving(|mut config, clock, replay| {
        config.max_session_lifetime = Duration::from_secs(1);
        mount(config, clock, replay)
    })
    .await?;
    let assertion =
        |lifetime| alice(harness.start).session_not_on_or_after(harness.start + lifetime);
    let refused = harness
        .login_response(assertion(Duration::from_millis(500)))
        .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(set_cookie(&refused, "__Host-sp_session"), None);

    let response = harness
        .login_response(assertion(Duration::from_secs(2)))
        .await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let header = set_cookie_header(&response, "__Host-sp_session").ok_or("missing session")?;
    assert!(header.split("; ").any(|part| part == "Max-Age=1"));
    let cookie = set_cookie(&response, "__Host-sp_session").ok_or("missing session")?;
    assert!(harness.protected_page(&cookie).await?.is_some());
    harness.set_clock(Duration::from_secs(1))?;
    assert_eq!(harness.protected_page(&cookie).await?, None);

    for lifetime in [Duration::ZERO, Duration::from_millis(999), Duration::MAX] {
        let result = Harness::serving(|mut config, clock, replay| {
            config.max_session_lifetime = lifetime;
            mount(config, clock, replay)
        })
        .await;
        let Err(error) = result else {
            return Err(format!("accepted {lifetime:?}").into());
        };
        assert!(error.to_string().contains("session lifetime"), "{error}");
    }
    Ok(())
}
