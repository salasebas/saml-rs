use super::*;
use axum::Extension;
use saml_rs_axum::{tenant_routes, Error as AdapterError};

#[tokio::test]
async fn reassigned_keys_cannot_spend_the_previous_tenants_login() -> TestResult {
    let pending = MemoryStore::new(100);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::with_clock(now)));
    let idp = identity_provider()?;
    let peer = descriptor(&idp)?;
    let connection = |name: &str| {
        Saml::builder(MOUNT, peer.clone())
            .clock(now)
            .connection(name)
            .stores(pending.clone(), replay.clone())
    };
    let federation = Federation::register(connection("staff-1")?, idp)?;
    let original = federation.saml.routes(success);
    let replacement = connection("staff-2")?.routes(success);
    let active = Arc::new(Mutex::new(Some(original.clone())));
    let app = tenant_routes({
        let active = active.clone();
        move |key: &'static str| {
            let active = active.clone();
            async move {
                match key {
                    "staff" => Ok(active
                        .lock()
                        .map_err(|_| AdapterError::Unavailable)?
                        .clone()),
                    "offline" => Err(AdapterError::Unavailable),
                    _ => Ok(None),
                }
            }
        }
    });
    let staff = app.clone().layer(Extension("staff"));
    let login = federation.start(&staff, LOGIN).await?;
    let form = federation.answer(&login)?;
    *active.lock().map_err(|_| "registry poisoned")? = None;
    for (key, expected) in [
        ("staff", StatusCode::NOT_FOUND),
        ("unknown", StatusCode::NOT_FOUND),
        ("offline", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let routes = app.clone().layer(Extension(key));
        let response = post(&routes, ACS, form.fields(), Some(&login.cookie)).await?;
        assert_eq!(response.status(), expected);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    *active.lock().map_err(|_| "registry poisoned")? = Some(replacement);
    let wrong = post(&staff, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    let right = post(&original, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(right.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[tokio::test]
async fn enabling_an_active_tenant_preserves_its_pending_login() -> TestResult {
    let federation = Federation::new()?;
    let tenants = saml_rs_axum::TenantRegistry::new();
    let app = tenants.routes().layer(Extension("staff"));
    assert_eq!(visit(&app, LOGIN).await?.status(), StatusCode::NOT_FOUND);
    assert!(tenants.insert("staff", federation.saml.routes(success))?);
    let login = federation.start(&app, LOGIN).await?;
    let form = federation.answer(&login)?;
    let other = Federation::new()?;
    assert!(!tenants.insert("staff", other.saml.routes(success))?);
    let response = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(tenants.remove("staff")?);
    assert_eq!(visit(&app, LOGIN).await?.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[test]
fn concurrent_refreshes_commit_each_revision_only_once() -> TestResult {
    let saml = Federation::new()?.saml;
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let refresh = |peer| {
        let saml = saml.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            saml.replace_identity_provider(2, peer)
        })
    };
    let bounded = refresh(diagnostics::peer()?);
    let unbounded = refresh(saml.identity_provider().clone());
    let won = bounded.join().map_err(|_| "bounded refresh panicked")??;
    assert_ne!(
        won,
        unbounded
            .join()
            .map_err(|_| "unbounded refresh panicked")??
    );
    assert_eq!(
        saml.current_identity_provider()
            .effective_valid_until()?
            .is_some(),
        won
    );
    Ok(())
}

#[tokio::test]
async fn failed_refresh_preserves_trust_only_until_effective_expiry() -> TestResult {
    let seconds = Arc::new(AtomicU64::new(0));
    let clock = seconds.clone();
    let idp = identity_provider()?;
    let saml = Saml::builder(MOUNT, descriptor(&idp)?)
        .on_error(|error| {
            assert!(matches!(error, AdapterError::Saml(cause) if matches!(
                cause.as_ref(), SamlError::TimeWindowInvalid {
                    field: saml_rs::error::TimeWindowField::MetadataValidUntil, ..
                }
            )));
            StatusCode::GONE.into_response()
        })
        .clock(move || now() + Duration::from_secs(clock.load(Ordering::SeqCst)))
        .in_memory()?;
    let tenants = saml_rs_axum::TenantRegistry::new();
    tenants.insert("alpha", saml.routes(success))?;
    let app = tenants.routes().layer(Extension("alpha"));
    let fed = Federation::register(saml.clone(), idp)?;
    let last = fed.start(&app, LOGIN).await?;
    let expired = fed.start(&app, LOGIN).await?;
    let peer = diagnostics::peer()?;
    assert!(saml.replace_identity_provider(1, peer.clone())?);
    seconds.store(60, Ordering::SeqCst);
    let foreign = IdentityProvider::builder("https://other.example.test/metadata")
        .sso_redirect("https://other.example.test/login")
        .credentials(idp_credentials())
        .build()?;
    let wrong = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://other.example.test/metadata")?,
        foreign.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    assert!(matches!(
        saml.replace_identity_provider(2, wrong),
        Err(AdapterError::Configuration(_))
    ));
    for (at, login, expected) in [
        (119, last, StatusCode::SEE_OTHER),
        (120, expired, StatusCode::GONE),
    ] {
        let form = fed.answer(&login)?;
        seconds.store(at, Ordering::SeqCst);
        let response = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
        assert_eq!(response.status(), expected);
        check_cleared(&response, &login.cookie)?;
    }
    assert_eq!(visit(&app, LOGIN).await?.status(), StatusCode::GONE);
    assert!(matches!(
        saml.replace_identity_provider(2, peer),
        Err(AdapterError::Configuration(_))
    ));
    assert!(saml.replace_identity_provider(2, descriptor(&fed.idp)?)?);
    fed.start(&app, LOGIN).await?;
    Ok(())
}
