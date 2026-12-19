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
