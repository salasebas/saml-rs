use super::*;
use saml_rs::{AcsEndpoint, SpConfig, StartSso, X509Credential};

fn publisher() -> X509Credential {
    X509Credential::new(
        CertificatePem::new(include_str!("../../../../tests/fixtures/key/idp/cert.cer")),
        PrivateKeyPem::new(include_str!(
            "../../../../tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
        )),
    )
}

#[tokio::test]
async fn signed_metadata_rollover_applies_current_trust_to_pending_logins() -> TestResult {
    let publisher = publisher();
    let pins = [publisher.certificate().clone()];
    let old_key = CertificatePem::new(include_str!(
        "../../../../examples/axum-sp/keys/keycloak-realm-cert.pem"
    ));
    let new_keys = Credentials::signing(
        CertificatePem::new(include_str!(
            "../../../../examples/axum-sp/keys/sp-cert.pem"
        )),
        PrivateKeyPem::new(include_str!("../../../../examples/axum-sp/keys/sp-key.pem")),
    );
    let pending = MemoryStore::new(10);
    let replay = Arc::new(Mutex::new(InMemoryReplayCache::with_clock(now)));
    let authenticate = |idp: &IdentityProvider| -> TestResult<IdpDescriptor> {
        let signed = idp.signed_metadata_xml(&publisher)?;
        Ok(IdpDescriptor::from_signed_metadata(IDP, &signed, &pins)?)
    };
    let old = identity_provider()?;
    let initial = Saml::builder(MOUNT, authenticate(&old)?)
        .sign_metadata(publisher.clone())
        .on_error(|error| {
            assert!(matches!(error, saml_rs_axum::Error::Saml(cause)
                if matches!(cause.as_ref(), SamlError::SignatureVerification { .. })));
            StatusCode::FORBIDDEN.into_response()
        })
        .connection("alpha")
        .clock(now)
        .stores(pending, replay)?;
    let beta = provider_with(Credentials::default().with_signing_credential(publisher.clone()))?;
    let second = Saml::builder(MOUNT, authenticate(&beta)?)
        .connection("beta")
        .clock(now)
        .in_memory()?;
    let tenants = saml_rs_axum::TenantRegistry::new();
    tenants.insert("alpha", initial.routes(success))?;
    tenants.insert("beta", second.routes(success))?;
    let first = tenants.routes().layer(axum::Extension("alpha"));
    let other = tenants.routes().layer(axum::Extension("beta"));
    let xml = body(visit(&first, "/saml/metadata").await?).await?;
    let sp = SpDescriptor::from_signed_metadata(SP, &xml, &pins)?;
    assert!(matches!(
        SpDescriptor::from_signed_metadata(SP, &xml, std::slice::from_ref(&old_key)),
        Err(SamlError::SignatureVerification { .. })
    ));
    let federation = Federation {
        saml: initial,
        idp: old,
        sp,
    };
    let rotating = provider_with(
        new_keys
            .clone()
            .with_additional_signing_certificate(old_key),
    )?;
    let current = provider_with(new_keys)?;
    let finish = async |receiver: &Router,
                        issuer: &IdentityProvider,
                        login: BrowserLogin,
                        expected: StatusCode|
           -> TestResult {
        let response = issuer
            .service_provider(&federation.sp)
            .respond_login(&login.request, SsoAssertion::new(account("alice"), now()))
            .post()?;
        let result = post(
            receiver,
            ACS,
            response.post_form()?.fields(),
            Some(&login.cookie),
        )
        .await?;
        assert_eq!(result.status(), expected);
        check_cleared(&result, &login.cookie)
    };
    let accepted = StatusCode::SEE_OTHER;
    let refused = StatusCode::FORBIDDEN;
    let start = || federation.start(&first, LOGIN);
    finish(&first, &federation.idp, start().await?, accepted).await?;
    let beta_login = federation.start(&other, LOGIN).await?;
    let overlap_login = start().await?;
    let retired_login = start().await?;
    let next_login = start().await?;
    let saml = &federation.saml;
    assert!(saml.replace_identity_provider(1, authenticate(&rotating)?)?);
    finish(&first, &federation.idp, overlap_login, accepted).await?;
    finish(&first, &rotating, start().await?, accepted).await?;

    assert!(saml.replace_identity_provider(2, authenticate(&current)?)?);
    assert!(!saml.replace_identity_provider(1, authenticate(&rotating)?)?);
    finish(&first, &federation.idp, retired_login, refused).await?;
    finish(&first, &current, next_login, accepted).await?;
    finish(&first, &beta, start().await?, refused).await?;
    finish(&other, &beta, beta_login, accepted).await?;
    Ok(())
}

#[test]
fn logout_and_artifact_resolution_each_require_signing_credentials_at_startup() -> TestResult {
    use saml_rs::LogoutBinding;
    use saml_rs_axum::Error as AdapterError;

    let peer = descriptor(&identity_provider()?)?;
    let builder = || Saml::builder(MOUNT, peer.clone());
    builder().in_memory()?;
    for connection in [
        builder().slo(LogoutBinding::Redirect),
        builder().artifact(|_| async { Err(AdapterError::Unavailable) }),
    ] {
        assert!(matches!(
            connection.in_memory(),
            Err(AdapterError::Configuration(_))
        ));
    }
    Ok(())
}

#[test]
fn a_peer_cannot_enable_request_artifacts_on_the_login_route() -> TestResult {
    use saml_rs::{SsoEndpoint, SsoRequestBinding};

    let idp = IdentityProvider::builder(IDP)
        .sso_post("https://idp.example.test/post")
        .sso_endpoint(SsoEndpoint::artifact("https://idp.example.test/requests")?)
        .credentials(idp_credentials())
        .build()?;
    let peer = descriptor(&idp)?;
    let build = |binding| {
        Saml::builder(MOUNT, peer.clone())
            .login_binding(binding)
            .in_memory()
    };
    build(SsoRequestBinding::Post)?;
    assert!(matches!(
        build(SsoRequestBinding::Artifact),
        Err(saml_rs_axum::Error::Configuration(_))
    ));
    Ok(())
}

#[test]
fn a_registered_but_unselected_consumer_cannot_receive_default_logins() -> TestResult {
    let peer = descriptor(&identity_provider()?)?;
    let legacy = AcsEndpoint::post("https://other.example.test/acs")?.with_index(0);
    let mounted = AcsEndpoint::post(format!("{MOUNT}/acs"))?.with_index(1);
    let config = |first, second| -> TestResult<SpConfig> {
        Ok(ServiceProvider::builder(SP)
            .acs_endpoint(first)
            .acs_endpoint(second)
            .build_config()?)
    };
    for bad in [
        config(legacy.clone(), mounted.clone())?,
        config(mounted.clone(), legacy.clone().with_default())?,
    ] {
        assert!(matches!(
            Saml::from_config(MOUNT, bad, peer.clone()).in_memory(),
            Err(saml_rs_axum::Error::Configuration(_))
        ));
    }
    let good = config(legacy, mounted.with_default())?;
    Saml::from_config(MOUNT, good, peer).in_memory()?;
    Ok(())
}

#[tokio::test]
async fn advanced_options_preserve_adapter_correlation_and_omit_the_policy() -> TestResult {
    let federation = Federation::new()?;
    let supplied = RelayState::try_new("client-value")?;
    let response = federation
        .saml
        .login()
        .send_with_options(
            StartSso::redirect()
                .omit_name_id_policy()
                .relay_state(supplied.clone()),
        )
        .await?;
    let login = BrowserLogin {
        cookie: browser_cookie(&response)?,
        request: federation.receive(&response)?,
    };
    assert!(login.request.message().name_id_policy().is_none());
    assert_ne!(login.request.relay_state(), Some(&supplied));
    let form = federation.answer(&login)?;
    let app = Router::new().route(ACS, federation.saml.acs(success));
    let result = post(&app, ACS, form.fields(), Some(&login.cookie)).await?;
    assert_eq!(result.status(), StatusCode::SEE_OTHER);
    Ok(())
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "requires SAML_RS_REDIS_URL pointing to a test database"]
async fn another_replica_finishes_a_login_after_the_initiating_worker_exits() -> TestResult {
    use saml_rs_axum::RedisStore;

    let url = std::env::var("SAML_RS_REDIS_URL")?;
    let namespace = format!("saml-axum-restart-{:016x}", getrandom::u64()?);
    let idp = identity_provider()?.with_clock(SystemTime::now);
    let peer = descriptor(&idp)?;
    let replica = || -> TestResult<Saml> {
        let store = RedisStore::new(&url, &namespace, 8)?;
        Ok(Saml::builder(MOUNT, peer.clone()).stores(store.clone(), store)?)
    };
    let federation = Federation::register(replica()?, idp)?;
    let login = federation
        .start(&federation.saml.routes(success), LOGIN)
        .await?;
    let response = federation
        .idp
        .service_provider(&federation.sp)
        .respond_login(
            &login.request,
            SsoAssertion::new(account("alice"), SystemTime::now()),
        )
        .post()?;
    drop(federation);
    let fields = response.post_form()?.fields();
    let result = post(
        &replica()?.routes(success),
        ACS,
        fields,
        Some(&login.cookie),
    )
    .await?;
    assert_eq!(result.status(), StatusCode::SEE_OTHER);
    let retry = post(
        &replica()?.routes(success),
        ACS,
        fields,
        Some(&login.cookie),
    )
    .await?;
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn simple_sign_callbacks_verify_the_binding_without_exposing_default_login() -> TestResult {
    use saml_rs::SsoResponseBinding::SimpleSign;

    let idp = identity_provider()?;
    let builder = || -> TestResult<_> { Ok(Saml::builder(MOUNT, descriptor(&idp)?).clock(now)) };
    let disabled = builder()?.in_memory()?;
    assert!(matches!(
        disabled.acs_for::<_, _, ()>(SimpleSign, success),
        Err(saml_rs_axum::Error::Configuration(_))
    ));
    let saml = builder()?.allow_simple_sign().in_memory()?;
    let app = Router::new().route("/saml/simple-sign", saml.acs_for(SimpleSign, success)?);
    assert_eq!(visit(&app, LOGIN).await?.status(), StatusCode::NOT_FOUND);
    let federation = Federation::register(saml, idp)?;
    for expected in [StatusCode::OK, StatusCode::SEE_OTHER] {
        let start = federation
            .saml
            .login()
            .send(|login| login.response_binding(SimpleSign).redirect())
            .await?;
        let header = start.headers()[header::SET_COOKIE].to_str()?;
        assert!(header.starts_with("__Host-"));
        assert!(header.contains("Path=/;"));
        let (cookie, _) = header.split_once(';').ok_or("missing cookie attributes")?;
        let request = federation.receive(&start)?;
        let answer = federation
            .idp
            .service_provider(&federation.sp)
            .respond_login(&request, SsoAssertion::new(account("alice"), now()))
            .simple_sign()?;
        let form = answer.post_form()?;
        assert_eq!(form.action().as_str(), format!("{MOUNT}/simple-sign"));
        let mut fields = form.fields().to_vec();
        if expected == StatusCode::OK {
            let signature = fields
                .iter_mut()
                .find(|f| f.name() == "Signature")
                .ok_or("missing signature")?;
            *signature = FormField::new("Signature", STANDARD.encode([0; 256]));
        }
        let response = post(&app, "/saml/simple-sign", &fields, Some(cookie)).await?;
        assert_eq!(response.status(), expected);
    }
    Ok(())
}
