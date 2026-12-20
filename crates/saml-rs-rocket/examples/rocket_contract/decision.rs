use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

type Lookup = rocket::tokio::sync::mpsc::Sender<rocket::tokio::sync::oneshot::Sender<NameId>>;

#[post("/post", data = "<request>")]
async fn lookup_account(
    request: IdpRequest,
    accounts: &State<Lookup>,
    calls: &State<Arc<AtomicUsize>>,
) -> Result<Delivery, Status> {
    request
        .decide_async(async |received| {
            calls.fetch_add(1, Ordering::Relaxed);
            if received.authentication() != saml_rs::MessageAuthentication::Authenticated {
                return Err(Status::Forbidden);
            }
            let (reply, account) = rocket::tokio::sync::oneshot::channel();
            accounts
                .send(reply)
                .await
                .map_err(|_| Status::ServiceUnavailable)?;
            let subject = account.await.map_err(|_| Status::ServiceUnavailable)?;
            Ok(SsoAssertion::new(subject, SystemTime::now()).into())
        })
        .await
}

#[rocket::async_test]
async fn account_lookup_keeps_the_original_tenant_after_rotation() -> ResultOf<()> {
    use saml_rs_rocket::TenantRegistry;
    let tenants = TenantRegistry::default();
    let provider = |acs: &str| {
        ServiceProvider::builder(format!("{SP}/metadata"))
            .acs_post(acs)
            .credentials(sp_credentials())
            .build()
    };
    let install = |sp: &ServiceProvider| -> ResultOf<()> {
        let idp = Idp::new(idp_config(IDP)?, descriptor(sp.metadata_xml())?)?;
        tenants.insert("/federation", Arc::new(idp))?;
        Ok(())
    };
    let sp = provider(&format!("{SP}/acs"))?;
    install(&sp)?;
    let (accounts, mut lookups) =
        rocket::tokio::sync::mpsc::channel::<rocket::tokio::sync::oneshot::Sender<NameId>>(1);
    let calls = Arc::new(AtomicUsize::new(0));
    let client = Client::tracked(
        rocket::build()
            .manage(tenants.resolver())
            .manage(accounts)
            .manage(calls.clone())
            .mount("/federation", routes![lookup_account]),
    )
    .await?;
    let peer = trusted_idp()?;
    let mut policy = saml_rs::SpValidationPolicy::default();
    policy.authn_request_signing = saml_rs::AuthnRequestSigningPolicy::DoNotSign;
    let unsigned = ServiceProvider::builder(format!("{SP}/metadata"))
        .acs_post(format!("{SP}/acs"))
        .validation(policy)
        .build()?;
    let refused = unsigned.identity_provider(&peer).login().post()?;
    let response = client
        .post("/federation/post")
        .header(ContentType::Form)
        .body(body(refused.outbound.post_form()?.fields()))
        .dispatch()
        .await;
    fields(response, &format!("{SP}/acs")).await?;
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let start = sp.identity_provider(&peer).login().post()?;
    let dispatch = client
        .post("/federation/post")
        .header(ContentType::Form)
        .body(body(start.outbound.post_form()?.fields()))
        .dispatch();
    let rotate = async {
        let reply = lookups.recv().await.ok_or("missing lookup")?;
        install(&provider("http://remote.example/acs")?)?;
        reply
            .send(NameId::email_address(ALICE))
            .map_err(|_| "cancelled lookup")?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (response, rotated) =
        rocket::tokio::time::timeout(std::time::Duration::from_secs(5), async {
            rocket::tokio::join!(dispatch, rotate)
        })
        .await?;
    rotated?;
    let fields = fields(response, &format!("{SP}/acs")).await?;
    sp.identity_provider(&peer)
        .finish_login(&start.pending)
        .post(fields, &mut InMemoryReplayCache::new())?;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    lookups.close();
    let invalid = provider("http://remote.example/acs")?
        .identity_provider(&peer)
        .login()
        .post()?;
    let response = client
        .post("/federation/post")
        .header(ContentType::Form)
        .body(body(invalid.outbound.post_form()?.fields()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::InternalServerError);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    Ok(())
}
