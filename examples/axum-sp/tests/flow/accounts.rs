use super::*;
use axum_sp::{
    accounts::{Accounts, LinkedAccount},
    Tenant,
};

const TENANT: Tenant = Tenant("alpha");

fn link() -> TestResult<LinkedAccount> {
    Ok(LinkedAccount {
        id: 42,
        tenant: TENANT,
        issuer: EntityId::try_new(IDP_ENTITY_ID)?,
        name_id: NameId::persistent("opaque")?,
        active: true,
    })
}

async fn serving(accounts: Accounts) -> TestResult<Harness> {
    Harness::serving(|config, clock, replay| {
        Ok(axum_sp::prelinked_router(
            config,
            clock,
            replay,
            TENANT,
            accounts.clone(),
        )?)
    })
    .await
}

async fn refused(harness: &Harness, assertion: SsoAssertion, status: StatusCode) -> TestResult {
    let login = harness.start_login(None).await?;
    let fields = harness.respond(&login, assertion)?;
    let response = harness
        .post(paths::ACS, &fields, Some(&login.pending_cookie))
        .await?;
    assert_eq!(response.status(), status);
    assert_eq!(set_cookie(&response, "__Host-sp_session"), None);
    assert_eq!(harness.protected_page(&login.pending_cookie).await?, None);
    Ok(())
}

#[tokio::test]
async fn only_one_active_link_for_the_whole_identity_can_sign_in() -> TestResult {
    let account = link()?;
    let name = account.name_id.clone();
    let transient = NameId::generate_transient();
    let accounts = Accounts::in_memory([
        account,
        LinkedAccount {
            active: false,
            name_id: NameId::persistent("disabled")?,
            ..link()?
        },
        LinkedAccount {
            tenant: Tenant("beta"),
            name_id: NameId::persistent("other-tenant")?,
            ..link()?
        },
        LinkedAccount {
            issuer: EntityId::try_new("https://other.example.org")?,
            name_id: NameId::persistent("other-issuer")?,
            ..link()?
        },
        LinkedAccount {
            name_id: NameId::persistent("ambiguous")?,
            ..link()?
        },
        LinkedAccount {
            id: 43,
            name_id: NameId::persistent("ambiguous")?,
            ..link()?
        },
        LinkedAccount {
            name_id: transient.clone(),
            ..link()?
        },
    ]);
    let harness = serving(accounts).await?;
    let assertion = |id| {
        SsoAssertion::new(id, harness.start).attributes(Attributes::new([Attribute::text(
            "urn:oid:0.9.2342.19200300.100.1.3",
            [NAME_ID],
        )
        .with_name_format(AttributeNameFormat::Uri)]))
    };
    let cookie = harness.sign_in(assertion(name.clone())).await?;
    let page = harness
        .protected_page(&cookie)
        .await?
        .ok_or("missing session")?;
    assert!(page.contains("Local account: 42"));
    assert!(page.contains(NAME_ID));
    for id in [
        NameId::persistent("unknown")?,
        NameId::persistent("disabled")?,
        NameId::persistent("other-tenant")?,
        NameId::persistent("other-issuer")?,
        NameId::persistent("ambiguous")?,
        name.with_name_qualifier("https://other.example.org"),
        transient,
    ] {
        refused(&harness, assertion(id), StatusCode::FORBIDDEN).await?;
    }
    Ok(())
}

#[tokio::test]
async fn lookup_failure_cannot_create_a_session() -> TestResult {
    let (accounts, requests) = Accounts::channel();
    let harness = serving(accounts).await?;
    drop(requests);
    refused(
        &harness,
        SsoAssertion::new(link()?.name_id, harness.start),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await
}

#[tokio::test]
async fn logout_or_expiry_during_lookup_prevents_session_creation() -> TestResult {
    for logout in [true, false] {
        let (accounts, mut requests) = Accounts::channel();
        let harness = serving(accounts).await?;
        let account = link()?;
        let lifetime = Duration::from_secs(60);
        let assertion = SsoAssertion::new(account.name_id.clone(), harness.start)
            .session_not_on_or_after(harness.start + lifetime);
        let lookup = async {
            let reply = requests.recv().await.ok_or("no lookup")?;
            if logout {
                let request = harness
                    .idp
                    .service_provider(&harness.sp_descriptor)
                    .logout(&LogoutSubject::new(account.name_id.clone()))
                    .redirect()?;
                let url = Url::parse(request.outbound.redirect_url()?)?;
                let response = harness.get(&url[url::Position::BeforePath..], None).await?;
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
            } else {
                harness.set_clock(lifetime)?;
            }
            reply
                .send(Arc::from([account]))
                .map_err(|_| "lookup cancelled")?;
            Ok::<_, Box<dyn Error>>(())
        };
        tokio::try_join!(refused(&harness, assertion, StatusCode::FORBIDDEN), lookup)?;
    }
    Ok(())
}
