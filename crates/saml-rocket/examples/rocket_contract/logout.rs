use super::*;
use rocket::http::Header;
use saml_rs::{
    EndpointUrl, Inbound, LogoutBinding, LogoutSubject, ReplayPolicy, RespondSlo,
    SamlValidationContext, SessionIndex, SloEndpoint, StartSlo, SubordinateStatusCode,
};
use std::time::Duration;

const ORIGIN: &str = "http://localhost:14980";
const SLO: &str = "https://idp.example/federation/slo";

struct Federation {
    client: Client,
    events: Receiver<(Stage, Outcome)>,
    replies: Receiver<()>,
    idp: IdentityProvider,
    peer: SpDescriptor,
}

impl Federation {
    async fn new(binding: LogoutBinding, custom_reply: bool) -> ResultOf<Self> {
        let idp = IdentityProvider::builder(ISSUER)
            .sso_redirect(SSO)
            .slo_endpoint(SloEndpoint::new(binding, EndpointUrl::try_new(SLO)?))
            .credentials(idp_config(IDP)?.credentials().clone())
            .build()?;
        let state = sp_state(
            idp.metadata_xml(),
            0,
            LoginOptions::default().with_logout_binding(binding),
        )?;
        let (state, events) = observed(state);
        let (send, replies) = mpsc::channel();
        let state = if custom_reply {
            state.on_logout_complete(move |target| {
                let _ = send.send(());
                match target {
                    Some(redirect) => rocket::Either::Left(redirect),
                    None => rocket::Either::Right(RawHtml("<p>Goodbye</p>")),
                }
            })
        } else {
            state
        };
        let client = Client::tracked(sp_host(state, 14980)).await?;
        let peer = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ID)?,
            &sp_metadata(&client).await?,
            MetadataTrustPolicy::Unverified,
        )?;
        Ok(Self {
            client,
            idp,
            peer,
            events,
            replies,
        })
    }

    async fn pending(&self) -> ResultOf<(String, SessionIndex)> {
        let login = self.client.get("/saml/login").dispatch().await;
        let url = Url::parse(login.headers().get_one("Location").ok_or("missing login")?)?;
        let peer = self.idp.service_provider(&self.peer);
        let request = peer.receive_login(Duration::from_secs(120)).redirect(
            url.query().ok_or("no query")?,
            &mut InMemoryReplayCache::new(),
        )?;
        let response = peer
            .respond_login(
                &request,
                SsoAssertion::new(NameId::email_address(ALICE), SystemTime::now()),
            )
            .post()?;
        Ok((
            body(response.post_form()?.fields()),
            response.session_index().ok_or("no index")?.clone(),
        ))
    }

    async fn login(&self) -> ResultOf<(String, SessionIndex)> {
        let (data, index) = self.pending().await?;
        let response = submit(&self.client, "/saml/acs", &data).dispatch().await;
        Ok((
            response
                .cookies()
                .get("account")
                .ok_or("missing account")?
                .value()
                .to_owned(),
            index,
        ))
    }
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::NoCache)
}

#[rocket::async_test]
async fn signed_logout_only_revokes_targeted_sessions_and_blocks_matching_late_login(
) -> ResultOf<()> {
    let f = Federation::new(LogoutBinding::Redirect, true).await?;
    let (other, _) = f.login().await?;
    let (current, index) = f.login().await?;
    let (late, late_index) = f.pending().await?;
    let (unrelated, _) = f.pending().await?;
    let subject =
        LogoutSubject::new(NameId::email_address(ALICE)).with_session_indexes([index, late_index]);
    let start = f.idp.start_slo(
        &f.peer,
        &subject,
        StartSlo::redirect().relay_state(RelayState::try_new("signed")?),
    )?;
    let url = Url::parse(start.outbound.redirect_url()?)?;
    let path = &url[url::Position::BeforePath..];
    let client = &f.client;
    assert_eq!(
        client.head(path.to_owned()).dispatch().await.status(),
        Status::MethodNotAllowed
    );
    assert_eq!(
        client
            .get(path.replace("RelayState=signed", "RelayState=changed"))
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );
    assert_eq!(client.get("/account").dispatch().await.status(), Status::Ok);
    let result = client.get(path.to_owned()).dispatch().await;
    let reply = Url::parse(
        result
            .headers()
            .get_one("Location")
            .ok_or("missing reply")?,
    )?;
    f.idp.finish_slo(
        &f.peer,
        &start.pending,
        Inbound::redirect(reply.query().ok_or("missing response")?),
        validation(),
    )?;
    assert_eq!(
        client.get(path.to_owned()).dispatch().await.status(),
        Status::BadRequest
    );
    let sessions = client.rocket().state::<Sessions>().ok_or("missing store")?;
    assert!(!sessions.contains_key(&current)?);
    assert!(sessions.contains_key(&other)?);
    assert_eq!(sessions.completions(), 0);
    assert_eq!(f.replies.try_iter().count(), 0);
    assert_eq!(
        submit(client, "/saml/acs", &late).dispatch().await.status(),
        Status::BadRequest
    );
    assert_eq!(
        submit(client, "/saml/acs", &unrelated)
            .dispatch()
            .await
            .status(),
        Status::SeeOther
    );
    Ok(())
}

#[rocket::async_test]
async fn local_logout_reports_one_result_per_attempt() -> ResultOf<()> {
    #[post("/logout")]
    async fn revoke(start: LocalLogout<'_>) -> LogoutReply {
        start.revoke(|| Ok(None)).await
    }
    let (state, events) = observed(sp()?);
    let client = Client::tracked(
        rocket::build()
            .manage(state)
            .mount("/saml", routes![revoke]),
    )
    .await?;
    assert_eq!(
        client.post("/saml/logout").dispatch().await.status(),
        Status::Forbidden
    );
    assert_eq!(
        client
            .post("/saml/logout")
            .header(Header::new("Origin", ORIGIN))
            .dispatch()
            .await
            .status(),
        Status::SeeOther
    );
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [
            (Stage::Logout, Outcome::Failed),
            (Stage::Logout, Outcome::LocalLogout),
        ]
    );
    Ok(())
}

#[rocket::async_test]
async fn only_full_logout_returns_to_the_local_destination() -> ResultOf<()> {
    for (binding, options, status, custom_reply, expected, outcome) in [
        (
            LogoutBinding::Post,
            RespondSlo::post(),
            saml_rs::Status::success(),
            false,
            Status::SeeOther,
            Outcome::Verified,
        ),
        (
            LogoutBinding::Post,
            RespondSlo::post(),
            saml_rs::Status::success(),
            true,
            Status::SeeOther,
            Outcome::Verified,
        ),
        (
            LogoutBinding::Post,
            RespondSlo::post(),
            saml_rs::Status::success(),
            true,
            Status::Ok,
            Outcome::Verified,
        ),
        (
            LogoutBinding::SimpleSign,
            RespondSlo::simple_sign(),
            saml_rs::Status::success().with_subordinate(SubordinateStatusCode::partial_logout()),
            true,
            Status::Forbidden,
            Outcome::PartialLogout,
        ),
        (
            LogoutBinding::Post,
            RespondSlo::post(),
            saml_rs::Status::requester().with_request_denied(),
            true,
            Status::Forbidden,
            Outcome::PeerRefused,
        ),
    ] {
        let f = Federation::new(binding, custom_reply).await?;
        let (_, index) = f.login().await?;
        let client = &f.client;
        let sessions = client.rocket().state::<Sessions>().ok_or("missing store")?;
        let path = if expected == Status::Ok {
            "/saml/logout"
        } else {
            "/saml/logout?return_to=/goodbye"
        };
        let start = client
            .post(path)
            .header(Header::new("Origin", ORIGIN))
            .dispatch()
            .await;
        assert_eq!(
            start
                .cookies()
                .get("account")
                .ok_or("no deletion")?
                .max_age(),
            Some(rocket::time::Duration::ZERO)
        );
        let cookie = start
            .cookies()
            .iter()
            .find(|cookie| cookie.name().starts_with("__Host-saml_"))
            .ok_or("missing correlation")?
            .clone();
        assert_eq!(cookie.same_site(), Some(SameSite::None));
        assert_eq!(cookie.secure(), Some(true));
        let form = fields(start, SLO).await?;
        let input = if binding == LogoutBinding::Post {
            Inbound::post(form)
        } else {
            Inbound::simple_sign(form)
        };
        let request = f.idp.receive_slo(&f.peer, input, validation())?;
        assert_eq!(request.message().session_indexes(), [index]);
        assert_eq!(
            client.get("/account").dispatch().await.status(),
            Status::Unauthorized
        );
        let reply = f.idp.respond_slo(&f.peer, &request, &status, options)?;
        let data = body(reply.post_form()?.fields());
        assert_eq!(
            submit(client, "/saml/slo", &format!("{data}&SAMLRequest=bad"))
                .dispatch()
                .await
                .status(),
            Status::BadRequest
        );
        assert_eq!(sessions.completions(), 0);
        assert_eq!(f.replies.try_iter().count(), 0);
        let result = submit(client, "/saml/slo", &data).dispatch().await;
        assert_eq!(result.status(), expected);
        assert_eq!(
            result.headers().get_one("Location"),
            (expected == Status::SeeOther).then_some("http://localhost:14980/goodbye")
        );
        if outcome == Outcome::PeerRefused {
            assert!(result.headers().get_one("Set-Cookie").is_none());
            assert_eq!(
                result.into_string().await.as_deref(),
                Some("SAML request refused")
            );
        } else {
            let removal = result.cookies().get(cookie.name()).ok_or("no deletion")?;
            assert_eq!(removal.max_age(), Some(rocket::time::Duration::ZERO));
            assert_eq!(removal.secure(), Some(true));
            if expected == Status::Ok {
                assert_eq!(
                    result.into_string().await.as_deref(),
                    Some("<p>Goodbye</p>")
                );
            } else if outcome == Outcome::PartialLogout {
                assert_eq!(
                    result.into_string().await.as_deref(),
                    Some("Partial logout")
                );
            }
        }
        let completions = usize::from(outcome == Outcome::Verified);
        assert_eq!(sessions.completions(), completions);
        assert_eq!(
            f.replies.try_iter().count(),
            if custom_reply { completions } else { 0 }
        );
        assert_eq!(
            submit(client, "/saml/slo", &data)
                .cookie(cookie)
                .dispatch()
                .await
                .status(),
            Status::BadRequest
        );
        assert_eq!(sessions.completions(), completions);
        assert_eq!(f.replies.try_iter().count(), 0);
        assert_eq!(
            f.events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Login, Outcome::Started),
                (Stage::Acs, Outcome::Verified),
                (Stage::Logout, Outcome::Started),
                (Stage::Slo, Outcome::Failed),
                (Stage::Slo, outcome),
                (Stage::Slo, Outcome::CorrelationFailed),
            ]
        );
    }
    Ok(())
}

#[rocket::async_test]
async fn invalid_starts_preserve_access_but_peer_failure_keeps_the_account_revoked() -> ResultOf<()>
{
    let client = Client::tracked(sp_host(sp()?, 14980)).await?;
    let login = client.get("/saml/login").dispatch().await;
    let location = login.headers().get_one("Location").ok_or("missing login")?;
    let response = submit(
        &client,
        "/saml/acs",
        &signed_response(&client, location).await?,
    )
    .dispatch()
    .await;
    let account = response.cookies().get("account").ok_or("missing account")?;
    assert_eq!(
        client.post("/saml/logout").dispatch().await.status(),
        Status::Forbidden
    );
    for query in ["return_to=//example.org", "return_to=/one&return_to=/two"] {
        assert_eq!(
            client
                .post(format!("/saml/logout?{query}"))
                .header(Header::new("Origin", ORIGIN))
                .dispatch()
                .await
                .status(),
            Status::BadRequest
        );
        assert_eq!(client.get("/account").dispatch().await.status(), Status::Ok);
    }
    let result = client
        .post("/saml/logout")
        .header(Header::new("Origin", ORIGIN))
        .dispatch()
        .await;
    assert_eq!(result.status(), Status::BadRequest);
    assert_eq!(
        result
            .cookies()
            .get("account")
            .ok_or("no deletion")?
            .max_age(),
        Some(rocket::time::Duration::ZERO)
    );
    assert_eq!(
        result.into_string().await.as_deref(),
        Some("Federated logout failed")
    );
    assert_eq!(
        client
            .get("/account")
            .cookie(account.clone())
            .dispatch()
            .await
            .status(),
        Status::Unauthorized
    );
    Ok(())
}

#[rocket::async_test]
async fn redirect_routes_preserve_existing_host_post_and_head_handlers() -> ResultOf<()> {
    #[post("/slo")]
    fn custom_post() -> &'static str {
        "host"
    }
    #[rocket::head("/slo")]
    fn custom_head() -> Status {
        Status::NoContent
    }
    #[post("/saml/<op>?mode=debug")]
    fn debug_post(op: &str) -> String {
        op.to_owned()
    }
    let app = host(14980)
        .manage(sp()?)
        .mount("/saml", Sp::routes())
        .mount("/saml", routes![custom_post, custom_head])
        .mount("/", routes![debug_post]);
    let client = Client::tracked(app).await?;
    assert_eq!(
        client
            .post("/saml/test?mode=debug")
            .dispatch()
            .await
            .into_string()
            .await
            .as_deref(),
        Some("test")
    );
    assert_eq!(
        client
            .post("/saml/slo")
            .dispatch()
            .await
            .into_string()
            .await
            .as_deref(),
        Some("host")
    );
    assert_eq!(
        client.head("/saml/slo").dispatch().await.status(),
        Status::NoContent
    );
    Ok(())
}

#[rocket::async_test]
async fn login_only_group_omits_peer_logout() -> ResultOf<()> {
    let sp = Sp::with_login_options(
        "http://localhost:14980/saml",
        trusted_idp()?,
        sp_credentials(),
        LoginOptions::default().without_single_logout_service(),
    )?;
    let client = Client::tracked(sp_host(sp, 14980)).await?;
    let xml = sp_metadata(&client).await?;
    assert!(!xml.contains("SingleLogoutService"));
    assert!(xml.contains("http://localhost:14980/saml/acs"));
    for request in [client.get("/saml/slo"), client.post("/saml/slo")] {
        assert_eq!(request.dispatch().await.status(), Status::NotFound);
    }
    Ok(())
}
