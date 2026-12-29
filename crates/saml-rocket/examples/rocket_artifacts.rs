//! In-memory Rocket clients only. The host simulates a trusted SOAP channel.
#[path = "../../saml-web/examples/artifacts/flow.rs"]
mod flow;

use rocket::{
    get,
    http::{ContentType, CookieJar, Status},
    local::asynchronous::{Client, LocalResponse},
    post, routes, State,
};
use saml_rocket::{
    Delivery, Idp, IdpRequest, MemoryStore, SoapRequest, SoapResponse, Sp, VerifiedLogin,
};
use saml_rs::{NameId, SsoAssertion, SsoOutcome};
use std::time::SystemTime;
use url::Url;

type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;

#[get("/start?<form>")]
async fn start(sp: &State<Sp>, jar: &CookieJar<'_>, form: bool) -> Result<Delivery, Status> {
    sp.login_async(jar, "/account", flow::start(form)).await
}

#[rocket::head("/artifact")]
fn artifact_head() -> Status {
    Status::MethodNotAllowed
}

#[get("/artifact")]
fn acs(login: VerifiedLogin) -> rocket::response::Redirect {
    login.redirect()
}

#[post("/artifact", data = "<login>")]
fn acs_form(login: VerifiedLogin) -> rocket::response::Redirect {
    login.redirect()
}

#[get("/artifact")]
fn sso(request: IdpRequest, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    request.decide(|login| {
        if jar.get("decline").is_some() {
            return login.respond(SsoOutcome::request_denied());
        }
        login.respond(SsoOutcome::Success(SsoAssertion::new(
            NameId::email_address("alice@example.org"),
            SystemTime::now(),
        )))
    })
}

#[post("/artifact", data = "<request>")]
fn sso_form(request: IdpRequest, jar: &CookieJar<'_>) -> Result<Delivery, Status> {
    sso(request, jar)
}

#[post("/resolve", data = "<request>")]
async fn resolve_request(sp: &State<Sp>, request: SoapRequest) -> Result<SoapResponse, Status> {
    let peer = flow::idp_peer().map_err(|_| Status::Forbidden)?;
    sp.answer(peer, request).await
}

#[post("/resolve", data = "<request>")]
async fn resolve_response(idp: &State<Idp>, request: SoapRequest) -> Result<SoapResponse, Status> {
    idp.answer(request).await
}

async fn clients(case: flow::Case, form: bool) -> ResultOf<(Client, Client)> {
    let f = flow::setup(case, form)?;
    let sp = Sp::with_artifacts(flow::SP, f.idp, f.credentials, f.options, f.sp_artifacts)?
        .with_stores(MemoryStore::new(16), flow::login_replay());
    let idp = Idp::with_artifacts(f.config, f.sp, f.idp_artifacts)?
        .with_replay_cache(flow::login_replay());
    mount(sp, idp).await
}

async fn mount(sp: Sp, idp: Idp) -> ResultOf<(Client, Client)> {
    let sp = Client::tracked(rocket::build().manage(sp).mount("/sp", Sp::routes()).mount(
        "/sp",
        routes![start, artifact_head, acs, acs_form, resolve_request],
    ))
    .await?;
    let idp = Client::tracked(
        rocket::build()
            .manage(idp)
            .mount("/idp", Idp::routes())
            .mount(
                "/idp",
                routes![artifact_head, sso, sso_form, resolve_response],
            ),
    )
    .await?;
    Ok((sp, idp))
}

async fn fields(response: LocalResponse<'_>, form: bool) -> ResultOf<String> {
    if form {
        return flow::form(&response.into_string().await.ok_or("missing form")?);
    }
    let url = Url::parse(
        response
            .headers()
            .get_one("Location")
            .ok_or("missing redirect")?,
    )?;
    Ok(url.query().ok_or("missing artifact")?.to_owned())
}

async fn deliver<'a>(
    client: &'a Client,
    path: &'static str,
    body: &str,
    form: bool,
) -> LocalResponse<'a> {
    if form {
        client
            .post(path)
            .header(ContentType::Form)
            .body(body)
            .dispatch()
            .await
    } else {
        client.get(format!("{path}?{body}")).dispatch().await
    }
}

async fn run(form: bool) -> ResultOf<()> {
    let (sp, idp) = clients(flow::Case::Success, form).await?;
    let request = fields(
        sp.get(format!("/sp/start?form={form}")).dispatch().await,
        form,
    )
    .await?;
    if !form {
        assert_eq!(
            idp.head(format!("/idp/artifact?{request}"))
                .dispatch()
                .await
                .status(),
            Status::MethodNotAllowed
        );
    }
    let response = fields(deliver(&idp, "/idp/artifact", &request, form).await, form).await?;
    if !form {
        assert_eq!(
            sp.head(format!("/sp/artifact?{response}"))
                .dispatch()
                .await
                .status(),
            Status::MethodNotAllowed
        );
    }
    let login = deliver(&sp, "/sp/artifact", &response, form).await;
    assert_eq!(
        login.headers().get_one("Location"),
        Some("https://sp.example/account")
    );
    assert_eq!(
        deliver(&idp, "/idp/artifact", &request, form)
            .await
            .status(),
        Status::BadRequest
    );
    assert_eq!(
        deliver(&sp, "/sp/artifact", &response, form).await.status(),
        Status::Forbidden
    );
    Ok(())
}

async fn failures() -> ResultOf<()> {
    for case in [flow::Case::WrongPeer, flow::Case::Expired] {
        let (sp, idp) = clients(case, false).await?;
        let request = fields(sp.get("/sp/start?form=false").dispatch().await, false).await?;
        assert_eq!(
            deliver(&idp, "/idp/artifact", &request, false)
                .await
                .status(),
            Status::BadRequest
        );
    }
    let (sp, idp) = clients(flow::Case::Unavailable, true).await?;
    let request = fields(sp.get("/sp/start?form=true").dispatch().await, true).await?;
    let response = fields(deliver(&idp, "/idp/artifact", &request, true).await, true).await?;
    assert_eq!(
        deliver(&sp, "/sp/artifact", &response, true).await.status(),
        Status::BadRequest
    );
    Ok(())
}

#[rocket::main]
async fn main() -> ResultOf<()> {
    run(false).await?;
    run(true).await?;
    failures().await
}

#[cfg(all(
    test,
    any(
        feature = "crypto-bergshamra",
        feature = "crypto-rustcrypto",
        feature = "crypto-aws-lc",
        feature = "crypto-fips"
    )
))]
mod tests {
    use super::*;

    #[rocket::async_test]
    async fn artifacts_are_single_use_in_both_directions() -> ResultOf<()> {
        run(false).await?;
        run(true).await
    }

    #[rocket::async_test]
    async fn signed_denial_resolves_without_a_session() -> ResultOf<()> {
        use saml_rocket::{Outcome, Stage};
        let f = flow::setup(flow::Case::Success, false)?;
        let (send, events) = std::sync::mpsc::channel();
        let sp = Sp::with_artifacts(flow::SP, f.idp, f.credentials, f.options, f.sp_artifacts)?
            .on_event(move |event| {
                let _ = send.send((event.stage, event.outcome));
            });
        let idp = Idp::with_artifacts(f.config, f.sp, f.idp_artifacts)?;
        let (sp, idp) = mount(sp, idp).await?;
        let request = fields(sp.get("/sp/start?form=false").dispatch().await, false).await?;
        let refusal = idp
            .get(format!("/idp/artifact?{request}"))
            .cookie(rocket::http::Cookie::new("decline", "1"))
            .dispatch()
            .await;
        let response = fields(refusal, false).await?;
        let result = deliver(&sp, "/sp/artifact", &response, false).await;
        assert_eq!(result.status(), Status::Forbidden);
        assert!(result.headers().get_one("Location").is_none());
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [
                (Stage::Login, Outcome::Started),
                (Stage::Acs, Outcome::PeerRefused),
            ]
        );
        Ok(())
    }

    #[rocket::async_test]
    async fn a_full_request_store_refuses_to_start_a_login() -> ResultOf<()> {
        use saml_rs::SsoResponseBinding::Post;
        let f = flow::setup(flow::Case::Success, false)?;
        let setup = saml_rocket::SpSetup::new(f.credentials).artifacts(flow::full_request_store()?);
        let sp = Sp::from_config(flow::SP, f.idp, setup)?;
        let client = Client::tracked(rocket::build()).await?;
        let start = flow::start(false).response_binding(Post);
        assert!(matches!(
            sp.login_async(&client.cookies(), "/account", start).await,
            Err(status) if status == Status::ServiceUnavailable
        ));
        Ok(())
    }

    #[post("/acs", data = "<login>")]
    fn acs_post(login: VerifiedLogin) -> rocket::response::Redirect {
        login.redirect()
    }

    fn closed() -> saml_rs::SamlError {
        saml_rs::SamlError::Invalid("the exchange ended".into())
    }

    #[rocket::async_test]
    async fn a_waiting_resolution_leaves_the_slot_of_other_logins() -> ResultOf<()> {
        use std::sync::{mpsc, Mutex};
        let f = flow::setup(flow::Case::Success, false)?;
        let (started, mut waiting) = rocket::tokio::sync::mpsc::channel(1);
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let artifacts = f.sp_artifacts.resolve_responses(move |_| {
            started.try_send(()).map_err(|_| closed())?;
            let _ = released.lock().map_err(|_| closed())?.recv();
            Err(closed())
        });
        let setup = saml_rocket::SpSetup::new(f.credentials)
            .artifacts(artifacts)
            .concurrency(1);
        let sp = Sp::from_config(flow::SP, f.idp, setup)?;
        let idp = Idp::with_artifacts(f.config, f.sp, f.idp_artifacts)?;
        let sp = Client::tracked(
            rocket::build()
                .manage(sp)
                .mount("/sp", routes![start, acs, acs_post]),
        )
        .await?;
        let idp = Client::tracked(rocket::build().manage(idp).mount("/idp", routes![sso])).await?;
        let request = fields(sp.get("/sp/start?form=false").dispatch().await, false).await?;
        let issued = deliver(&idp, "/idp/artifact", &request, false).await;
        let response = fields(issued, false).await?;
        let (held, others) =
            rocket::futures::future::join(deliver(&sp, "/sp/artifact", &response, false), async {
                rocket::tokio::time::timeout(std::time::Duration::from_secs(10), waiting.recv())
                    .await?
                    .ok_or("resolution did not start")?;
                let login = sp
                    .post("/sp/acs")
                    .header(ContentType::Form)
                    .body("SAMLResponse=response&RelayState=unknown")
                    .dispatch()
                    .await
                    .status();
                let artifact = deliver(&sp, "/sp/artifact", &response, false)
                    .await
                    .status();
                drop(release);
                ResultOf::Ok((login, artifact))
            })
            .await;
        assert_eq!(others?, (Status::BadRequest, Status::ServiceUnavailable));
        assert_eq!(held.status(), Status::BadRequest);
        Ok(())
    }

    #[rocket::async_test]
    async fn failed_resolution_stops_login() -> ResultOf<()> {
        failures().await
    }

    #[rocket::async_test]
    async fn metadata_advertises_the_mounted_artifact_endpoints() -> ResultOf<()> {
        let (sp, idp) = clients(flow::Case::Success, false).await?;
        for (client, path, base, service) in [
            (&sp, "/sp/metadata", flow::SP, "AssertionConsumerService"),
            (&idp, "/idp/metadata", flow::IDP, "SingleSignOnService"),
        ] {
            let xml = client
                .get(path)
                .dispatch()
                .await
                .into_string()
                .await
                .ok_or("missing metadata")?;
            let document = roxmltree::Document::parse(&xml)?;
            for (name, binding, leaf) in [
                (service, "HTTP-Artifact", "artifact"),
                ("ArtifactResolutionService", "SOAP", "resolve"),
            ] {
                let uri = format!("urn:oasis:names:tc:SAML:2.0:bindings:{binding}");
                let location = format!("{base}/{leaf}");
                assert!(
                    document.descendants().any(|node| node.has_tag_name(name)
                        && node.attribute("Binding") == Some(uri.as_str())
                        && node.attribute("Location") == Some(location.as_str())),
                    "missing {name} at {location}"
                );
            }
        }
        Ok(())
    }

    #[rocket::async_test]
    async fn soap_routes_reject_forms_and_return_xml_faults() -> ResultOf<()> {
        let (sp, idp) = clients(flow::Case::Success, false).await?;
        for (client, path) in [(&sp, "/sp/resolve"), (&idp, "/idp/resolve")] {
            let wrong = client.post(path).header(ContentType::Form).dispatch().await;
            assert_eq!(wrong.status(), Status::UnsupportedMediaType);
            let fault = client
                .post(path)
                .header(ContentType::XML)
                .body("<invalid/>")
                .dispatch()
                .await;
            assert_eq!(fault.status(), Status::InternalServerError);
            assert!(fault.content_type().is_some_and(|ct| ct.is_xml()));
            assert!(fault
                .into_string()
                .await
                .ok_or("missing SOAP fault")?
                .contains("Fault"));
        }
        Ok(())
    }
}
