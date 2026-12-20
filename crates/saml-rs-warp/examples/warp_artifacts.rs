//! Exercise both artifact bindings with in-memory SOAP transports and a fixed account.
#[path = "../../saml-rs-web/examples/artifacts/flow.rs"]
mod flow;

use flow::Case;
use saml_rs::{NameId, SsoAssertion, SsoOutcome};
use saml_rs_warp::{Idp, Sp};
use std::{sync::Arc, time::SystemTime};
use warp::{
    http::{header, Response, StatusCode},
    test::{request, RequestBuilder},
    Filter,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn roles(case: Case, post: bool) -> Result<(Arc<Sp>, Arc<Idp>)> {
    let f = flow::setup(case, post)?;
    let sp = Sp::with_artifacts(
        flow::SP.parse()?,
        f.idp,
        f.credentials,
        f.options,
        f.sp_artifacts,
    )?;
    let idp = Idp::with_artifacts(flow::IDP.parse()?, f.config, f.sp, f.idp_artifacts)?;
    Ok((Arc::new(sp), Arc::new(idp)))
}

fn deliver(
    response: &Response<impl AsRef<[u8]>>,
    path: &str,
    post: bool,
) -> Result<RequestBuilder> {
    if post {
        assert_eq!(response.status(), StatusCode::OK);
        let body = flow::form(std::str::from_utf8(response.body().as_ref())?)?;
        Ok(request()
            .method("POST")
            .path(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body))
    } else {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let url = url::Url::parse(response.headers()[header::LOCATION].to_str()?)?;
        assert_eq!(url.path(), path);
        Ok(request().path(&url[url::Position::BeforePath..]))
    }
}

async fn login(case: Case, post: bool) -> Result {
    let (sp, idp) = roles(case, post)?;
    let app = warp::path("sp")
        .and(
            sp.login_with(flow::start(post))
                .or(sp.resolve())
                .or(sp.artifact_acs(|login| async move {
                    assert_eq!(login.session().name_id_value(), Some("alice@example.org"));
                    login.redirect()
                })?),
        )
        .or(warp::any().map(|| "fallback"));
    let issuer = warp::path("idp")
        .and(idp.resolve().or(idp.sso(|_, _| async {
            SsoOutcome::Success(SsoAssertion::new(
                NameId::email_address("alice@example.org"),
                SystemTime::now(),
            ))
        })))
        .or(warp::any().map(|| "fallback"));
    let start = request()
        .path("/sp/login?return_to=/account")
        .reply(&app)
        .await;
    let cookie = start.headers()[header::SET_COOKIE]
        .to_str()?
        .split_once(';')
        .ok_or("missing cookie")?
        .0;
    let send = || deliver(&start, "/idp/artifact", post);
    let response = send()?.reply(&issuer).await;
    if matches!(case, Case::WrongPeer | Case::Expired) {
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        return Ok(());
    }
    let callback = || deliver(&response, "/sp/artifact", post);
    assert_eq!(
        callback()?.reply(&app).await.status(),
        StatusCode::FORBIDDEN
    );
    let result = callback()?.header(header::COOKIE, cookie).reply(&app).await;
    if matches!(case, Case::Unavailable) {
        assert!(result.status().is_client_error() || result.status().is_server_error());
        return Ok(());
    }
    assert_eq!(result.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        result.headers()[header::LOCATION],
        "https://sp.example/account"
    );
    assert_eq!(send()?.reply(&issuer).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        callback()?
            .header(header::COOKIE, cookie)
            .reply(&app)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    println!(
        "{} {}",
        result.status(),
        result.headers()[header::LOCATION].to_str()?
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result {
    for post in [false, true] {
        login(Case::Success, post).await?;
    }
    for case in [Case::Expired, Case::WrongPeer, Case::Unavailable] {
        login(case, false).await?;
    }
    Ok(())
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

    #[test]
    fn artifact_login() -> Result {
        main()
    }

    #[tokio::test]
    async fn metadata_publishes_both_artifact_directions() -> Result {
        let (sp, idp) = roles(Case::Success, false)?;
        for (base, filter, service) in [
            (flow::SP, sp.metadata(), "AssertionConsumerService"),
            (flow::IDP, idp.metadata(), "SingleSignOnService"),
        ] {
            let response = request().path("/metadata").reply(&filter).await;
            let metadata = roxmltree::Document::parse(std::str::from_utf8(response.body())?)?;
            for (name, binding, leaf) in [
                (service, "HTTP-Artifact", "artifact"),
                ("ArtifactResolutionService", "SOAP", "resolve"),
            ] {
                let location = format!("{base}/{leaf}");
                let uri = format!("urn:oasis:names:tc:SAML:2.0:bindings:{binding}");
                assert!(
                    metadata.descendants().any(|node| node.has_tag_name(name)
                        && node.attribute("Location") == Some(location.as_str())
                        && node.attribute("Binding") == Some(uri.as_str())),
                    "{location}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn matched_paths_never_fall_through() -> Result {
        let (sp, idp) = roles(Case::Success, false)?;
        let app = warp::path("sp")
            .and(
                sp.resolve()
                    .or(sp.artifact_acs(|login| async move { login.redirect() })?),
            )
            .or(warp::path("idp").and(
                idp.resolve()
                    .or(idp.sso(|_, _| async { SsoOutcome::request_denied() })),
            ))
            .or(warp::any().map(|| "fallback"));
        for path in [
            "/sp/resolve",
            "/idp/resolve",
            "/sp/artifact",
            "/idp/artifact",
        ] {
            let response = request().method("PUT").path(path).reply(&app).await;
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        }
        let soap = |path: &str| {
            request()
                .method("POST")
                .path(path)
                .header(header::CONTENT_TYPE, "text/xml")
                .body("<invalid/>")
        };
        assert_eq!(
            soap("/sp/resolve").reply(&app).await.status(),
            StatusCode::FORBIDDEN
        );
        let fault = soap("/sp/resolve")
            .extension(flow::idp_peer()?)
            .reply(&app)
            .await;
        assert_eq!(fault.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(fault.headers()[header::CONTENT_TYPE]
            .to_str()?
            .starts_with("text/xml"));
        assert!(std::str::from_utf8(fault.body())?.contains("Fault"));
        assert_eq!(
            soap("/sp/resolve")
                .extension(flow::idp_peer()?)
                .header(header::CONTENT_ENCODING, "gzip")
                .reply(&app)
                .await
                .status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            soap("/idp/resolve")
                .body(vec![0; 1024 * 1024 + 1])
                .reply(&app)
                .await
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        Ok(())
    }
}
