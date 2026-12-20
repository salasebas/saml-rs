use super::{form, internal, query, reply, sp::callback_error, AuthenticatedSoapPeer, SoapReply};
use saml_rs::SamlError;
use tokio::task::spawn_blocking;
use warp::{
    filters::BoxedFilter,
    http::{HeaderMap, StatusCode},
    reply::Response,
    Filter,
};

pub(super) fn filter(
    limits: crate::BodyLimits,
    execution: Option<saml_rs_web::Execution>,
    answer: impl Fn(&str, Option<&AuthenticatedSoapPeer>, &[u8]) -> Result<SoapReply, SamlError>
        + Send
        + Sync
        + Clone
        + 'static,
) -> BoxedFilter<(Response,)> {
    let callback = warp::post()
        .and(warp::path::full())
        .and(query())
        .and(warp::header::headers_cloned())
        .and(warp::ext::optional::<AuthenticatedSoapPeer>())
        .and(warp::body::stream())
        .then(
            move |path: warp::path::FullPath,
                  raw: String,
                  headers: HeaderMap,
                  peer: Option<AuthenticatedSoapPeer>,
                  stream| {
                let answer = answer.clone();
                let execution = execution.clone();
                async move {
                    if !raw.is_empty() {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let body = form::read(limits.soap(), &headers, stream, "text/xml").await?;
                    let permit = execution
                        .map(|e| e.try_acquire().ok_or(StatusCode::SERVICE_UNAVAILABLE))
                        .transpose()?;
                    let soap = spawn_blocking(move || {
                        let _permit = permit;
                        answer(path.as_str(), peer.as_ref(), &body)
                    })
                    .await
                    .map_err(internal)?
                    .map_err(|_| StatusCode::FORBIDDEN)?;
                    let mut response = warp::http::Response::builder().status(soap.status);
                    for header in soap.headers {
                        response = response.header(header.name(), header.value());
                    }
                    response.body(soap.body.into()).map_err(internal)
                }
            },
        )
        .map(reply)
        .recover(callback_error)
        .unify();
    warp::path!("resolve").and(callback).boxed()
}
