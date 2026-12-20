use super::{internal, invalid, SoapReply};
use actix_web::{
    error::{ErrorForbidden, ErrorPayloadTooLarge},
    http::{header, Method, StatusCode},
    web, FromRequest, HttpMessage, HttpRequest, HttpResponse, Result,
};
use saml_rs::{DeliveredArtifact, SamlError};

pub(super) async fn read(req: &HttpRequest, payload: web::Payload) -> Result<DeliveredArtifact> {
    if req.headers().contains_key(header::CONTENT_ENCODING) {
        return Err(invalid(()));
    }
    match *req.method() {
        Method::GET => saml_rs_web::artifact_query(req.query_string()).map_err(invalid),
        Method::POST if req.uri().query().is_none() => {
            let fields =
                web::Form::<Vec<(String, String)>>::from_request(req, &mut payload.into_inner())
                    .await?;
            let fields: Vec<_> = fields
                .into_inner()
                .into_iter()
                .map(|(k, v)| saml_rs::FormField::new(k, v))
                .collect();
            saml_rs_web::artifact_form(&fields).map_err(invalid)
        }
        _ => Err(invalid(())),
    }
}

pub(super) async fn soap_body(req: &HttpRequest, payload: web::Payload) -> Result<web::Bytes> {
    if req.method() != Method::POST
        || req.uri().query().is_some()
        || req.headers().contains_key(header::CONTENT_ENCODING)
        || req.headers().get_all(header::CONTENT_TYPE).count() != 1
        || !req.content_type().eq_ignore_ascii_case("text/xml")
    {
        return Err(invalid(()));
    }
    payload
        .to_bytes_limited(saml_rs_web::ARTIFACT_LIMIT)
        .await
        .map_err(|_| ErrorPayloadTooLarge("SOAP request too large"))?
}

pub(super) async fn answer(
    req: HttpRequest,
    body: web::Bytes,
    respond: impl FnOnce(&str, &[u8]) -> std::result::Result<SoapReply, SamlError> + Send + 'static,
) -> Result<HttpResponse> {
    let path = req.path().to_owned();
    let reply = web::block(move || respond(&path, &body))
        .await
        .map_err(internal)?
        .map_err(|_| ErrorForbidden("Artifact resolution rejected"))?;
    let mut response = HttpResponse::build(StatusCode::from_u16(reply.status).map_err(internal)?);
    for header in reply.headers {
        response.append_header((header.name(), header.value()));
    }
    Ok(response.body(reply.body))
}
