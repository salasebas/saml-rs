use crate::{invalid, Query, Result, SoapReply};
use rocket::{
    data::{self, Data, FromData, ToByteUnit},
    http::{Method, Status},
    request, response,
    response::Responder,
    Request,
};
use saml_rs::DeliveredArtifact;

pub(super) async fn read(req: &Request<'_>, data: Option<Data<'_>>) -> Result<DeliveredArtifact> {
    if let Some(data) = data {
        let bytes = crate::form_bytes(req, data).await?;
        let fields: Vec<_> = url::form_urlencoded::parse(&bytes)
            .map(|(k, v)| saml_rs::FormField::new(k, v))
            .collect();
        return saml_rs_web::artifact_form(&fields).map_err(invalid);
    }
    if req.method() != Method::Get {
        return Err(Status::MethodNotAllowed);
    }
    match req.guard::<Query>().await {
        request::Outcome::Success(query) if !query.form => {
            saml_rs_web::artifact_query(query.raw).map_err(invalid)
        }
        request::Outcome::Success(_) => Err(Status::BadRequest),
        request::Outcome::Error((status, _)) | request::Outcome::Forward(status) => Err(status),
    }
}

/// Required data guard for a SOAP artifact resolution POST over HTTPS.
pub struct SoapRequest {
    pub(super) path: String,
    pub(super) body: Vec<u8>,
}

#[rocket::async_trait]
impl<'r> FromData<'r> for SoapRequest {
    type Error = ();
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        if req.method() != Method::Post || req.uri().query().is_some() {
            return data::Outcome::Error((Status::BadRequest, ()));
        }
        if req.headers().contains("Content-Encoding")
            || req.headers().get("Content-Type").count() != 1
            || !req.content_type().is_some_and(|ct| ct.is_xml())
        {
            return data::Outcome::Error((Status::UnsupportedMediaType, ()));
        }
        let cap = (saml_rs_web::ARTIFACT_LIMIT as u64).bytes();
        let limit = req.limits().get("saml-soap").unwrap_or(cap).min(cap);
        match crate::body::read(req, data, limit).await {
            Ok(bytes) => data::Outcome::Success(Self {
                path: req.uri().path().as_str().to_owned(),
                body: bytes,
            }),
            Err(status) => data::Outcome::Error((status, ())),
        }
    }
}

/// A SOAP reply with the status and headers from the core.
pub struct SoapResponse(pub(super) SoapReply);

impl<'r> Responder<'r, 'static> for SoapResponse {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let mut response = self.0.body.respond_to(req)?;
        response.set_status(Status::new(self.0.status));
        for header in self.0.headers {
            response.set_raw_header(header.name().to_owned(), header.value().to_owned());
        }
        Ok(response)
    }
}
