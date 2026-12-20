//! Mountable browser SSO for Rocket. See the contract example for both roles.

use std::time::Duration;

use rocket::{
    data::{Data, ToByteUnit},
    http::{uri::Reference, ContentType, Method, Status},
    request::{self, FromRequest},
    response::{self, content::RawHtml, Redirect, Responder},
    Request,
};
use saml_rs::{FormField, Outbound, OutboundDelivery, SamlError};
use url::{Host, Url};

mod artifact;
pub use artifact::{SoapRequest, SoapResponse};
pub use saml_rs_web::{AuthenticatedSoapPeer, IdpArtifacts, SoapReply, SpArtifacts};
mod idp;
mod sp;
pub use idp::{Idp, IdpLogin, IdpRequest};
mod tenants;
pub use saml_rs_web::{
    Event, LoginOptions, LogoutHooks, LogoutSessions, Outcome, Stage, TenantRegistry,
    TenantResolver, Unavailable, VerifiedLogout,
};
pub use sp::{LocalLogout, LogoutReply, Sp, UnsolicitedLogin, VerifiedLogin};
pub use tenants::Tenant;

const LIFETIME: Duration = Duration::from_secs(300);
type Result<T> = std::result::Result<T, Status>;
#[cfg(feature = "redis")]
pub use saml_rs_web::RedisStore;
use saml_rs_web::Replay;
pub use saml_rs_web::{MemoryStore, PendingStore, StoreError};

fn replay() -> Replay {
    Replay::memory(10000)
}

fn invalid(error: SamlError) -> Status {
    if matches!(error, SamlError::ReplayCacheUnavailable { .. }) {
        Status::ServiceUnavailable
    } else if error.status().is_some() {
        Status::Forbidden
    } else {
        Status::BadRequest
    }
}

fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| Status::InternalServerError)?;
    let local = match url.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    if !(url.scheme() == "https" || (local && url.scheme() == "http"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(Status::InternalServerError);
    }
    Ok(url)
}

fn metadata(xml: &str) -> (ContentType, &str) {
    (ContentType::new("application", "samlmetadata+xml"), xml)
}

struct Query<'r> {
    raw: &'r str,
    path: &'r str,
    form: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Query<'r> {
    type Error = Status;
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, Status> {
        let query = req.uri().query().map_or("", |q| q.as_str());
        if query.len() > 8192 || query.split('&').count() > 32 {
            return request::Outcome::Error((Status::PayloadTooLarge, Status::PayloadTooLarge));
        }
        request::Outcome::Success(Self {
            raw: query,
            path: req.uri().path().as_str(),
            form: req.content_type().is_some_and(|ct| ct.is_form()),
        })
    }
}

/// A Redirect or a self-submitting POST form with the core's binding headers.
pub struct Delivery {
    action: Action,
    headers: Vec<saml_rs::HttpHeader>,
}

enum Action {
    Redirect(Box<Redirect>),
    Post(String, String),
}

impl Delivery {
    fn new<M>(out: &Outbound<M>) -> Result<Self> {
        let action = match out.delivery() {
            OutboundDelivery::Redirect(url) => {
                endpoint(url)?;
                let target = Reference::parse_owned(url.to_owned())
                    .map_err(|_| Status::InternalServerError)?;
                Action::Redirect(Box::new(Redirect::to(target)))
            }
            OutboundDelivery::PostForm(form) => {
                let action = endpoint(form.action().as_str())?;
                Action::Post(form.to_html_document(), saml_rs_web::post_csp(&action))
            }
            _ => return Err(Status::InternalServerError),
        };
        Ok(Self {
            action,
            headers: out.headers().to_vec(),
        })
    }
}

impl<'r> Responder<'r, 'static> for Delivery {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let mut response = match self.action {
            Action::Redirect(redirect) => redirect.respond_to(req)?,
            Action::Post(html, csp) => {
                let mut response = RawHtml(html).respond_to(req)?;
                response.set_raw_header("Content-Security-Policy", csp);
                response
            }
        };
        for header in self.headers {
            response.set_raw_header(header.name().to_owned(), header.value().to_owned());
        }
        response.set_raw_header("Referrer-Policy", "no-referrer");
        Ok(response)
    }
}

async fn form(
    req: &Request<'_>,
    data: Data<'_>,
    message: &str,
    binding: saml_rs::constants::Binding,
) -> Result<Vec<FormField>> {
    let fields = form_fields(req, data, binding).await?;
    saml_rs_web::check_form(
        binding == saml_rs::constants::Binding::SimpleSign,
        message,
        fields.iter().map(|f| (f.name(), f.value())),
    )
    .map_err(|_| Status::BadRequest)?;
    Ok(fields)
}

async fn form_bytes(req: &Request<'_>, data: Data<'_>) -> Result<Vec<u8>> {
    if req.method() != Method::Post {
        return Err(Status::MethodNotAllowed);
    }
    if req.uri().query().is_some() {
        return Err(Status::BadRequest);
    }
    if req.headers().contains("Content-Encoding")
        || req.headers().get("Content-Type").count() != 1
        || !req.content_type().is_some_and(|ct| ct.is_form())
    {
        return Err(Status::UnsupportedMediaType);
    }
    let limit = req
        .limits()
        .get("saml")
        .or_else(|| req.limits().get("forms"))
        .unwrap_or(32.kibibytes());
    let bytes = data
        .open(limit)
        .into_bytes()
        .await
        .map_err(|_| Status::BadRequest)?;
    if !bytes.is_complete() {
        return Err(Status::PayloadTooLarge);
    }
    percent_encoding::percent_decode(&bytes)
        .decode_utf8()
        .map_err(|_| Status::BadRequest)?;
    Ok(bytes.into_inner())
}

async fn form_fields(
    req: &Request<'_>,
    data: Data<'_>,
    binding: saml_rs::constants::Binding,
) -> Result<Vec<FormField>> {
    let bytes = form_bytes(req, data).await?;
    let simple = binding == saml_rs::constants::Binding::SimpleSign;
    let mut fields = Vec::new();
    for (key, value) in url::form_urlencoded::parse(&bytes) {
        if !(matches!(&*key, "SAMLRequest" | "SAMLResponse")
            || key == "RelayState"
            || (simple && matches!(&*key, "SigAlg" | "Signature" | "KeyInfo")))
            || fields.len() >= 32
        {
            return Err(Status::BadRequest);
        }
        fields.push(FormField::new(key, value))
    }
    Ok(fields)
}
