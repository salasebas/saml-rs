//! Mountable browser SSO for Rocket. See the contract example for both roles.

use std::{sync::Mutex, time::Duration};

use rocket::{
    http::{uri::Reference, ContentType, Status},
    request::{self, FromRequest},
    response::{self, content::RawHtml, Redirect, Responder},
    Request,
};
use saml_rs::{InMemoryReplayCache, Outbound, OutboundDelivery, PostForm, SamlError};
use url::{Host, Url};

mod idp;
mod sp;
pub use idp::{Idp, IdpLogin};
pub use sp::{Sp, VerifiedLogin};

const LIFETIME: Duration = Duration::from_secs(300);
type Result<T> = std::result::Result<T, Status>;
type Replay = Mutex<InMemoryReplayCache>;

fn replay() -> Replay {
    Mutex::new(InMemoryReplayCache::new().with_max_entries(10_000))
}

fn invalid(error: SamlError) -> Status {
    if error.status().is_some() {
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
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Query<'r> {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, ()> {
        let query = req.uri().query().map_or("", |q| q.as_str());
        if query.len() > 8192 || query.split('&').count() > 32 {
            return request::Outcome::Error((Status::PayloadTooLarge, ()));
        }
        request::Outcome::Success(Self {
            raw: query,
            path: req.uri().path().as_str(),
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
                let origin = endpoint(form.action().as_str())?
                    .origin()
                    .ascii_serialization();
                let csp = format!("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src {}; form-action {origin}", PostForm::AUTO_SUBMIT_SCRIPT_HASH);
                Action::Post(form.to_html_document(), csp)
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
