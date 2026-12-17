use std::{collections::HashSet, time::Duration};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{OriginalUri, Request},
    http::{header, HeaderMap, HeaderName, HeaderValue},
    response::{Html, IntoResponse, Redirect, Response},
};
use saml_rs::{
    constants::Binding, FormField, HttpHeader, Outbound, OutboundDelivery, PostForm,
    SsoRequestBinding,
};
use url::{form_urlencoded, Host, Url};

use crate::Error;

pub(crate) const MAX_FIELDS: usize = 64;

pub(crate) fn check_login_binding(binding: SsoRequestBinding) -> Result<(), Error> {
    match binding {
        SsoRequestBinding::Redirect | SsoRequestBinding::Post | SsoRequestBinding::SimpleSign => {
            Ok(())
        }
        _ => Err(Error::Configuration(
            "expected Redirect, POST or SimpleSign for login requests",
        )),
    }
}

pub(crate) async fn method_not_allowed() -> Response {
    let mut response = axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response();
    no_store(&mut response);
    response
}

pub(crate) fn token() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(hex(&bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|v| char::from(DIGITS[usize::from(v)]))
        .collect()
}

pub(crate) fn endpoint(url: &str, allow_loopback_http: bool) -> Result<Url, Error> {
    let parsed = Url::parse(url).map_err(|_| Error::Configuration("invalid endpoint URL"))?;
    let local = match parsed.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        _ => false,
    };
    if !(parsed.scheme() == "https" || (allow_loopback_http && local && parsed.scheme() == "http"))
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || url.contains('\\')
        || url.chars().any(char::is_control)
    {
        return Err(Error::Configuration(
            "expected an HTTPS endpoint without credentials or a fragment",
        ));
    }
    Ok(parsed)
}

pub(crate) fn check_endpoint(url: &str, allow_loopback_http: bool) -> Result<(), Error> {
    endpoint(url, allow_loopback_http).map(drop)
}

pub(crate) fn static_path(path: &str) -> Result<(), Error> {
    if !path.starts_with('/')
        || path.contains("//")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b))
        || path.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err(Error::Configuration("expected a static mount path"));
    }
    Ok(())
}

pub(crate) fn mount(public_url: &str, allow_loopback_http: bool) -> Result<Url, Error> {
    let mut base = endpoint(public_url, allow_loopback_http)?;
    if base.query().is_some() {
        return Err(Error::Configuration("mount URL cannot contain a query"));
    }
    let (_, host_and_path) = public_url
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(base.scheme()))
        .ok_or(Error::Configuration("mount URL must include an authority"))?;
    let path = host_and_path.find('/').map_or("/", |i| &host_and_path[i..]);
    if host_and_path.starts_with('/') || host_and_path.contains('@') || path != base.path() {
        return Err(Error::Configuration("expected an unambiguous mount URL"));
    }
    static_path(path)?;
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    Ok(base)
}

pub(crate) fn matches_path(req: &Request, expected: &str) -> bool {
    req.extensions()
        .get::<OriginalUri>()
        .map_or_else(|| req.uri().path(), |uri| uri.0.path())
        == expected
}

pub(crate) fn ensure_path(req: &Request, path: &str) -> Result<(), Error> {
    if !matches_path(req, path) {
        return Err(Error::Invalid("unexpected callback path"));
    }
    if req.method() == axum::http::Method::POST && req.uri().query().is_some() {
        return Err(Error::Invalid("unexpected query on a SAML POST"));
    }
    Ok(())
}

pub(crate) fn check_outbound<M>(out: &Outbound<M>, allow_loopback_http: bool) -> Result<(), Error> {
    let destination = match out.delivery() {
        OutboundDelivery::Redirect(url) => url,
        OutboundDelivery::PostForm(form) => form.action().as_str(),
        _ => return Err(Error::Configuration("expected a browser action")),
    };
    check_endpoint(destination, allow_loopback_http)
}

pub(crate) fn headers(target: &mut HeaderMap, headers: &[HttpHeader]) -> Result<(), Error> {
    for header in headers {
        let name = HeaderName::from_bytes(header.name().as_bytes())
            .map_err(|e| Error::Internal(Box::new(e)))?;
        let value =
            HeaderValue::from_str(header.value()).map_err(|e| Error::Internal(Box::new(e)))?;
        target.insert(name, value);
    }
    Ok(())
}

pub(crate) fn outbound<M>(out: &Outbound<M>) -> Result<Response, Error> {
    let mut response = match out.delivery() {
        OutboundDelivery::Redirect(url) => Redirect::to(url).into_response(),
        OutboundDelivery::PostForm(form) => {
            let action =
                Url::parse(form.action().as_str()).map_err(|e| Error::Internal(Box::new(e)))?;
            let csp = format!(
                "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src {}; form-action {}",
                PostForm::AUTO_SUBMIT_SCRIPT_HASH, action.origin().ascii_serialization(),
            );
            (
                [(header::CONTENT_SECURITY_POLICY, csp)],
                Html(form.to_html_document()),
            )
                .into_response()
        }
        _ => return Err(Error::Configuration("expected a browser action")),
    };
    headers(response.headers_mut(), out.headers())?;
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

pub(crate) fn no_store(response: &mut Response) {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

pub(crate) fn metadata(xml: &str) -> Response {
    (
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        xml.to_owned(),
    )
        .into_response()
}

pub(crate) fn content_type(headers: &HeaderMap, expected: &str) -> Result<(), Error> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let value = types
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::UnsupportedMediaType)?;
    if types.next().is_some()
        || headers.contains_key(header::CONTENT_ENCODING)
        || !value
            .split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case(expected))
    {
        return Err(Error::UnsupportedMediaType);
    }
    Ok(())
}

pub(crate) async fn body(body: Body, limit: usize) -> Result<Bytes, Error> {
    tokio::time::timeout(Duration::from_secs(15), to_bytes(body, limit))
        .await
        .map_err(|_| Error::Invalid("body timed out"))?
        .map_err(|error| {
            if std::error::Error::source(&error)
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
            {
                Error::TooLarge
            } else {
                Error::Unavailable
            }
        })
}

pub(crate) async fn form_body(
    headers: &HeaderMap,
    payload: Body,
    limit: usize,
) -> Result<Vec<FormField>, Error> {
    content_type(headers, "application/x-www-form-urlencoded")?;
    let bytes = body(payload, limit).await?;
    // form_urlencoded replaces malformed UTF-8 with a valid RelayState character.
    percent_encoding::percent_decode(&bytes)
        .decode_utf8()
        .map_err(|_| Error::Invalid("invalid form encoding"))?;
    let mut fields = Vec::new();
    for (name, value) in form_urlencoded::parse(&bytes) {
        if fields.len() == MAX_FIELDS {
            return Err(Error::TooLarge);
        }
        fields.push(FormField::new(name, value));
    }
    Ok(fields)
}

#[derive(PartialEq, Eq)]
pub(crate) enum MessageKind {
    Request,
    Response,
}

pub(crate) fn form_kind(binding: Binding, fields: &[FormField]) -> Result<MessageKind, Error> {
    message_kind(
        binding,
        fields.iter().map(|field| (field.name(), field.value())),
    )
}

pub(crate) fn redirect_kind(query: &str) -> Result<MessageKind, Error> {
    let fields = form_urlencoded::parse(query.trim_start_matches('?').as_bytes());
    message_kind(Binding::Redirect, fields)
}

fn message_kind<T: AsRef<str>>(
    binding: Binding,
    fields: impl Iterator<Item = (T, T)>,
) -> Result<MessageKind, Error> {
    let mut names = HashSet::new();
    for (index, (name, value)) in fields.enumerate() {
        if index >= MAX_FIELDS {
            return Err(Error::TooLarge);
        }
        let name = name.as_ref();
        match name {
            "SAMLart" => return Err(Error::Invalid("unexpected artifact")),
            "SAMLEncoding" if binding != Binding::Redirect => {
                return Err(Error::Invalid("unexpected encoding on a POST"));
            }
            "SigAlg" | "Signature" | "KeyInfo" if binding == Binding::Post => {
                return Err(Error::Invalid("unexpected SimpleSign field"));
            }
            "SAMLRequest" | "SAMLResponse" | "RelayState" | "SAMLEncoding" | "Signature"
            | "SigAlg" | "KeyInfo" => {}
            _ => continue,
        }
        if (name != "RelayState" && value.as_ref().is_empty()) || !names.insert(name.to_owned()) {
            return Err(Error::Invalid("empty or repeated binding field"));
        }
    }
    if names.contains("Signature") && !names.contains("SigAlg") {
        return Err(Error::Invalid("missing signature algorithm"));
    }
    match (
        names.contains("SAMLRequest"),
        names.contains("SAMLResponse"),
    ) {
        (true, false) => Ok(MessageKind::Request),
        (false, true) => Ok(MessageKind::Response),
        _ => Err(Error::Invalid("expected one request or response")),
    }
}

pub(crate) fn query_return_to(base: &Url, query: Option<&str>) -> Result<String, Error> {
    return_to(base, query_return_path(query)?.as_deref())
}

pub(crate) fn query_return_path(query: Option<&str>) -> Result<Option<String>, Error> {
    let mut requested = None;
    let query = query.unwrap_or_default();
    if query.len() > 8192 {
        return Err(Error::TooLarge);
    }
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        if name == "return_to" && requested.replace(value).is_some() {
            return Err(Error::Invalid("multiple return paths"));
        }
    }
    Ok(requested.map(|path| path.into_owned()))
}

pub(crate) fn return_to(base: &Url, requested: Option<&str>) -> Result<String, Error> {
    let path = requested.unwrap_or("/");
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', char::REPLACEMENT_CHARACTER])
        || path.chars().any(char::is_control)
        || path.len() > 4096
    {
        return Err(Error::Invalid("expected a local return path"));
    }
    let url = base
        .join(path)
        .map_err(|_| Error::Invalid("invalid return path"))?;
    if url.origin() != base.origin() || url.path().starts_with("//") {
        return Err(Error::Invalid("invalid return origin"));
    }
    Ok(url.into())
}

pub(crate) fn stored_return_to(base: &Url, target: &str) -> Result<Redirect, Error> {
    let url = Url::parse(target).map_err(|_| Error::Invalid("invalid stored destination"))?;
    if url.origin() != base.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path().starts_with("//")
        || url.as_str() != target
    {
        return Err(Error::Invalid("invalid stored destination"));
    }
    Ok(Redirect::to(target))
}
