use super::{event::Failure, internal, invalid};
use actix_web::{error::ErrorForbidden, http::header, HttpRequest, HttpResponse, Result};
use saml_rs::RelayState;
use saml_rs_web::Attempts;

fn token() -> Result<String> {
    saml_rs_web::token().map_err(internal)
}

pub(super) fn relay() -> Result<RelayState> {
    RelayState::try_new(token()?).map_err(internal)
}

fn cookie(name: &str, value: &str, age: u64) -> Result<header::HeaderValue> {
    let mut value = header::HeaderValue::try_from(format!(
        "__Host-saml-{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=None"
    ))
    .map_err(internal)?;
    value.set_sensitive(true);
    Ok(value)
}

pub(super) async fn save<T: serde::Serialize>(
    now: std::time::SystemTime,
    store: &Attempts,
    relay: RelayState,
    pending: T,
    mut response: HttpResponse,
) -> Result<HttpResponse, Failure> {
    let secret = token()?;
    let name = relay.as_str();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie(name, &secret, store.lifetime().as_secs())?,
    );
    store
        .save(now, name, &secret, &pending)
        .await
        .map_err(Failure::storage)?;
    Ok(response)
}

pub(super) async fn take<T: serde::de::DeserializeOwned>(
    now: std::time::SystemTime,
    store: &Attempts,
    req: &HttpRequest,
    relay: Option<RelayState>,
) -> Result<(T, header::HeaderValue), Failure> {
    let relay = relay.ok_or_else(|| Failure::correlation(invalid(())))?;
    let name = relay.as_str();
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure::correlation(invalid(())));
    }
    let key = format!("__Host-saml-{name}");
    let secret = {
        let cookies = req
            .cookies()
            .map_err(invalid)
            .map_err(Failure::correlation)?;
        let mut matches = cookies.iter().filter(|c| c.name() == key);
        let secret = matches
            .next()
            .ok_or_else(|| Failure::correlation(ErrorForbidden("Missing browser correlation")))?
            .value();
        if matches.next().is_some() {
            return Err(Failure::correlation(invalid(())));
        }
        secret.to_owned()
    };
    let value = store
        .take(now, name, &secret)
        .await
        .map_err(Failure::storage)?
        .ok_or_else(|| Failure::correlation(invalid(())))?;
    Ok((value, cookie(name, "", 0)?))
}
