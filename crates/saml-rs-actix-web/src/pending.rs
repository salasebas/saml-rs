use super::{internal, invalid};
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
) -> Result<HttpResponse> {
    let secret = token()?;
    let name = relay.as_str();
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie(name, &secret, 300)?);
    store
        .save(now, name, &secret, &pending)
        .await
        .map_err(|_| actix_web::error::ErrorServiceUnavailable("SAML storage unavailable"))?;
    Ok(response)
}

pub(super) async fn take<T: serde::de::DeserializeOwned>(
    now: std::time::SystemTime,
    store: &Attempts,
    req: &HttpRequest,
    relay: Option<RelayState>,
) -> Result<(T, header::HeaderValue)> {
    let relay = relay.ok_or_else(|| invalid(()))?;
    let name = relay.as_str();
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(()));
    }
    let key = format!("__Host-saml-{name}");
    let secret = {
        let cookies = req.cookies().map_err(invalid)?;
        let mut matches = cookies.iter().filter(|c| c.name() == key);
        let secret = matches
            .next()
            .ok_or_else(|| ErrorForbidden("Missing browser correlation"))?
            .value();
        if matches.next().is_some() {
            return Err(invalid(()));
        }
        secret.to_owned()
    };
    let value = store
        .take(now, name, &secret)
        .await
        .map_err(|_| actix_web::error::ErrorServiceUnavailable("SAML storage unavailable"))?
        .ok_or_else(|| invalid(()))?;
    Ok((value, cookie(name, "", 0)?))
}
