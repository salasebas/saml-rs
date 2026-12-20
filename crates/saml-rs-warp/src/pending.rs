use super::{internal, invalid};
use super::{
    sp::{Exchange, Failure},
    Result,
};
use saml_rs::RelayState;
use saml_rs_web::Attempts;
use warp::{
    http::{header, HeaderMap, StatusCode},
    reply::Response,
};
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
    mut response: Response,
) -> Exchange<Response> {
    let secret = token()?;
    let name = relay.as_str();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie(name, &secret, store.lifetime().as_secs())?,
    );
    store
        .save(now, name, &secret, &pending)
        .await
        .map_err(|_| Failure::storage())?;
    Ok(response)
}

pub(super) async fn take<T: serde::de::DeserializeOwned>(
    now: std::time::SystemTime,
    store: &Attempts,
    req: &HeaderMap,
    relay: Option<RelayState>,
) -> Exchange<(T, header::HeaderValue)> {
    let relay = relay.ok_or_else(|| Failure::correlation(StatusCode::BAD_REQUEST))?;
    let name = relay.as_str();
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure::correlation(StatusCode::BAD_REQUEST));
    }
    let key = format!("__Host-saml-{name}");
    let cookies = req
        .get_all(header::COOKIE)
        .iter()
        .map(|v| v.to_str().map_err(invalid))
        .collect::<Result<Vec<_>>>()
        .map_err(Failure::correlation)?;
    let mut matches = cookies
        .into_iter()
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(name, value)| (name == key).then_some(value));
    let secret = matches
        .next()
        .ok_or_else(|| Failure::correlation(StatusCode::FORBIDDEN))?;
    if matches.next().is_some() {
        return Err(Failure::correlation(StatusCode::BAD_REQUEST));
    }
    let value = store
        .take(now, name, secret)
        .await
        .map_err(|_| Failure::storage())?
        .ok_or_else(|| Failure::correlation(StatusCode::BAD_REQUEST))?;
    Ok((value, cookie(name, "", 0)?))
}
