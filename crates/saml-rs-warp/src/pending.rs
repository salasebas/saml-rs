use super::Result;
use super::{internal, invalid};
use saml_rs::RelayState;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use warp::{
    http::{header, HeaderMap, StatusCode},
    reply::Response,
};

const LIFETIME: Duration = Duration::from_secs(300);

pub(super) struct Pending<T>(Mutex<HashMap<String, (Instant, T)>>);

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

impl<T> Pending<T> {
    pub(super) fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    pub(super) fn save(
        &self,
        relay: RelayState,
        pending: T,
        mut response: Response,
    ) -> Result<Response> {
        let secret = token()?;
        let name = relay.as_str();
        response.headers_mut().append(
            header::SET_COOKIE,
            cookie(name, &secret, LIFETIME.as_secs())?,
        );
        let mut entries = self.0.lock().map_err(internal)?;
        entries.retain(|_, (start, _)| start.elapsed() < LIFETIME);
        if entries.len() >= 4096 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        entries.insert(format!("{name}:{secret}"), (Instant::now(), pending));
        Ok(response)
    }

    pub(super) fn take(
        &self,
        req: &HeaderMap,
        relay: Option<RelayState>,
    ) -> Result<(T, header::HeaderValue)> {
        let relay = relay.ok_or_else(|| invalid(()))?;
        let name = relay.as_str();
        if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid(()));
        }
        let key = format!("__Host-saml-{name}");
        let cookies = req
            .get_all(header::COOKIE)
            .iter()
            .map(|v| v.to_str().map_err(invalid))
            .collect::<Result<Vec<_>>>()?;
        let mut matches = cookies
            .into_iter()
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter_map(|(name, value)| (name == key).then_some(value));
        let secret = matches.next().ok_or(StatusCode::FORBIDDEN)?;
        if matches.next().is_some() {
            return Err(invalid(()));
        }
        let (_, value) = self
            .0
            .lock()
            .map_err(internal)?
            .remove(&format!("{name}:{secret}"))
            .filter(|(start, _)| start.elapsed() < LIFETIME)
            .ok_or_else(|| invalid(()))?;
        Ok((value, cookie(name, "", 0)?))
    }
}
