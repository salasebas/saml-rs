use axum::{
    http::{header, HeaderMap, HeaderValue},
    response::Response,
};
use saml_rs::RelayState;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use crate::{http, Error, Inner};

pub(crate) struct Attempt {
    relay: RelayState,
    secret: String,
}

impl Attempt {
    pub(crate) fn new() -> Result<Self, Error> {
        Ok(Self {
            relay: RelayState::try_new(http::token()?)?,
            secret: http::token()?,
        })
    }

    pub(crate) fn relay_state(&self) -> RelayState {
        self.relay.clone()
    }

    pub(crate) fn from_headers(
        headers: &HeaderMap,
        relay: Option<&RelayState>,
    ) -> Result<Self, Error> {
        let relay = relay
            .filter(|value| valid_token(value.as_str()))
            .ok_or(Error::Invalid("missing or invalid RelayState"))?;
        let name = cookie_name(relay);
        let mut secret = None;
        for value in headers.get_all(header::COOKIE) {
            let cookies = value
                .to_str()
                .map_err(|_| Error::Invalid("invalid cookie header"))?;
            for pair in cookies.split(';') {
                if let Some((key, value)) = pair.trim().split_once('=') {
                    if key.trim() == name && secret.replace(value).is_some() {
                        return Err(Error::Invalid("duplicate SAML cookie"));
                    }
                }
            }
        }
        let secret = secret.filter(|v| valid_token(v)).ok_or(Error::Forbidden)?;
        Ok(Self {
            relay: relay.clone(),
            secret: secret.to_owned(),
        })
    }

    fn key(&self, s: &Inner, leaf: &str) -> String {
        let mut hash = Sha256::new();
        for part in [
            "saml-rs-axum/v1",
            &s.connection,
            s.base.as_str(),
            s.initial_idp.entity_id().as_str(),
            leaf,
            self.relay.as_str(),
            &self.secret,
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        saml_rs_web::hex(&hash.finalize())
    }

    fn cookie(&self, value: &str, seconds: u64) -> Result<HeaderValue, Error> {
        let name = cookie_name(&self.relay);
        let cookie =
            format!("{name}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=None");
        let mut header =
            HeaderValue::from_str(&cookie).map_err(|e| Error::Internal(Box::new(e)))?;
        header.set_sensitive(true);
        Ok(header)
    }

    pub(crate) async fn save<T: Serialize>(
        &self,
        s: &Inner,
        leaf: &str,
        value: &T,
        response: &mut Response,
    ) -> Result<(), Error> {
        let header = self.cookie(&self.secret, s.pending_lifetime.as_secs())?;
        let now = s.sp.now();
        let expires = now
            .checked_add(s.pending_lifetime)
            .ok_or(Error::Configuration("invalid pending lifetime"))?;
        let bytes = serde_json::to_vec(value).map_err(|e| Error::Internal(Box::new(e)))?;
        s.pending
            .insert(&self.key(s, leaf), bytes, now, expires)
            .await?;
        response.headers_mut().append(header::SET_COOKIE, header);
        Ok(())
    }

    pub(crate) async fn take<T: DeserializeOwned>(
        &self,
        s: &Inner,
        leaf: &str,
    ) -> Result<T, Error> {
        let bytes = s
            .pending
            .take(&self.key(s, leaf), s.sp.now())
            .await?
            .ok_or(Error::MissingAttempt)?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Internal(Box::new(e)))
    }

    pub(crate) fn clear(&self, response: &mut Response) {
        if let Ok(header) = self.cookie("", 0) {
            response.headers_mut().append(header::SET_COOKIE, header);
        }
    }
}

fn cookie_name(relay: &RelayState) -> String {
    format!("__Host-saml_{}", relay.as_str())
}

fn valid_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
