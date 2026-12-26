use std::{borrow::Cow, time::Duration};

use axum::http::{header, header::InvalidHeaderValue, HeaderMap, HeaderValue};
use saml_web::InvalidCookie;

pub(crate) fn pending_login(relay_state: &str) -> CookieSpec {
    CookieSpec {
        name: Cow::Owned(format!("__Host-saml_pending_{relay_state}")),
        same_site: "None",
    }
}

/// Carries the session ID.
pub(crate) const SESSION: CookieSpec = CookieSpec {
    name: Cow::Borrowed("__Host-sp_session"),
    same_site: "Lax",
};

pub(crate) struct CookieSpec {
    name: Cow<'static, str>,
    same_site: &'static str,
}

impl CookieSpec {
    /// The value of this cookie in the request's `Cookie` headers.
    pub(crate) fn read<'h>(
        &self,
        headers: &'h HeaderMap,
    ) -> Result<Option<&'h str>, InvalidCookie> {
        let cookies = headers.get_all(header::COOKIE).iter();
        saml_web::request_cookie(cookies.map(HeaderValue::as_bytes), &self.name)
    }

    /// A `Set-Cookie` value that stores `value` for `max_age`.
    pub(crate) fn set(
        &self,
        value: &str,
        max_age: Duration,
    ) -> Result<HeaderValue, InvalidHeaderValue> {
        self.header(value, max_age.as_secs())
    }

    /// A `Set-Cookie` value that deletes this cookie.
    pub(crate) fn clear(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        self.header("", 0)
    }

    fn header(&self, value: &str, max_age_seconds: u64) -> Result<HeaderValue, InvalidHeaderValue> {
        let Self { name, same_site } = self;
        let cookie = format!(
            "{name}={value}; HttpOnly; Secure; SameSite={same_site}; Path=/; Max-Age={max_age_seconds}"
        );
        HeaderValue::from_str(&cookie)
    }
}
