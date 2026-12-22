use std::fmt::Write as _;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::config::EntityId;
use crate::error::SamlError;
use crate::xml::any_uri::is_absolute_uri_reference_ascii;

const MAX_ENTITY_IDENTIFIER_CHARACTERS: usize = 1024;
const MAX_EXISTING_COOKIE_BYTES: usize = 8 * 1024;
const MAX_COOKIE_NAME_AND_VALUE_BYTES: usize = 4096;
const MAX_PERSISTENT_LIFETIME_SECONDS: u64 = 2_147_483_647;

/// How long the browser keeps the common domain cookie.
///
/// `Session` ends with the browser session. `Persistent` keeps the cookie for
/// `max_age`. Neither value means the principal still has a session with this
/// identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the common domain cookie is session-only or persistent"
)]
pub enum CommonDomainCookieLifetime {
    /// The browser drops the cookie when the session ends.
    Session,
    /// The browser keeps the cookie for `max_age`.
    ///
    /// `max_age` must be a whole number of seconds, at least one second, and
    /// at most 2147483647 seconds. That duration is written as `Max-Age`.
    Persistent {
        /// How long the browser keeps the cookie.
        max_age: Duration,
    },
}

/// What the caller passes to remember this identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RememberIdentityProvider<'a> {
    common_domain: &'a str,
    lifetime: CommonDomainCookieLifetime,
    existing_cookie: Option<&'a str>,
}

impl<'a> RememberIdentityProvider<'a> {
    /// Start a cookie list that contains only this identity provider.
    ///
    /// `common_domain` is the deployment common domain, without a leading
    /// period: `example.org` becomes the cookie domain `.example.org`.
    /// `lifetime` is the browser session, or a persistent `Max-Age`. Call
    /// [`Self::existing_cookie`] when the browser already sent
    /// `_saml_idp`.
    pub fn new(common_domain: &'a str, lifetime: CommonDomainCookieLifetime) -> Self {
        Self {
            common_domain,
            lifetime,
            existing_cookie: None,
        }
    }

    /// Set the existing `_saml_idp` value to keep its valid entity identifiers.
    ///
    /// An empty value starts a new list. Any other value is the cookie value:
    /// percent-encoded, or already decoded with a real space between entries.
    /// A `%` that does not begin a two-digit hexadecimal escape is read as
    /// itself. A `+` is read as base64, or as a form-encoded space when that
    /// reading keeps more entries. The writer skips an entry that is empty,
    /// is not base64, or does not decode to a URI identifier of at most 1024
    /// characters, including one whose bytes are not UTF-8, and keeps the
    /// other entries in order. A value larger than 8192 bytes makes
    /// [`IdentityProvider::common_domain_cookie`](crate::IdentityProvider::common_domain_cookie)
    /// fail instead.
    pub fn existing_cookie(mut self, value: &'a str) -> Self {
        self.existing_cookie = Some(value);
        self
    }
}

/// `_saml_idp` cookie for the caller to write.
///
/// [`Self::set_cookie_header`] is the whole `Set-Cookie` value. A caller that
/// builds the cookie with its own framework writes [`Self::NAME`],
/// [`Self::value`], [`Self::PATH`], [`Self::domain`], and
/// [`Self::lifetime`], and marks the cookie `Secure`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the caller writes this cookie on the common domain"]
pub struct CommonDomainCookie {
    value: String,
    domain: String,
    lifetime: CommonDomainCookieLifetime,
}

impl CommonDomainCookie {
    /// Cookie name required by the discovery profile.
    pub const NAME: &'static str = "_saml_idp";
    /// Cookie path required by the discovery profile.
    pub const PATH: &'static str = "/";

    /// URL-encoded list of base64 identity-provider entity identifiers.
    ///
    /// This identity provider is last.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Common domain with the required leading period.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Session or persistent lifetime the caller asked for.
    pub fn lifetime(&self) -> CommonDomainCookieLifetime {
        self.lifetime
    }

    /// `Set-Cookie` header value, without the header name.
    ///
    /// The caller may append extra attributes, such as `SameSite`, after this
    /// value.
    pub fn set_cookie_header(&self) -> String {
        let mut header = format!(
            "{name}={value}; Path={path}; Domain={domain}; Secure",
            name = Self::NAME,
            value = self.value,
            path = Self::PATH,
            domain = self.domain,
        );
        if let CommonDomainCookieLifetime::Persistent { max_age } = self.lifetime {
            let seconds = max_age.as_secs();
            let _ = write!(header, "; Max-Age={seconds}");
        }
        header
    }
}

pub(crate) fn common_domain_cookie(
    entity_id: &str,
    options: RememberIdentityProvider<'_>,
) -> Result<CommonDomainCookie, SamlError> {
    if !is_entity_identifier(entity_id) {
        return Err(invalid(
            "entity identifier must be a URI of at most 1024 characters",
        ));
    }
    let domain = common_domain_attribute(options.common_domain)?;
    let lifetime = validated_lifetime(options.lifetime)?;
    let mut entity_ids = entity_ids_from_existing(options.existing_cookie)?;
    entity_ids.retain(|existing| existing != entity_id);
    entity_ids.push(entity_id.to_string());
    Ok(CommonDomainCookie {
        value: encode_cookie_value(&entity_ids),
        domain,
        lifetime,
    })
}

fn is_entity_identifier(entity_id: &str) -> bool {
    entity_id.len() <= MAX_ENTITY_IDENTIFIER_CHARACTERS
        && is_absolute_uri_reference_ascii(entity_id)
}

fn common_domain_attribute(common_domain: &str) -> Result<String, SamlError> {
    if common_domain.is_empty() {
        return Err(invalid("common domain must not be empty"));
    }
    if common_domain.starts_with('.') {
        return Err(invalid("common domain is passed without a leading period"));
    }
    if !is_ascii_hostname(common_domain) {
        return Err(invalid("common domain must be an ASCII hostname"));
    }
    if ends_in_a_number(common_domain) {
        return Err(invalid("common domain must not end in a number"));
    }
    Ok(format!(".{common_domain}"))
}

fn is_ascii_hostname(domain: &str) -> bool {
    if domain.len() > 253 {
        return false;
    }
    domain.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-'
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    })
}

// https://url.spec.whatwg.org/#ends-in-a-number-checker
fn ends_in_a_number(domain: &str) -> bool {
    let last_label = domain.rsplit_once('.').map_or(domain, |(_, last)| last);
    match last_label
        .strip_prefix("0x")
        .or_else(|| last_label.strip_prefix("0X"))
    {
        Some(hex_digits) => hex_digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => !last_label.is_empty() && last_label.bytes().all(|byte| byte.is_ascii_digit()),
    }
}

fn validated_lifetime(
    lifetime: CommonDomainCookieLifetime,
) -> Result<CommonDomainCookieLifetime, SamlError> {
    if let CommonDomainCookieLifetime::Persistent { max_age } = lifetime {
        if max_age.subsec_nanos() != 0 {
            return Err(invalid(
                "persistent discovery cookie lifetime must be a whole number of seconds",
            ));
        }
        if max_age.as_secs() == 0 {
            return Err(invalid(
                "persistent discovery cookie lifetime must be at least one second",
            ));
        }
        if max_age.as_secs() > MAX_PERSISTENT_LIFETIME_SECONDS {
            return Err(invalid(
                "persistent discovery cookie lifetime must be at most 2147483647 seconds",
            ));
        }
    }
    Ok(lifetime)
}

pub(crate) fn single_cookie_id(values: &[&str]) -> Option<EntityId> {
    let [value] = values else {
        return None;
    };
    if value.len() > MAX_EXISTING_COOKIE_BYTES {
        return None;
    }
    let bytes = STANDARD
        .decode(decode_percent(value, PlusSign::Space))
        .ok()?;
    let id = std::str::from_utf8(&bytes).ok()?;
    if !is_entity_identifier(id) {
        return None;
    }
    EntityId::try_new(id).ok()
}

fn entity_ids_from_existing(existing: Option<&str>) -> Result<Vec<String>, SamlError> {
    let Some(existing) = existing else {
        return Ok(Vec::new());
    };
    if existing.len() > MAX_EXISTING_COOKIE_BYTES {
        return Err(invalid(
            "existing common domain cookie is larger than 8192 bytes",
        ));
    }
    let base64_plus = entity_ids_from_decoded(&decode_percent(existing, PlusSign::Keep));
    let form_encoded = entity_ids_from_decoded(&decode_percent(existing, PlusSign::Space));
    Ok(if form_encoded.len() > base64_plus.len() {
        form_encoded
    } else {
        base64_plus
    })
}

fn entity_ids_from_decoded(decoded: &[u8]) -> Vec<String> {
    decoded
        .split(|byte| *byte == b' ')
        .filter_map(|token| STANDARD.decode(token).ok())
        .filter_map(|entry| String::from_utf8(entry).ok())
        .filter(|entity_id| is_entity_identifier(entity_id))
        .collect()
}

fn encode_cookie_value(entity_ids: &[String]) -> String {
    let mut raw = String::new();
    for (index, entity_id) in entity_ids.iter().enumerate() {
        if index > 0 {
            raw.push(' ');
        }
        STANDARD.encode_string(entity_id, &mut raw);
    }
    let mut value = crate::binding::encode_percent(&raw);
    let mut kept = value.as_str();
    while CommonDomainCookie::NAME.len() + kept.len() > MAX_COOKIE_NAME_AND_VALUE_BYTES {
        let Some((_, rest)) = kept.split_once("%20") else {
            break;
        };
        kept = rest;
    }
    value.drain(..value.len() - kept.len());
    value
}

#[derive(Clone, Copy)]
enum PlusSign {
    Keep,
    Space,
}

fn decode_percent(value: &str, plus: PlusSign) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escaped = match bytes.get(index + 1..index + 3) {
            Some(&[high, low]) if byte == b'%' => hex_value(high).zip(hex_value(low)),
            Some(_) | None => None,
        };
        match (byte, escaped, plus) {
            (_, Some((high, low)), _) => {
                decoded.push((high << 4) | low);
                index += 3;
            }
            (b'+', None, PlusSign::Space) => {
                decoded.push(b' ');
                index += 1;
            }
            (_, None, PlusSign::Keep | PlusSign::Space) => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    decoded
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn invalid(message: &str) -> SamlError {
    SamlError::Invalid(message.to_string())
}
