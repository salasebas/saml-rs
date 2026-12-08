use std::fmt::Write as _;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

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
    /// A `+` inside a base64 entry stays a `+`. The writer skips a decoded
    /// entry that is not a URI identifier of at most 1024 characters,
    /// including one whose bytes are not UTF-8. A value that does not decode
    /// to a list of base64 entries makes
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
    let mut entity_ids: Vec<String> = entries_from_existing(options.existing_cookie)?
        .into_iter()
        .filter_map(|entry| String::from_utf8(entry).ok())
        .filter(|existing| existing != entity_id && is_entity_identifier(existing))
        .collect();
    entity_ids.push(entity_id.to_string());
    let mut value = encode_cookie_value(&entity_ids);
    while CommonDomainCookie::NAME.len() + value.len() > MAX_COOKIE_NAME_AND_VALUE_BYTES
        && entity_ids.len() > 1
    {
        entity_ids.remove(0);
        value = encode_cookie_value(&entity_ids);
    }
    Ok(CommonDomainCookie {
        value,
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

fn entries_from_existing(existing: Option<&str>) -> Result<Vec<Vec<u8>>, SamlError> {
    let Some(existing) = existing.filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    if existing.len() > MAX_EXISTING_COOKIE_BYTES {
        return Err(invalid(
            "existing common domain cookie is larger than 8192 bytes",
        ));
    }
    let literal = entries_from_decoded(&decode_percent(existing, PlusSign::Keep)?);
    let literal_is_text = matches!(
        &literal,
        Ok(entries) if entries.iter().all(|entry| str::from_utf8(entry).is_ok())
    );
    if literal_is_text || !existing.as_bytes().contains(&b'+') {
        return literal;
    }
    match decode_percent(existing, PlusSign::Space)
        .and_then(|form_decoded| entries_from_decoded(&form_decoded))
    {
        Ok(entries) => Ok(entries),
        Err(error) => literal.or(Err(error)),
    }
}

fn entries_from_decoded(decoded: &str) -> Result<Vec<Vec<u8>>, SamlError> {
    if decoded.is_empty() {
        return Ok(Vec::new());
    }
    decoded.split(' ').map(entry_from_token).collect()
}

fn entry_from_token(token: &str) -> Result<Vec<u8>, SamlError> {
    if token.is_empty() {
        return Err(invalid("existing common domain cookie has an empty entry"));
    }
    STANDARD
        .decode(token)
        .map_err(|_| invalid("existing common domain cookie entry is not base64"))
}

fn encode_cookie_value(entity_ids: &[String]) -> String {
    let mut raw = String::new();
    for (index, entity_id) in entity_ids.iter().enumerate() {
        if index > 0 {
            raw.push(' ');
        }
        raw.push_str(&STANDARD.encode(entity_id.as_bytes()));
    }
    encode_percent(&raw)
}

fn encode_percent(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
        ) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[(byte >> 4) as usize]));
            encoded.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
    }
    encoded
}

#[derive(Clone, Copy)]
enum PlusSign {
    Keep,
    Space,
}

fn decode_percent(value: &str, plus: PlusSign) -> Result<String, SamlError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' if matches!(plus, PlusSign::Space) => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let hex = bytes.get(index + 1..index + 3).ok_or_else(|| {
                    invalid("existing common domain cookie has a truncated percent escape")
                })?;
                let high = hex_value(hex[0])?;
                let low = hex_value(hex[1])?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            byte if byte.is_ascii() => {
                decoded.push(byte);
                index += 1;
            }
            _ => {
                return Err(invalid(
                    "existing common domain cookie is not URL-encoded text",
                ));
            }
        }
    }
    String::from_utf8(decoded)
        .map_err(|_| invalid("existing common domain cookie is not URL-encoded text"))
}

fn hex_value(byte: u8) -> Result<u8, SamlError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(invalid(
            "existing common domain cookie has a percent escape that is not hexadecimal",
        )),
    }
}

fn invalid(message: &str) -> SamlError {
    SamlError::Invalid(message.to_string())
}
