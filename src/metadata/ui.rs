use std::collections::HashSet;
use std::net::IpAddr;
use std::num::NonZeroU32;

use super::description::is_language_tag;
use super::write::MetadataWriter;
use super::LocalizedValue;
use crate::error::SamlError;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::is_xml_char;
use crate::xml::protocol_element::SamlElement;

pub(super) const NS: &str = "urn:oasis:names:tc:SAML:metadata:ui";
const XML: &str = "http://www.w3.org/XML/1998/namespace";

/// Login and discovery information for one role. Empty values omit the container.
///
/// Treat all values as untrusted. Sanitize text and URLs for the display context
/// and apply a resource policy before loading images, including inline data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UiInfo {
    /// Short names, one per language.
    pub display_names: Vec<LocalizedValue>,
    /// Standalone descriptions, one per language.
    pub descriptions: Vec<LocalizedValue>,
    /// Space-separated keywords with `+` for spaces within a keyword.
    pub keywords: Vec<LocalizedValue>,
    /// Links to more information.
    pub information_urls: Vec<LocalizedValue>,
    /// Links to privacy statements.
    pub privacy_statement_urls: Vec<LocalizedValue>,
    /// Images in publication order. The crate never fetches them.
    pub logos: Vec<Logo>,
}

/// An MDUI logo with its rendered size in pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "LogoType fixes the URI, dimensions and optional language"
)]
pub struct Logo {
    /// Image location or inline data URI.
    pub url: String,
    /// Rendered width.
    pub width: NonZeroU32,
    /// Rendered height.
    pub height: NonZeroU32,
    /// Language of the image, if specified.
    pub lang: Option<String>,
}

/// Discovery suggestions from one IdP role. Never use them to authorize access.
/// The caller decides how to interpret domains and geographic coordinates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiscoHints {
    /// IPv4 or IPv6 CIDR blocks.
    pub ip_hints: Vec<String>,
    /// DNS domains.
    pub domain_hints: Vec<String>,
    /// Geographic coordinates as `geo:` URIs.
    pub geolocation_hints: Vec<String>,
}

fn children<'a>(
    elements: &'a [SamlElement],
    name: &str,
) -> Result<Vec<&'a SamlElement>, SamlError> {
    let mut matching = elements.iter().filter(|e| e.is(NS, name));
    let Some(container) = matching.next() else {
        return Ok(Vec::new());
    };
    if matching.next().is_some()
        || container.children.is_empty()
        || !container.text.trim().is_empty()
    {
        return Err(SamlError::Invalid(format!(
            "expected one nonempty mdui:{name}"
        )));
    }
    let mut result = Vec::new();
    for child in &container.children {
        if *child.namespace == *NS {
            if !child.children.is_empty() {
                return Err(SamlError::Invalid(format!(
                    "mdui:{} requires simple content",
                    child.local_name
                )));
            }
            result.push(child);
        }
    }
    Ok(result)
}

fn validate_url(value: &str) -> Result<(), SamlError> {
    if !is_absolute_uri_reference(value)
        || !url::Url::parse(&collapse_whitespace(value))
            .is_ok_and(|url| matches!(url.scheme(), "https" | "http" | "data"))
    {
        return Err(SamlError::Invalid(
            "expected an HTTP, HTTPS or data URL in UIInfo".into(),
        ));
    }
    Ok(())
}

impl UiInfo {
    fn localized(&self) -> [(&'static str, &[LocalizedValue]); 5] {
        [
            ("mdui:DisplayName", &self.display_names),
            ("mdui:Description", &self.descriptions),
            ("mdui:Keywords", &self.keywords),
            ("mdui:InformationURL", &self.information_urls),
            ("mdui:PrivacyStatementURL", &self.privacy_statement_urls),
        ]
    }

    pub(super) fn is_empty(&self) -> bool {
        self.logos.is_empty() && self.localized().iter().all(|(_, v)| v.is_empty())
    }

    fn validate(&self) -> Result<(), SamlError> {
        for (name, values) in self.localized() {
            let mut languages = HashSet::new();
            for value in values {
                if !is_language_tag(&value.lang)
                    || !languages.insert(value.lang.to_ascii_lowercase())
                {
                    return Err(SamlError::Invalid(format!(
                        "invalid or repeated xml:lang on {name}"
                    )));
                }
                if !value.value.chars().all(is_xml_char) {
                    return Err(SamlError::Invalid(format!("invalid XML text in {name}")));
                }
                if name.ends_with("URL") {
                    validate_url(&value.value)?;
                }
            }
        }
        for logo in &self.logos {
            if logo
                .lang
                .as_deref()
                .is_some_and(|lang| !is_language_tag(lang))
            {
                return Err(SamlError::Invalid("invalid xml:lang on mdui:Logo".into()));
            }
            validate_url(&logo.url)?;
        }
        Ok(())
    }

    pub(super) fn read(elements: &[SamlElement]) -> Result<Self, SamlError> {
        let mut info = Self::default();
        for child in children(elements, "UIInfo")? {
            let lang = child.attr_ns(XML, "lang");
            let values = match child.local_name.as_str() {
                "DisplayName" => &mut info.display_names,
                "Description" => &mut info.descriptions,
                "Keywords" => &mut info.keywords,
                "InformationURL" => &mut info.information_urls,
                "PrivacyStatementURL" => &mut info.privacy_statement_urls,
                "Logo" => {
                    let dimension = |name| {
                        child
                            .attr(name)
                            .and_then(|v| v.trim().parse().ok())
                            .ok_or_else(|| {
                                SamlError::Invalid(format!("missing or invalid mdui:Logo {name}"))
                            })
                    };
                    info.logos.push(Logo {
                        url: collapse_whitespace(&child.text),
                        width: dimension("width")?,
                        height: dimension("height")?,
                        lang: lang.map(str::to_owned),
                    });
                    continue;
                }
                _ => return Err(SamlError::Invalid("unknown MDUI child in UIInfo".into())),
            };
            let lang = lang.ok_or_else(|| {
                SamlError::Invalid(format!("mdui:{} requires xml:lang", child.local_name))
            })?;
            let value = if child.local_name.ends_with("URL") {
                collapse_whitespace(&child.text)
            } else {
                child.text.to_string()
            };
            values.push(LocalizedValue::new(lang, value));
        }
        info.validate()?;
        Ok(info)
    }

    pub(super) fn write(&self, w: &mut MetadataWriter) -> Result<(), SamlError> {
        if self.is_empty() {
            return Ok(());
        }
        self.validate()?;
        w.start("mdui:UIInfo", &[("xmlns:mdui", NS)]);
        for (name, values) in self.localized() {
            for value in values {
                w.text_element_with_attrs(name, &[("xml:lang", &value.lang)], &value.value);
            }
        }
        for logo in &self.logos {
            let width = logo.width.to_string();
            let height = logo.height.to_string();
            let mut attrs = vec![("width", width.as_str()), ("height", height.as_str())];
            if let Some(lang) = &logo.lang {
                attrs.push(("xml:lang", lang));
            }
            w.text_element_with_attrs("mdui:Logo", &attrs, &logo.url);
        }
        w.end("mdui:UIInfo");
        Ok(())
    }
}

impl DiscoHints {
    pub(super) fn is_empty(&self) -> bool {
        self.ip_hints.is_empty()
            && self.domain_hints.is_empty()
            && self.geolocation_hints.is_empty()
    }

    fn validate(&self) -> Result<(), SamlError> {
        for block in &self.ip_hints {
            if !block.split_once('/').is_some_and(|(ip, prefix)| {
                let Ok(ip) = ip.parse::<IpAddr>() else {
                    return false;
                };
                prefix.bytes().all(|b| b.is_ascii_digit())
                    && prefix
                        .parse::<u8>()
                        .is_ok_and(|bits| bits <= if ip.is_ipv4() { 32 } else { 128 })
            }) {
                return Err(SamlError::Invalid("expected CIDR in mdui:IPHint".into()));
            }
        }
        for domain in &self.domain_hints {
            if domain.is_empty()
                || !domain.chars().all(is_xml_char)
                || domain.contains(char::is_whitespace)
            {
                return Err(SamlError::Invalid("invalid mdui:DomainHint".into()));
            }
        }
        for geo in &self.geolocation_hints {
            if !is_absolute_uri_reference(geo)
                || !url::Url::parse(&collapse_whitespace(geo))
                    .is_ok_and(|url| url.scheme() == "geo" && !url.path().is_empty())
            {
                return Err(SamlError::Invalid(
                    "expected geo URI in mdui:GeolocationHint".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn read(elements: &[SamlElement]) -> Result<Self, SamlError> {
        let mut hints = Self::default();
        for child in children(elements, "DiscoHints")? {
            match child.local_name.as_str() {
                "IPHint" => hints.ip_hints.push(child.text.to_string()),
                "DomainHint" => hints.domain_hints.push(child.text.to_string()),
                "GeolocationHint" => hints
                    .geolocation_hints
                    .push(collapse_whitespace(&child.text)),
                _ => {
                    return Err(SamlError::Invalid(
                        "unknown MDUI child in DiscoHints".into(),
                    ))
                }
            }
        }
        hints.validate()?;
        Ok(hints)
    }

    pub(super) fn write(&self, w: &mut MetadataWriter) -> Result<(), SamlError> {
        if self.is_empty() {
            return Ok(());
        }
        self.validate()?;
        w.start("mdui:DiscoHints", &[("xmlns:mdui", NS)]);
        for (name, values) in [
            ("mdui:IPHint", &self.ip_hints),
            ("mdui:DomainHint", &self.domain_hints),
            ("mdui:GeolocationHint", &self.geolocation_hints),
        ] {
            for value in values {
                w.text_element(name, value);
            }
        }
        w.end("mdui:DiscoHints");
        Ok(())
    }
}
