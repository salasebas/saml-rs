//! SOAP envelopes and the PAOS HTTP header for Enhanced Client/Proxy SSO.

use crate::constants::namespace::{ASSERTION, PROTOCOL};
use crate::error::SamlError;
use crate::soap::{self, SOAP_ACTOR_NEXT, SOAP_NAMESPACE};
use crate::xml::write::{Prefixes, XmlWriter};
use crate::xml::XmlLimits;

pub(super) const PAOS_VERSION: &str = "urn:liberty:paos:2003-08";
pub(super) const ECP_PROFILE: &str = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp";
pub(super) const PAOS_MEDIA_TYPE: &str = "application/vnd.paos+xml";

/// Check the `Accept` and `PAOS` headers that identify an enhanced client.
///
/// Call this before you start ECP login if you identify enhanced clients by
/// their HTTP headers. Both headers are required for this check.
///
/// Pass the two field values. A leading `Accept:` or `PAOS:` name is
/// ignored. The PAOS version and ECP service value must each use matching
/// quotes. The check accepts double quotes from the corrected SAML profile
/// example and single quotes for compatibility with the original example.
///
/// # Errors
///
/// Returns [`SamlError::ProtocolProfile`] when `Accept` omits
/// `application/vnd.paos+xml` or excludes it with `q=0`, or when the PAOS header omits the
/// quoted PAOS version or the quoted ECP service value.
///
/// # Examples
///
/// ```
/// use saml_rs::{check_paos_client_headers, SamlError};
///
/// let paos = r#"ver="urn:liberty:paos:2003-08";"urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp""#;
/// assert!(check_paos_client_headers("text/html, application/vnd.paos+xml", paos).is_ok());
/// assert!(matches!(check_paos_client_headers("text/html", paos), Err(SamlError::ProtocolProfile(_))));
/// ```
pub fn check_paos_client_headers(accept: &str, paos: &str) -> Result<(), SamlError> {
    let accept = header_value(accept, "Accept");
    if !lists_media_type(accept, PAOS_MEDIA_TYPE) {
        return Err(SamlError::ProtocolProfile(
            "Accept must include application/vnd.paos+xml".into(),
        ));
    }
    let paos = header_value(paos, "PAOS");
    if !has_paos_version(paos) {
        return Err(SamlError::ProtocolProfile(
            "PAOS header must include ver=\"urn:liberty:paos:2003-08\" with matching quotes".into(),
        ));
    }
    if !header_tokens(paos, &[',', ';'], &['"', '\''])
        .any(|token| matches_quoted(token, ECP_PROFILE))
    {
        return Err(SamlError::ProtocolProfile(
            "PAOS header must include \"urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp\" with matching quotes"
                .into(),
        ));
    }
    Ok(())
}

pub(super) struct SpToEcp<'a> {
    pub(super) prefixes: Prefixes<'a>,
    pub(super) response_consumer_url: &'a str,
    pub(super) provider_name: Option<&'a str>,
    pub(super) is_passive: Option<bool>,
    pub(super) issuer: &'a str,
    pub(super) identity_provider_id: &'a str,
    pub(super) identity_provider_loc: &'a str,
    pub(super) relay_state: Option<&'a str>,
    pub(super) authn_request_xml: &'a str,
}

pub(super) fn sp_to_ecp_envelope(input: &SpToEcp<'_>) -> String {
    let mut header = XmlWriter::new();
    header.empty(
        "paos:Request",
        &[
            ("xmlns:paos", PAOS_VERSION),
            ("responseConsumerURL", input.response_consumer_url),
            ("service", ECP_PROFILE),
            ("SOAP-ENV:mustUnderstand", "1"),
            ("SOAP-ENV:actor", SOAP_ACTOR_NEXT),
        ],
    );

    let mut ecp_attrs = vec![
        ("xmlns:ecp", ECP_PROFILE),
        ("SOAP-ENV:mustUnderstand", "1"),
        ("SOAP-ENV:actor", SOAP_ACTOR_NEXT),
    ];
    if let Some(provider_name) = input.provider_name {
        ecp_attrs.push(("ProviderName", provider_name));
    }
    let is_passive = match input.is_passive {
        Some(true) => "true",
        Some(false) | None => "false",
    };
    ecp_attrs.push(("IsPassive", is_passive));
    header.start("ecp:Request", &ecp_attrs);
    let prefixes = input.prefixes;
    header.text_element(
        &prefixes.assertion("Issuer"),
        &[(&prefixes.xmlns_assertion(), ASSERTION)],
        input.issuer,
    );
    header.start(
        &prefixes.protocol("IDPList"),
        &[(&prefixes.xmlns_protocol(), PROTOCOL)],
    );
    header.empty(
        &prefixes.protocol("IDPEntry"),
        &[
            ("ProviderID", input.identity_provider_id),
            ("Loc", input.identity_provider_loc),
        ],
    );
    header.end(&prefixes.protocol("IDPList"));
    header.end("ecp:Request");
    if let Some(relay_state) = input.relay_state {
        header.text_element(
            "ecp:RelayState",
            &[
                ("xmlns:ecp", ECP_PROFILE),
                ("SOAP-ENV:mustUnderstand", "1"),
                ("SOAP-ENV:actor", SOAP_ACTOR_NEXT),
            ],
            relay_state,
        );
    }
    envelope(
        &header.finish().replace('\r', "&#13;"),
        input.authn_request_xml,
    )
}

pub(super) struct IdpToEcp<'a> {
    pub(super) assertion_consumer_service_url: &'a str,
    pub(super) response_xml: &'a str,
}

pub(super) fn idp_to_ecp_envelope(input: &IdpToEcp<'_>) -> String {
    let mut header = XmlWriter::new();
    header.empty(
        "ecp:Response",
        &[
            ("xmlns:ecp", ECP_PROFILE),
            ("SOAP-ENV:mustUnderstand", "1"),
            ("SOAP-ENV:actor", SOAP_ACTOR_NEXT),
            (
                "AssertionConsumerServiceURL",
                input.assertion_consumer_service_url,
            ),
        ],
    );
    envelope(&header.finish(), input.response_xml)
}

fn envelope(header_xml: &str, body_xml: &str) -> String {
    format!(
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"{SOAP_NAMESPACE}\"><SOAP-ENV:Header>{header_xml}</SOAP-ENV:Header><SOAP-ENV:Body>{body_xml}</SOAP-ENV:Body></SOAP-ENV:Envelope>"
    )
}

pub(super) fn read_paos_request(envelope: &str, limits: XmlLimits) -> Result<String, SamlError> {
    let body = soap::read_with_headers(envelope, limits, |entry| {
        if entry.is(ECP_PROFILE, "RelayState") {
            return Err(SamlError::ProtocolProfile(
                "the ECP must retain RelayState".into(),
            ));
        }
        Ok(false)
    })?;
    protocol_message(body, "AuthnRequest")
}

pub(super) fn read_paos_response(
    envelope: &str,
    limits: XmlLimits,
) -> Result<(String, Option<String>), SamlError> {
    let mut relay_state = None;
    let mut saw_response = false;
    let body = soap::read_with_headers(envelope, limits, |entry| {
        let is_relay = entry.is(ECP_PROFILE, "RelayState");
        if !is_relay && !entry.is(PAOS_VERSION, "Response") {
            return Ok(false);
        }
        if soap::header_actor(entry) != SOAP_ACTOR_NEXT
            || crate::xml::xs_boolean(entry.attr_ns(SOAP_NAMESPACE, "mustUnderstand")) != Some(true)
            || !entry.children.is_empty()
        {
            return Err(SamlError::ProtocolProfile(
                "invalid PAOS response header".into(),
            ));
        }
        if is_relay {
            if relay_state.is_some() {
                return Err(SamlError::ProtocolProfile(
                    "duplicate ecp:RelayState".into(),
                ));
            }
            relay_state = Some(entry.text.to_string());
        } else {
            if saw_response || entry.attr("refToMessageID").is_some() || !entry.text.is_empty() {
                return Err(SamlError::ProtocolProfile(
                    "unexpected paos:Response content or repetition".into(),
                ));
            }
            saw_response = true;
        }
        Ok(true)
    })?;
    Ok((protocol_message(body, "Response")?, relay_state))
}

fn protocol_message(body: soap::SoapBody, name: &str) -> Result<String, SamlError> {
    if body.has_inherited_xml_attributes {
        return Err(SamlError::ProtocolProfile(
            "PAOS requires a standalone message without inherited xml:* attributes".into(),
        ));
    }
    if body.namespace != PROTOCOL || body.local_name != name {
        return Err(SamlError::ProtocolProfile(format!(
            "SOAP body must contain one samlp:{name}"
        )));
    }
    Ok(body.xml)
}

fn header_value<'a>(header: &'a str, name: &str) -> &'a str {
    let trimmed = header.trim();
    let Some((field, value)) = trimmed.split_once(':') else {
        return trimmed;
    };
    if field.trim().eq_ignore_ascii_case(name) {
        value.trim()
    } else {
        trimmed
    }
}

fn lists_media_type(header: &str, media_type: &str) -> bool {
    header_tokens(header, &[','], &['"']).any(|range| {
        let mut listed = false;
        for part in header_tokens(range, &[';'], &['"']) {
            if part.eq_ignore_ascii_case(media_type) {
                listed = true;
            } else if let Some((name, value)) = part.split_once('=') {
                if name.trim_end().eq_ignore_ascii_case("q") && !positive_weight(value.trim_start())
                {
                    return false;
                }
            }
        }
        listed
    })
}

fn positive_weight(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let nonzero = fraction.bytes().any(|byte| byte != b'0');
    matches!((whole, nonzero), ("0", true) | ("1", false))
}

fn header_tokens<'a>(
    header: &'a str,
    separators: &'static [char],
    quotes: &'static [char],
) -> impl Iterator<Item = &'a str> {
    let mut quote = None;
    let mut escaped = false;
    header
        .split(move |character| {
            if let Some(delimiter) = quote {
                if !escaped && character == delimiter {
                    quote = None;
                }
                escaped = !escaped && character == '\\';
            } else if quotes.contains(&character) {
                quote = Some(character);
            } else {
                return separators.contains(&character);
            }
            false
        })
        .map(str::trim)
}

fn has_paos_version(header: &str) -> bool {
    header_tokens(header, &[';'], &['"', '\'']).any(|segment| {
        segment.split_once('=').is_some_and(|(name, value)| {
            name.trim_end() == "ver"
                && header_tokens(value, &[','], &['"', '\''])
                    .take_while(|version| version.starts_with(['"', '\'']))
                    .any(|version| matches_quoted(version, PAOS_VERSION))
        })
    })
}

fn matches_quoted(token: &str, expected: &str) -> bool {
    ['"', '\''].into_iter().any(|quote| {
        token
            .strip_prefix(quote)
            .and_then(|value| value.strip_suffix(quote))
            == Some(expected)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const E54_PAOS_HEADER: &str = concat!(
        "ver=\"urn:liberty:paos:2003-08\";",
        "\"urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp\""
    );

    #[test]
    fn e54_header_is_accepted() {
        let accept = "text/html; application/vnd.paos+xml";
        assert!(check_paos_client_headers(accept, E54_PAOS_HEADER).is_ok());
    }

    #[test]
    fn original_profile_header_is_accepted() -> Result<(), SamlError> {
        let paos =
            "ver='urn:liberty:paos:2003-08' ; 'urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp'";
        check_paos_client_headers(PAOS_MEDIA_TYPE, paos)
    }

    #[test]
    fn escaped_quote_does_not_end_paos_value() -> Result<(), SamlError> {
        let paos = r#"ver="urn:liberty:paos:2003-08";"urn:example:service?option=\";on";"urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp""#;
        check_paos_client_headers(PAOS_MEDIA_TYPE, paos)
    }

    #[test]
    fn paos_values_need_matching_quotes() {
        for paos in [
            r#""urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp";ver='urn:liberty:paos:2003-08""#,
            r#"ver="urn:liberty:paos:2003-08";'urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp""#,
        ] {
            assert!(
                matches!(
                    check_paos_client_headers(PAOS_MEDIA_TYPE, paos),
                    Err(SamlError::ProtocolProfile(_))
                ),
                "accepted {paos}"
            );
        }
    }

    #[test]
    fn comma_separated_double_quotes_are_accepted() {
        let paos =
            "ver=\"urn:liberty:paos:2003-08\",\"urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp\"";
        assert!(check_paos_client_headers("application/vnd.paos+xml", paos).is_ok());
    }

    #[test]
    fn paos_version_can_follow_another_version_but_not_an_extension() -> Result<(), SamlError> {
        let versions = format!(r#"ver="urn:example:new","{PAOS_VERSION}";"{ECP_PROFILE}""#);
        check_paos_client_headers(PAOS_MEDIA_TYPE, &versions)?;
        let extension = format!(
            r#"ver="urn:example:new",ext="urn:example:ext","{PAOS_VERSION}";"{ECP_PROFILE}""#
        );
        assert!(matches!(
            check_paos_client_headers(PAOS_MEDIA_TYPE, &extension),
            Err(SamlError::ProtocolProfile(message)) if message.contains("ver=")
        ));
        Ok(())
    }

    #[test]
    fn ver_attribute_name_must_match_exactly() {
        let ecp = "\"urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp\"";
        for paos in [
            format!("server=\"urn:liberty:paos:2003-08\";{ecp}"),
            format!("xver=\"urn:liberty:paos:2003-08\";{ecp}"),
            format!("version=\"urn:liberty:paos:2003-08\";{ecp}"),
            format!("cover=\"urn:liberty:paos:2003-08\";{ecp}"),
        ] {
            assert!(
                matches!(
                    check_paos_client_headers("application/vnd.paos+xml", &paos),
                    Err(SamlError::ProtocolProfile(_))
                ),
                "accepted {paos}"
            );
        }
    }

    #[test]
    fn ecp_service_must_be_its_own_token() {
        for paos in [
            r#"ver="urn:liberty:paos:2003-08";foo="urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp""#,
            r#"ver="urn:liberty:paos:2003-08";"urn:example:service;'urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp';option""#,
        ] {
            assert!(
                matches!(
                    check_paos_client_headers(PAOS_MEDIA_TYPE, paos),
                    Err(SamlError::ProtocolProfile(_))
                ),
                "accepted {paos}"
            );
        }
    }

    #[test]
    fn accept_without_paos_is_rejected() {
        assert!(matches!(
            check_paos_client_headers("text/html", E54_PAOS_HEADER),
            Err(SamlError::ProtocolProfile(_))
        ));
        for accept in [
            "application/vnd.paos+xml;q=0, text/html",
            "application/vnd.paos+xml;name=O'Reilly;q=0",
            "text/html; application/vnd.paos+xml; Q=0.000",
            r#"text/html; title="x;application/vnd.paos+xml;y""#,
        ] {
            assert!(
                matches!(
                    check_paos_client_headers(accept, E54_PAOS_HEADER),
                    Err(SamlError::ProtocolProfile(_))
                ),
                "{accept}"
            );
        }
        assert!(check_paos_client_headers(
            "text/html;name=O'Reilly;q=0, application/vnd.paos+xml;q=0.001",
            E54_PAOS_HEADER,
        )
        .is_ok());
    }

    #[test]
    fn paos_messages_cannot_inherit_xml_attributes() {
        let xml = format!(
            r#"<s:Envelope xmlns:s="{SOAP_NAMESPACE}"><s:Body xml:lang="fr"><AuthnRequest xmlns="{PROTOCOL}"/></s:Body></s:Envelope>"#
        );
        assert!(matches!(
            read_paos_request(&xml, XmlLimits::default()),
            Err(SamlError::ProtocolProfile(_))
        ));
    }

    #[test]
    fn paos_rejects_ambiguous_response_headers() {
        let attrs = format!(r#"SOAP-ENV:mustUnderstand="1" SOAP-ENV:actor="{SOAP_ACTOR_NEXT}""#);
        let relay = format!(r#"<RelayState xmlns="{ECP_PROFILE}" {attrs}>state</RelayState>"#);
        let response = format!(r#"<Response xmlns="{PROTOCOL}"/>"#);
        for header in [
            relay.repeat(2),
            relay.replace("state", "<nested/>"),
            relay.replace("SOAP-ENV:actor", "actor"),
            relay.replace("SOAP-ENV:mustUnderstand", "mustUnderstand"),
            format!(r#"<Response xmlns="{PAOS_VERSION}" {attrs} refToMessageID="_unknown"/>"#),
        ] {
            assert!(
                matches!(
                    read_paos_response(&envelope(&header, &response), XmlLimits::default()),
                    Err(SamlError::SoapEnvelope {
                        fault: soap::SoapFaultCode::Client,
                        ..
                    })
                ),
                "{header}"
            );
        }
    }

    #[test]
    fn omitted_is_passive_is_false_on_the_ecp_request() -> Result<(), SamlError> {
        let envelope = sp_to_ecp_envelope(&SpToEcp {
            prefixes: Prefixes::of(&crate::entity::EntitySetting::default())?,
            response_consumer_url: "https://sp.example.com/acs?a=1&b=2",
            provider_name: Some("A\"B&C"),
            is_passive: None,
            issuer: "https://sp.example.com/metadata",
            identity_provider_id: "https://idp.example.com/metadata",
            identity_provider_loc: "https://idp.example.com/soap",
            relay_state: Some("a\r\nb&c"),
            authn_request_xml: "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_1\"></samlp:AuthnRequest>",
        });
        assert!(envelope.contains("IsPassive=\"false\""));
        let root = crate::xml::dom::parse_qualified_document(&envelope, XmlLimits::default())?;
        let state = root
            .descendants()
            .find(|entry| entry.is(ECP_PROFILE, "RelayState"));
        assert_eq!(state.map(|entry| entry.text.as_str()), Some("a\r\nb&c"));
        assert!(envelope.contains("ProviderName=\"A&quot;B&amp;C\""));
        assert!(envelope.contains("responseConsumerURL=\"https://sp.example.com/acs?a=1&amp;b=2\""));
        Ok(())
    }

    #[test]
    fn requested_is_passive_true_is_carried() -> Result<(), SamlError> {
        let envelope = sp_to_ecp_envelope(&SpToEcp {
            prefixes: Prefixes::of(&crate::entity::EntitySetting::default())?,
            response_consumer_url: "https://sp.example.com/acs",
            provider_name: None,
            is_passive: Some(true),
            issuer: "https://sp.example.com/metadata",
            identity_provider_id: "https://idp.example.com/metadata",
            identity_provider_loc: "https://idp.example.com/soap",
            relay_state: None,
            authn_request_xml: "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_1\"></samlp:AuthnRequest>",
        });
        assert!(envelope.contains("IsPassive=\"true\""));
        Ok(())
    }
}
