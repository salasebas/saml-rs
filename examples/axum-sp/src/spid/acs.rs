use std::time::SystemTime;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use saml_rs::{AuthnRequest, NameIdFormat, SsoSession, Started};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

const ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const SKEW: Duration = Duration::minutes(5);

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingSpid {
    requested: OffsetDateTime,
    minimum: u8,
}

impl PendingSpid {
    pub(crate) fn from_request(
        started: &Started<AuthnRequest>,
        minimum: u8,
    ) -> Result<Self, &'static str> {
        let form = started
            .outbound
            .post_form()
            .map_err(|_| "expected POST login")?;
        let encoded = form
            .value("SAMLRequest")
            .ok_or("missing generated request")?;
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| "invalid generated request")?;
        let xml = std::str::from_utf8(&bytes).map_err(|_| "invalid request encoding")?;
        let doc = roxmltree::Document::parse(xml).map_err(|_| "invalid request XML")?;
        let instant = doc
            .root_element()
            .attribute("IssueInstant")
            .ok_or("missing request time")?;
        let requested =
            OffsetDateTime::parse(instant, &Rfc3339).map_err(|_| "invalid request time")?;
        Ok(Self { requested, minimum })
    }

    pub(crate) fn check(&self, sso: &SsoSession, now: SystemTime) -> Result<(), &'static str> {
        let idp = sso.issuer().as_str();
        if sso.response_issuer() != Some(idp)
            || sso
                .response_issuer_format()
                .is_some_and(|format| format != ENTITY)
            || sso.assertion_issuer_format() != Some(ENTITY)
        {
            return Err("invalid SPID issuer");
        }
        let subject = sso.name_id().ok_or("missing SPID subject")?;
        if subject.format() != Some(&NameIdFormat::Transient)
            || subject.name_qualifier() != Some(idp)
            || subject.value().trim().is_empty()
        {
            return Err("invalid SPID subject");
        }
        if sso.not_before().is_none()
            || sso.not_on_or_after().is_none()
            || sso.audience_restrictions().is_empty()
        {
            return Err("missing SPID condition bound or audience");
        }
        for instant in [sso.response_issue_instant(), sso.assertion_issue_instant()] {
            if !self.in_window(instant.as_str(), now) {
                return Err("SPID issuance outside login window");
            }
        }
        for statement in sso.authn_statements() {
            if !self.accepts_level(statement.authn_context_class_uri()) {
                return Err("invalid SPID authentication level");
            }
            if statement.session_index().is_some() != (self.minimum == 1) {
                return Err("unexpected SPID session index presence");
            }
        }
        if sso.has_incomplete_attribute_statement() {
            return Err("empty SPID attribute statement or attribute");
        }
        Ok(())
    }

    fn in_window(&self, value: &str, now: SystemTime) -> bool {
        OffsetDateTime::parse(value, &Rfc3339).is_ok_and(|instant| {
            let latest = OffsetDateTime::from(now) + SKEW;
            let subnanosecond = value
                .strip_suffix('Z')
                .and_then(|utc| utc.split_once('.'))
                .is_some_and(|(_, fraction)| fraction.trim_end_matches('0').len() > 9);
            instant >= self.requested - SKEW
                && (instant < latest || (instant == latest && !subnanosecond))
        })
    }

    fn accepts_level(&self, class: Option<&str>) -> bool {
        let level = match class {
            Some("https://www.spid.gov.it/SpidL1") => 1,
            Some("https://www.spid.gov.it/SpidL2") => 2,
            Some("https://www.spid.gov.it/SpidL3") => 3,
            _ => return false,
        };
        level >= self.minimum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_window_includes_both_skew_limits() {
        let login = PendingSpid {
            requested: OffsetDateTime::UNIX_EPOCH,
            minimum: 2,
        };
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(10_123);
        assert!(!login.in_window("1969-12-31T23:54:59.999999999Z", now));
        assert!(login.in_window("1969-12-31T23:55:00Z", now));
        assert!(login.in_window("1970-01-01T00:05:10.123Z", now));
        assert!(!login.in_window("1970-01-01T00:05:10.123000001Z", now));
    }

    #[test]
    fn minimum_requires_a_known_class_at_or_above_the_request() {
        let login = PendingSpid {
            requested: OffsetDateTime::UNIX_EPOCH,
            minimum: 2,
        };
        assert!(!login.accepts_level(Some("https://www.spid.gov.it/SpidL1")));
        assert!(login.accepts_level(Some("https://www.spid.gov.it/SpidL2")));
        assert!(login.accepts_level(Some("https://www.spid.gov.it/SpidL3")));
        assert!(!login.accepts_level(Some("https://www.spid.gov.it/SpidL4")));
        assert!(!login.accepts_level(None));
    }
}
