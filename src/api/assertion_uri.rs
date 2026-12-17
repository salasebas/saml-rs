use std::fmt;
use std::time::SystemTime;

use crate::binding::{decode_base64, single_query_value};
use crate::constants::url_params;
use crate::http_header::{CACHE_CONTROL, PRAGMA};
use crate::validator::{offset_datetime_from_system_time, system_time_from_offset_datetime};
use crate::xml::dom::parse_document;
use crate::xml::fragment::standalone_element;
use crate::xml::name::is_ncname;
use crate::xml::{decode_utf8, parse_saml_utc_instant};
use crate::{
    AssertionId, HttpHeader, IdentityProvider, Outbound, SamlError, ServiceProviderPeer,
    SpDescriptor, SsoResponse, TimeWindowField, XmlLimits,
};

/// A signed login assertion retained for the SAML URI binding (Bindings §3.7).
///
/// Keep it private and index it by issuer and [ID](Self::id). Never replace an
/// entry with a different assertion at the same URI. Delete it by
/// [its deadline](Self::not_on_or_after), or sooner to revoke access.
/// Retrieval does not consume it or extend the original login.
pub struct IssuedAssertion {
    id: AssertionId,
    issuer: String,
    audience: String,
    not_before: SystemTime,
    not_on_or_after: SystemTime,
    xml: String,
}

impl fmt::Debug for IssuedAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAssertion")
            .field("not_on_or_after", &self.not_on_or_after)
            .finish_non_exhaustive()
    }
}

impl IssuedAssertion {
    /// The original assertion ID.
    pub fn id(&self) -> &AssertionId {
        &self.id
    }

    /// The exclusive `Conditions` deadline.
    pub fn not_on_or_after(&self) -> SystemTime {
        self.not_on_or_after
    }

    /// Send these headers with the successful HTTP response.
    pub fn headers(&self) -> &[HttpHeader] {
        const HEADERS: &[HttpHeader] = &[
            HttpHeader::new("Content-Type", "application/samlassertion+xml"),
            CACHE_CONTROL,
            PRAGMA,
        ];
        HEADERS
    }
}

impl AssertionId {
    /// Read the raw query after `?` at a SAML URI endpoint (Bindings §3.7.5.1).
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] unless the query contains just one
    /// `ID` parameter with an XML ID. Wildcards are forbidden.
    pub fn from_uri_query(query: &str) -> Result<Self, SamlError> {
        let invalid = || SamlError::Invalid("expected a single assertion ID parameter".into());
        if query.contains('&') {
            return Err(invalid());
        }
        let id = single_query_value(query, "ID")?
            .filter(|id| is_ncname(id))
            .ok_or_else(invalid)?;
        Self::try_new(id)
    }
}

impl Outbound<SsoResponse> {
    /// Copy a signed assertion from the POST or SimpleSign form for later
    /// [retrieval](IdentityProvider::resolve_assertion). Nothing is kept automatically.
    ///
    /// Returns `None` for an error response, an encrypted assertion, an
    /// artifact, or an assertion without its own signature. The SP advertises
    /// `WantAssertionsSigned` with [`crate::AssertionSignaturePolicy::RequireSigned`].
    ///
    /// # Errors
    ///
    /// Returns an error if the generated response cannot be decoded or its
    /// assertion lacks the issuer, audience, ID or validity window.
    /// Returns [`SamlError::TimeWindowInvalid`] if the platform cannot
    /// represent the exact validity window.
    pub fn issued_assertion(&self) -> Result<Option<IssuedAssertion>, SamlError> {
        let crate::OutboundDelivery::PostForm(form) = self.delivery() else {
            return Ok(None);
        };
        let Some(encoded) = form.value(url_params::SAML_RESPONSE) else {
            return Ok(None);
        };
        let xml = decode_utf8(decode_base64(encoded)?)?;
        let doc = parse_document(&xml, XmlLimits::unbounded())?;
        let Some(assertion) = doc.root.child_named("Assertion") else {
            return Ok(None);
        };
        if assertion.child_named("Signature").is_none() {
            return Ok(None);
        }
        let invalid = || SamlError::Invalid("incomplete issued assertion".into());
        let conditions = assertion.child_named("Conditions").ok_or_else(invalid)?;
        let instant = |name| {
            let date = conditions
                .attr(name)
                .and_then(parse_saml_utc_instant)
                .ok_or_else(invalid)?;
            let field = TimeWindowField::Conditions;
            let instant = system_time_from_offset_datetime(date, field)?;
            if offset_datetime_from_system_time(instant)? != date {
                return Err(SamlError::TimeWindowInvalid { field });
            }
            Ok(instant)
        };
        let audience = conditions
            .child_named("AudienceRestriction")
            .and_then(|restriction| restriction.child_named("Audience"))
            .ok_or_else(invalid)?;
        Ok(Some(IssuedAssertion {
            id: AssertionId::try_new(assertion.attr("ID").ok_or_else(invalid)?)?,
            issuer: assertion
                .child_named("Issuer")
                .ok_or_else(invalid)?
                .text
                .clone(),
            audience: audience.text.clone(),
            not_before: instant("NotBefore")?,
            not_on_or_after: instant("NotOnOrAfter")?,
            xml: standalone_element(&xml, assertion.start, assertion.end)?,
        }))
    }
}

impl ServiceProviderPeer<'_> {
    /// Retrieve the original signed assertion for the selected SP.
    ///
    /// Authenticate and authorize the SP over a confidential, integrity-protected
    /// channel before selecting it or looking up the requested ID. Return HTTP 403
    /// on refusal. Never select the SP from the ID or the stored entry.
    /// Return HTTP 404 for a missing entry or `None` (wrong issuer, audience, ID or time).
    /// Send the XML unchanged with [`IssuedAssertion::headers`]. Retrieval
    /// must not establish another login.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::resolve_assertion`] for expired
    /// SP metadata or an out-of-range IdP clock.
    pub fn resolve_assertion<'a>(
        self,
        requested: &AssertionId,
        issued: &'a IssuedAssertion,
    ) -> Result<Option<&'a str>, SamlError> {
        self.idp.resolve_assertion(self.sp, requested, issued)
    }
}

impl IdentityProvider {
    /// Resolve a SAML URI to the original assertion for its authenticated SP.
    ///
    /// Authenticate and authorize the requester over a confidential,
    /// integrity-protected channel before lookup. Select `authenticated_sp`
    /// from that identity, never from the query or the stored assertion.
    /// Refuse unauthorized requests with HTTP 403.
    ///
    /// Pass the [requested ID](AssertionId::from_uri_query) and the entry
    /// from your store. Return HTTP 404 for a missing entry or `None` (wrong
    /// issuer, audience, ID or time). On success send the XML unchanged with
    /// [`IssuedAssertion::headers`]. The assertion retains its original
    /// subject confirmation and must not establish a new login.
    ///
    /// # Errors
    ///
    /// Returns an error for expired SP metadata or an out-of-range IdP clock.
    pub fn resolve_assertion<'a>(
        &self,
        authenticated_sp: &SpDescriptor,
        requested: &AssertionId,
        issued: &'a IssuedAssertion,
    ) -> Result<Option<&'a str>, SamlError> {
        let now = self.now();
        crate::entity::issue_time(now)?;
        authenticated_sp.ensure_valid_at(now)?;
        Ok((requested == &issued.id
            && authenticated_sp.entity_id().as_str() == issued.audience
            && self.engine().entity_id() == issued.issuer
            && issued.not_before <= now
            && now < issued.not_on_or_after)
            .then_some(issued.xml.as_str()))
    }
}
