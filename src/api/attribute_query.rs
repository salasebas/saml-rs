use super::clock::ProviderClock;
use crate::{
    Attribute, AttributeAuthority, AttributeQuery, EntityId, NameId, SamlError, SoapChannel,
    SoapRequest,
};

/// A service provider paired with one attribute authority.
#[derive(Debug, Clone, Copy)]
pub struct AttributeAuthorityPeer<'a> {
    pub(super) requester: &'a EntityId,
    pub(super) clock: &'a ProviderClock,
    pub(super) profile: crate::XmlSignatureProfile,
    pub(super) authority: &'a AttributeAuthority,
}

impl<'a> AttributeAuthorityPeer<'a> {
    /// Request one URI-named attribute using the SP's entity ID and clock.
    ///
    /// Use a NameID that the authority recognizes for this SP. Send the
    /// request over a confidential, mutually authenticated SOAP channel.
    /// The result does not change the login session.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`AttributeAuthority::query`], including expired
    /// metadata, invalid identifiers, or an out-of-range clock.
    pub fn query(self, subject: NameId, name: &str) -> Result<BoundAttributeQuery<'a>, SamlError> {
        let query =
            self.authority
                .query(self.requester.clone(), subject, name, self.clock.now())?;
        Ok(BoundAttributeQuery {
            query,
            clock: self.clock,
            profile: self.profile,
        })
    }
}

/// A single outstanding attribute query bound to the service provider's clock.
#[derive(Debug)]
#[must_use = "send the SOAP request and call finish with the response"]
pub struct BoundAttributeQuery<'a> {
    query: AttributeQuery,
    profile: crate::XmlSignatureProfile,
    clock: &'a ProviderClock,
}

impl BoundAttributeQuery<'_> {
    /// POST this envelope with its headers to the selected endpoint. Do not follow redirects.
    pub fn request(&self) -> &SoapRequest {
        self.query.request()
    }

    /// Read the SP clock again and check the response on the same SOAP exchange.
    ///
    /// Authenticate the configured authority before you attest the actual channel.
    /// Returns `None` for success without an assertion.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an out-of-range clock or the errors of
    /// [`AttributeQuery::finish`], including insufficient channel protection or
    /// metadata that expired during the exchange.
    pub fn finish(
        self,
        envelope: &str,
        channel: SoapChannel,
    ) -> Result<Option<Attribute>, SamlError> {
        let now = self.clock.now();
        crate::entity::issue_time(now)?;
        self.query
            .finish_with_profile(envelope, channel, now, self.profile)
    }
}
