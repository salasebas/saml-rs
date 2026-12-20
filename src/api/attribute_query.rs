use super::clock::ProviderClock;
use crate::{
    Attribute, AttributeAuthority, AttributeQuery, Attributes, EntityId, MultiAttributeQuery,
    MultiAttributeQueryOutcome, NameId, SamlError, SoapChannel, SoapRequest,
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
        let mut query =
            self.authority
                .query(self.requester.clone(), subject, name, self.clock.now())?;
        query.inner.profile = self.profile;
        Ok(BoundAttributeQuery {
            query,
            clock: self.clock,
        })
    }
    /// Request several attributes in one SOAP exchange using the SP clock and signature profile.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`AttributeAuthority::query_many`].
    pub fn query_many(
        self,
        subject: NameId,
        names: &[&str],
    ) -> Result<BoundMultiAttributeQuery<'a>, SamlError> {
        let mut query =
            self.authority
                .query_many(self.requester.clone(), subject, names, self.clock.now())?;
        query.profile = self.profile;
        Ok(BoundMultiAttributeQuery {
            query,
            clock: self.clock,
        })
    }
}

/// A single outstanding attribute query bound to the service provider's clock.
#[derive(Debug)]
#[must_use = "send the SOAP request and call finish or finish_with_fault with the reply"]
pub struct BoundAttributeQuery<'a> {
    query: AttributeQuery,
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
    /// Use [`Self::finish_with_fault`] if you need the SOAP fault code.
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
        let now = received_at(self.clock)?;
        self.query.finish(envelope, channel, now)
    }

    /// Complete the query with the SP clock and signature profile.
    /// See [`AttributeQuery::finish_with_fault`] for how to handle a SOAP fault.
    ///
    /// # Examples
    ///
    /// ```
    /// # use saml_rs::{Attribute, AttributeQueryOutcome, BoundAttributeQuery, ReceivedSoapFaultCode, SoapChannel};
    /// # fn receive(query: BoundAttributeQuery<'_>, xml: &str, channel: SoapChannel, status: u16,
    /// #     record_fault: impl FnOnce(ReceivedSoapFaultCode)) -> Result<Option<Attribute>, Box<dyn std::error::Error>> {
    /// match (status, query.finish_with_fault(xml, channel)?) {
    ///     (200, AttributeQueryOutcome::Response(attribute)) => Ok(attribute),
    ///     (500, AttributeQueryOutcome::Fault(code)) => {
    ///         record_fault(code);
    ///         Err("attribute authority reported a SOAP fault".into())
    ///     }
    ///     _ => Err("unexpected HTTP status for SOAP reply".into()),
    /// }
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an out-of-range clock or the errors of
    /// [`AttributeQuery::finish_with_fault`].
    pub fn finish_with_fault(
        self,
        envelope: &str,
        channel: SoapChannel,
    ) -> Result<crate::AttributeQueryOutcome, SamlError> {
        let now = received_at(self.clock)?;
        self.query.finish_with_fault(envelope, channel, now)
    }
}

/// A query for explicitly named attributes bound to the SP clock.
#[derive(Debug)]
#[must_use = "send the SOAP request and complete the exchange"]
pub struct BoundMultiAttributeQuery<'a> {
    query: MultiAttributeQuery,
    clock: &'a ProviderClock,
}

impl BoundMultiAttributeQuery<'_> {
    /// POST this request directly to the selected endpoint without redirects.
    pub fn request(&self) -> &SoapRequest {
        self.query.request()
    }

    /// Read the SP clock again and return released attributes in request order.
    /// The authority may omit any name. Only assertion-free success yields an empty collection.
    ///
    /// # Errors
    ///
    /// Rejects an invalid clock or any reply rejected by [`MultiAttributeQuery::finish`].
    pub fn finish(self, envelope: &str, channel: SoapChannel) -> Result<Attributes, SamlError> {
        self.query
            .finish(envelope, channel, received_at(self.clock)?)
    }

    /// Report SOAP faults separately using the SP clock and signature profile.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::finish`] except for a well-formed fault.
    pub fn finish_with_fault(
        self,
        envelope: &str,
        channel: SoapChannel,
    ) -> Result<MultiAttributeQueryOutcome, SamlError> {
        self.query
            .finish_with_fault(envelope, channel, received_at(self.clock)?)
    }
}

fn received_at(clock: &ProviderClock) -> Result<std::time::SystemTime, SamlError> {
    let now = clock.now();
    crate::entity::issue_time(now)?;
    Ok(now)
}
