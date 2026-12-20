use std::collections::HashMap;
use std::time::SystemTime;

use crate::constants::namespace::{ASSERTION, DSIG, PROTOCOL};
use crate::entity::generate_id;
use crate::model::{received_name_id, validate_issued_name_id, validate_name_id_format};
use crate::validator::{offset_datetime_from_system_time, TimeWindow};
use crate::xml::{
    any_uri::collapse_whitespace,
    protocol_element::{at_most_one_child, issuer_format_is_entity, SamlElement},
    status::status_from_root,
};
use crate::{
    Attribute, AttributeAuthority, Attributes, ClockSkew, EntityId, NameId, NameIdFormat,
    SamlError, SoapChannel, SoapRequest, XmlLimits,
};

/// The reply to an attribute query on an authenticated SOAP exchange.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the reply is either a successful SAML response or a SOAP fault"
)]
pub enum AttributeQueryOutcome {
    /// The requested attribute, or `None` for success without an assertion.
    Response(Option<Attribute>),
    /// A SOAP fault code. This is not a verified SAML refusal.
    Fault(crate::ReceivedSoapFaultCode),
}

/// The reply to a query for a collection of attributes.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a successful SAML response or a SOAP fault"
)]
pub enum MultiAttributeQueryOutcome {
    /// Released attributes in request order. An assertion-free success yields an empty collection.
    Response(Attributes),
    /// A SOAP fault code. This is not a verified SAML refusal.
    Fault(crate::ReceivedSoapFaultCode),
}

/// A single outstanding query. Call [`Self::finish`] or [`Self::finish_with_fault`] on the same SOAP exchange.
#[derive(Debug)]
pub struct AttributeQuery {
    pub(crate) inner: MultiAttributeQuery,
}

/// One outstanding SOAP request for explicitly named attributes.
#[must_use = "send the SOAP request and complete the exchange"]
pub struct MultiAttributeQuery {
    request: SoapRequest,
    pending: PendingQuery,
    pub(crate) profile: crate::XmlSignatureProfile,
}

pub(crate) struct PendingQuery {
    pub(crate) id: String,
    pub(crate) requester: EntityId,
    pub(crate) authority: AttributeAuthority,
    pub(crate) subject: NameId,
    pub(crate) positions: HashMap<String, usize>,
}

impl std::fmt::Debug for MultiAttributeQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiAttributeQuery")
            .field("id", &self.pending.id)
            .finish_non_exhaustive()
    }
}

impl AttributeAuthority {
    /// Request all values of one URI-named attribute for a known subject.
    /// Use a NameID that the authority recognizes for this requester.
    /// Send the request only over a confidential, mutually authenticated channel.
    /// To use an SP's entity ID and clock, select the authority with
    /// [`ServiceProvider::attribute_authority`](crate::ServiceProvider::attribute_authority).
    ///
    /// # Errors
    ///
    /// Returns an error for expired metadata, invalid identifiers or invalid XML.
    pub fn query(
        &self,
        requester: EntityId,
        subject: NameId,
        name: &str,
        now: SystemTime,
    ) -> Result<AttributeQuery, SamlError> {
        self.query_many(requester, subject, &[name], now)
            .map(|inner| AttributeQuery { inner })
    }

    /// Request all values of the named attributes in one SOAP exchange.
    /// Supply unique absolute URI names in the desired result order.
    /// Send the request only over a confidential, mutually authenticated channel.
    ///
    /// # Examples
    ///
    /// ```
    /// # use saml_rs::{AttributeAuthority, AttributeNameFormat, EntityId, NameId, SamlError, SoapChannel, SoapRequest};
    /// # use std::time::SystemTime;
    /// # fn lookup(aa: &AttributeAuthority, requester: EntityId, subject: NameId,
    /// #     post_mtls: impl FnOnce(&SoapRequest) -> Result<(String, SoapChannel), SamlError>,
    /// # ) -> Result<(), SamlError> {
    /// let names = ["urn:oid:0.9.2342.19200300.100.1.3", "urn:oid:2.5.4.42"];
    /// let query = aa.query_many(requester, subject, &names, SystemTime::now())?;
    /// let (xml, channel) = post_mtls(query.request())?;
    /// let released = query.finish(&xml, channel, SystemTime::now())?;
    /// let uri = released.in_format(&AttributeNameFormat::Uri);
    /// let mail = uri.text_values(names[0])?;
    /// let given_name = uri.text_values(names[1])?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Rejects empty or duplicate selections, invalid identifiers, expired metadata
    /// and requests outside the XML limits.
    pub fn query_many(
        &self,
        requester: EntityId,
        subject: NameId,
        names: &[&str],
        now: SystemTime,
    ) -> Result<MultiAttributeQuery, SamlError> {
        self.validity.ensure_valid_at(now)?;
        crate::config::validate_entity_id_syntax(requester.as_str())?;
        let format = subject.format().map(NameIdFormat::as_uri);
        validate_name_id_format(format)?;
        validate_issued_name_id(format, subject.value(), (&subject).into())?;
        if names.is_empty() {
            return Err(SamlError::Invalid(
                "expected at least one attribute URI".into(),
            ));
        }
        if crate::model::is_name_id_format(format, crate::model::ENCRYPTED_FORMAT)
            || subject.value().contains('\r')
            || [
                format,
                subject.name_qualifier(),
                subject.sp_name_qualifier(),
                subject.sp_provided_id(),
            ]
            .into_iter()
            .flatten()
            .any(|s| s.contains(['\r', '\n', '\t']))
        {
            return Err(SamlError::Invalid(
                "expected a plaintext NameID that round-trips through XML".into(),
            ));
        }
        let mut pending = PendingQuery {
            id: generate_id(),
            requester,
            authority: self.clone(),
            subject,
            positions: HashMap::new(),
        };
        Ok(MultiAttributeQuery {
            request: SoapRequest::attribute_query(&mut pending, names, now)?,
            pending,
            profile: crate::SpValidationPolicy::default().xml_signatures,
        })
    }
}

impl AttributeQuery {
    /// POST this envelope with its headers to the selected endpoint. Do not follow redirects.
    pub fn request(&self) -> &SoapRequest {
        self.inner.request()
    }

    /// Read the requested attribute, or `None` for success without an assertion.
    /// Attest the actual channel only after authenticating the configured authority.
    /// The application handles TLS, timeouts and the HTTP status.
    /// Use [`Self::finish_with_fault`] to distinguish SOAP faults from malformed replies.
    ///
    /// # Errors
    ///
    /// Rejects insufficient channel protection, expired metadata, failed status,
    /// a mismatched issuer, request, subject or audience, and unsupported content.
    /// Accepts at most one plaintext assertion. Verifies each response and assertion
    /// signature with the selected authority's metadata keys and
    /// the default [`SpValidationPolicy`](crate::SpValidationPolicy) signature profile.
    /// Rejects signed messages without a crypto provider or a usable signing key.
    pub fn finish(
        self,
        envelope: &str,
        channel: SoapChannel,
        now: SystemTime,
    ) -> Result<Option<Attribute>, SamlError> {
        self.inner
            .finish(envelope, channel, now)
            .map(|values| values.into_iter().next())
    }

    /// Complete the exchange with the checks of [`Self::finish`] and report SOAP faults separately.
    ///
    /// Authenticate the authority before attesting the channel. Keep remote codes
    /// out of browser responses. A fault does not authorize an automatic retry.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::finish`] except for a well-formed SOAP fault.
    /// Malformed fault fields return [`SamlError::Xml`].
    pub fn finish_with_fault(
        self,
        envelope: &str,
        channel: SoapChannel,
        now: SystemTime,
    ) -> Result<AttributeQueryOutcome, SamlError> {
        Ok(
            match self.inner.finish_with_fault(envelope, channel, now)? {
                MultiAttributeQueryOutcome::Response(values) => {
                    AttributeQueryOutcome::Response(values.into_iter().next())
                }
                MultiAttributeQueryOutcome::Fault(code) => AttributeQueryOutcome::Fault(code),
            },
        )
    }
}

impl MultiAttributeQuery {
    /// POST this request directly to the selected endpoint without redirects.
    pub fn request(&self) -> &SoapRequest {
        &self.request
    }

    /// Return only released attributes in request order. Look them up by name
    /// because the authority can omit any selection without giving a reason.
    /// Only success without an assertion yields an empty collection.
    ///
    /// # Errors
    ///
    /// Applies the checks of [`AttributeQuery::finish`]. Rejects the entire reply
    /// for repeated or unsolicited attributes, missing or non-URI formats,
    /// or an empty statement.
    pub fn finish(
        self,
        envelope: &str,
        channel: SoapChannel,
        now: SystemTime,
    ) -> Result<Attributes, SamlError> {
        drop(self.request);
        let body = self.pending.read_reply(envelope, channel, now)?;
        self.pending.response(envelope, body, now, self.profile)
    }

    /// Complete the same exchange and distinguish a SOAP fault from a SAML reply.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::finish`] except for a well-formed fault.
    pub fn finish_with_fault(
        self,
        envelope: &str,
        channel: SoapChannel,
        now: SystemTime,
    ) -> Result<MultiAttributeQueryOutcome, SamlError> {
        drop(self.request);
        let body = self.pending.read_reply(envelope, channel, now)?;
        if let Some(code) =
            crate::soap::read_fault_code(&body.namespace, &body.local_name, &body.xml)?
        {
            return Ok(MultiAttributeQueryOutcome::Fault(code));
        }
        self.pending
            .response(envelope, body, now, self.profile)
            .map(MultiAttributeQueryOutcome::Response)
    }
}

impl PendingQuery {
    fn read_reply(
        &self,
        envelope: &str,
        channel: SoapChannel,
        now: SystemTime,
    ) -> Result<crate::soap::SoapBody, SamlError> {
        if channel != SoapChannel::mutually_authenticated_confidential() {
            return Err(SamlError::SoapChannelProtection);
        }
        self.authority.validity.ensure_valid_at(now)?;
        crate::soap::read_soap_body(envelope, XmlLimits::default())
    }

    fn response(
        self,
        envelope: &str,
        body: crate::soap::SoapBody,
        now: SystemTime,
        profile: crate::XmlSignatureProfile,
    ) -> Result<Attributes, SamlError> {
        let response = crate::soap::parse_status_response(
            &body,
            XmlLimits::default(),
            "Response",
            "expected an AttributeQuery Response",
            &self.id,
        )?;
        check_issuer(&response, self.authority.entity.as_str())?;
        if response.attr("Destination").is_some() {
            return Err(SamlError::ProtocolProfile(
                "no receiving URL for a synchronous query response".into(),
            ));
        }

        let assertion = at_most_one_child(&response, ASSERTION, "Assertion")?;
        let signed_id = |element: &SamlElement| {
            at_most_one_child(element, DSIG, "Signature")?
                .map(|_| element.required_attr("ID"))
                .transpose()
        };
        let response_id = signed_id(&response)?;
        let assertion_id = assertion.map(signed_id).transpose()?.flatten();
        if response_id.is_some() || assertion_id.is_some() {
            #[cfg(not(crypto))]
            {
                let _ = (envelope, profile);
                return Err(SamlError::Unsupported(
                    "signature verification requires a crypto provider feature".into(),
                ));
            }
            #[cfg(crypto)]
            crate::crypto::verify::verify_query_signatures(
                envelope,
                body.message_start,
                response_id.as_deref(),
                assertion_id.as_deref(),
                self.authority.signing_keys()?,
                profile,
            )?;
        }
        status_from_root(&response)?.require_success()?;
        if response.children.iter().any(|e| {
            !e.is(DSIG, "Signature")
                && !e.is(PROTOCOL, "Status")
                && !e.is(ASSERTION, "Issuer")
                && !e.is(ASSERTION, "Assertion")
        }) {
            return Err(SamlError::Unsupported(
                "unexpected query response content".into(),
            ));
        }
        let Some(assertion) = assertion else {
            return Ok(Attributes::default());
        };
        only(
            assertion,
            &["Issuer", "Subject", "Conditions", "AttributeStatement"],
        )?;
        assertion.required_attr("ID")?;
        assertion.required_issue_instant()?;
        if assertion.attr("Version") != Some("2.0") {
            return Err(SamlError::ProtocolProfile(
                "expected a SAML 2.0 assertion".into(),
            ));
        }
        check_issuer(assertion, self.authority.entity.as_str())?;
        self.check_subject(required(assertion, "Subject")?, now)?;
        let conditions = required(assertion, "Conditions")?;
        check_window(conditions, now)?;
        only(conditions, &["AudienceRestriction"])?;
        if conditions.children.is_empty() {
            return Err(SamlError::ProtocolProfile("missing query audience".into()));
        }
        for group in &conditions.children {
            only(group, &["Audience"])?;
            if !group.children.iter().any(|a| {
                a.children.is_empty() && collapse_whitespace(&a.text) == self.requester.as_str()
            }) {
                return Err(SamlError::ProtocolProfile("query audience mismatch".into()));
            }
        }
        let statement = required(assertion, "AttributeStatement")?;
        only(statement, &["Attribute"])?;
        let count = statement.children.len();
        if count == 0 || count > self.positions.len() {
            return Err(SamlError::ProtocolProfile(
                "unexpected query attribute count".into(),
            ));
        }
        for attr in &statement.children {
            only(attr, &["AttributeValue"])?;
        }
        let attributes = Attributes::received(assertion, &body.xml)?;
        if attributes.as_slice().len() != count {
            return Err(SamlError::ProtocolProfile(
                "duplicate query attribute".into(),
            ));
        }
        let mut ordered = vec![None; self.positions.len()];
        for attribute in attributes {
            let position = self
                .positions
                .get(attribute.name())
                .filter(|_| attribute.name_format() == Some(&crate::AttributeNameFormat::Uri))
                .ok_or_else(|| SamlError::ProtocolProfile("unexpected query attribute".into()))?;
            ordered[*position] = Some(attribute);
        }
        Ok(ordered.into_iter().flatten().collect())
    }

    fn check_subject(&self, subject: &SamlElement, now: SystemTime) -> Result<(), SamlError> {
        only(subject, &["NameID", "SubjectConfirmation"])?;
        let id = required(subject, "NameID")?;
        if !id.children.is_empty()
            || id.attrs.iter().any(|(ns, key, _)| {
                ns.is_some()
                    || !matches!(
                        key.as_str(),
                        "NameQualifier" | "SPNameQualifier" | "SPProvidedID" | "Format"
                    )
            })
            || !self.subject.strongly_matches(&received_name_id(id))
            || self.subject.format().is_some() != id.attr("Format").is_some()
        {
            return Err(SamlError::ProtocolProfile("query subject mismatch".into()));
        }
        if let Some(confirmation) = at_most_one_child(subject, ASSERTION, "SubjectConfirmation")? {
            if confirmation.attr("Method") == Some("urn:oasis:names:tc:SAML:2.0:cm:sender-vouches")
                && confirmation.children.is_empty()
                && confirmation.text.trim().is_empty()
            {
                return Ok(());
            }
            only(confirmation, &["SubjectConfirmationData"])?;
            let data = required(confirmation, "SubjectConfirmationData")?;
            if confirmation.attr("Method") != Some("urn:oasis:names:tc:SAML:2.0:cm:bearer")
                || !data.children.is_empty()
                || data.attr("Address").is_some()
                || data.attr("Recipient") != Some(self.requester.as_str())
                || data.attr("InResponseTo") != Some(&self.id)
            {
                return Err(SamlError::ProtocolProfile(
                    "unsupported query subject confirmation".into(),
                ));
            }
            check_window(data, now)?;
        }
        Ok(())
    }
}

fn only(parent: &SamlElement, allowed: &[&str]) -> Result<(), SamlError> {
    if parent.children.iter().any(|child| {
        !(parent.is(ASSERTION, "Assertion") && child.is(DSIG, "Signature"))
            && !allowed.iter().any(|name| child.is(ASSERTION, name))
    }) {
        return Err(SamlError::Unsupported(format!(
            "unexpected content in {}",
            parent.local_name
        )));
    }
    Ok(())
}

fn required<'a>(parent: &'a SamlElement, name: &str) -> Result<&'a SamlElement, SamlError> {
    at_most_one_child(parent, ASSERTION, name)?.ok_or_else(|| {
        SamlError::ProtocolProfile(format!("missing {name} in {}", parent.local_name))
    })
}

fn check_issuer(parent: &SamlElement, expected: &str) -> Result<(), SamlError> {
    let issuer = required(parent, "Issuer")?;
    if !issuer.children.is_empty()
        || issuer.text != expected
        || !issuer_format_is_entity(issuer.attr("Format").map(collapse_whitespace).as_deref())
    {
        return Err(SamlError::ProtocolProfile(
            "expected attribute authority issuer".into(),
        ));
    }
    Ok(())
}

fn check_window(element: &SamlElement, now: SystemTime) -> Result<(), SamlError> {
    let window = TimeWindow {
        not_before: element.attr("NotBefore"),
        not_on_or_after: element.attr("NotOnOrAfter"),
    };
    if !window.contains(offset_datetime_from_system_time(now)?, ClockSkew::strict()) {
        return Err(SamlError::ProtocolProfile(
            "query assertion outside its time window".into(),
        ));
    }
    Ok(())
}
