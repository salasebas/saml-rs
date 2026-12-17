use std::time::SystemTime;

use crate::constants::{
    attribute_name_format::URI,
    namespace::{ASSERTION, DSIG, PROTOCOL},
};
use crate::entity::{generate_id, issue_instant_at};
use crate::model::{received_name_id, validate_issued_name_id, validate_name_id_format};
use crate::validator::{offset_datetime_from_system_time, TimeWindow};
use crate::xml::{
    any_uri::{collapse_whitespace, is_absolute_uri_reference},
    protocol_element::{at_most_one_child, issuer_format_is_entity, SamlElement},
    status::read_status,
    write::{write_name_id, XmlWriter},
};
use crate::{
    Attribute, AttributeAuthority, Attributes, ClockSkew, EntityId, NameId, NameIdFormat,
    SamlError, SoapChannel, SoapRequest, XmlLimits,
};

/// A single outstanding query. Consume it with [`Self::finish`] on the same SOAP exchange.
pub struct AttributeQuery {
    request: SoapRequest,
    id: String,
    requester: EntityId,
    authority: AttributeAuthority,
    subject: NameId,
    name: String,
}

impl std::fmt::Debug for AttributeQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttributeQuery")
            .field("id", &self.id)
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
        self.validity.ensure_valid_at(now)?;
        crate::config::validate_entity_id_syntax(requester.as_str())?;
        let format = subject.format().map(NameIdFormat::as_uri);
        validate_name_id_format(format)?;
        validate_issued_name_id(format, subject.value(), (&subject).into())?;
        if !is_absolute_uri_reference(name)
            || crate::model::is_name_id_format(format, crate::model::ENCRYPTED_FORMAT)
            || subject.value().contains('\r')
            || [
                Some(name),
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
                "expected a plaintext NameID and an attribute URI that round-trip through XML"
                    .into(),
            ));
        }
        let id = generate_id();
        let mut xml = XmlWriter::new();
        xml.start(
            "p:AttributeQuery",
            &[
                ("xmlns:p", PROTOCOL),
                ("xmlns:a", ASSERTION),
                ("ID", &id),
                ("Version", "2.0"),
                ("IssueInstant", &issue_instant_at(now)?),
                ("Destination", self.endpoint.as_str()),
            ],
        );
        xml.text_element("a:Issuer", &[], requester.as_str());
        xml.start("a:Subject", &[]);
        write_name_id(
            &mut xml,
            "a:NameID",
            format,
            subject.value(),
            (&subject).into(),
        );
        xml.end("a:Subject");
        xml.empty("a:Attribute", &[("Name", name), ("NameFormat", URI)]);
        xml.end("p:AttributeQuery");
        Ok(AttributeQuery {
            request: SoapRequest::try_new(self.endpoint.clone(), &xml.finish())?,
            id,
            requester,
            authority: self.clone(),
            subject,
            name: name.to_owned(),
        })
    }
}

impl AttributeQuery {
    /// POST this envelope with its headers to the selected endpoint. Do not follow redirects.
    pub fn request(&self) -> &SoapRequest {
        &self.request
    }

    /// Read the requested attribute, or `None` for success without an assertion.
    /// Attest the actual channel only after authenticating the configured authority.
    /// The application handles TLS, timeouts and the HTTP status.
    ///
    /// # Errors
    ///
    /// Rejects insufficient channel protection, expired metadata, failed status,
    /// a mismatched issuer, request, subject or audience, and unsupported content.
    /// Accepts at most one plaintext assertion. Verifies each response and assertion
    /// signature with the selected authority's metadata keys and
    /// [`StrictRsaSha2`](crate::XmlSignatureProfile::StrictRsaSha2).
    /// Rejects signed messages without a crypto provider or a usable signing key.
    pub fn finish(
        self,
        envelope: &str,
        channel: SoapChannel,
        now: SystemTime,
    ) -> Result<Option<Attribute>, SamlError> {
        if channel != SoapChannel::mutually_authenticated_confidential() {
            return Err(SamlError::SoapChannelProtection);
        }
        self.authority.validity.ensure_valid_at(now)?;
        let limits = XmlLimits::default();
        let (body, response) = crate::soap::read_soap_status_response(
            envelope,
            limits,
            None,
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
        let signed_response = at_most_one_child(&response, DSIG, "Signature")?.is_some();
        let signed_assertion = assertion
            .map(|a| at_most_one_child(a, DSIG, "Signature"))
            .transpose()?
            .flatten()
            .is_some();
        if signed_response || signed_assertion {
            #[cfg(not(crypto))]
            return Err(SamlError::Unsupported(
                "signature verification requires a crypto provider feature".into(),
            ));
            #[cfg(crypto)]
            {
                use crate::crypto::verify::VerifiedEmbeddedSignature;

                let verified = crate::crypto::verify::verify_present_signatures(
                    &mut 0,
                    &body.xml,
                    &self.authority.signing_keys()?,
                    None,
                    limits,
                    crate::XmlSignatureProfile::StrictRsaSha2,
                )?;
                if signed_response
                    != verified
                        .iter()
                        .any(VerifiedEmbeddedSignature::response_covered)
                    || signed_assertion
                        != verified
                            .iter()
                            .any(VerifiedEmbeddedSignature::assertion_directly_covered)
                {
                    return Err(SamlError::SignedReferenceMismatch);
                }
            }
        }
        read_status(&body.xml, limits)?.require_success()?;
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
            return Ok(None);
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
        let attr = required(statement, "Attribute")?;
        only(attr, &["AttributeValue"])?;
        let attributes = Attributes::received(assertion, &body.xml)?;
        let value = attributes
            .into_iter()
            .next()
            .filter(|a| {
                a.name() == self.name && a.name_format() == Some(&crate::AttributeNameFormat::Uri)
            })
            .ok_or_else(|| SamlError::ProtocolProfile("unexpected query attribute".into()))?;
        Ok(Some(value))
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
