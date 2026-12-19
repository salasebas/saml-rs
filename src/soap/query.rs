use std::time::SystemTime;

use super::{envelope, SoapRequest};
use crate::attribute_query::PendingQuery;
use crate::constants::{
    attribute_name_format::URI,
    namespace::{ASSERTION, PROTOCOL},
};
use crate::entity::issue_instant_at;
use crate::xml::{
    is_xml_char,
    write::{write_name_id, XmlWriter},
};
use crate::{NameIdFormat, SamlError, XmlLimits};

impl SoapRequest {
    pub(crate) fn attribute_query(
        query: &PendingQuery,
        now: SystemTime,
    ) -> Result<Self, SamlError> {
        let endpoint = query.authority.endpoint.clone();
        let mut xml = XmlWriter::new();
        xml.start(
            "p:AttributeQuery",
            &[
                ("xmlns:p", PROTOCOL),
                ("xmlns:a", ASSERTION),
                ("ID", &query.id),
                ("Version", "2.0"),
                ("IssueInstant", &issue_instant_at(now)?),
                ("Destination", endpoint.as_str()),
            ],
        );
        xml.text_element("a:Issuer", &[], query.requester.as_str());
        xml.start("a:Subject", &[]);
        write_name_id(
            &mut xml,
            "a:NameID",
            query.subject.format().map(NameIdFormat::as_uri),
            query.subject.value(),
            (&query.subject).into(),
        );
        xml.end("a:Subject");
        xml.empty("a:Attribute", &[("Name", &query.name), ("NameFormat", URI)]);
        xml.end("p:AttributeQuery");

        let payload = xml.finish();
        let limits = XmlLimits::default();
        if payload.len() > limits.max_attribute_value_bytes
            || payload.len() > limits.max_element_text_bytes
            || payload.len() > limits.max_bytes
            || !payload.chars().all(is_xml_char)
        {
            return Self::try_new(endpoint, &payload);
        }
        Ok(Self {
            endpoint,
            envelope: envelope(&payload),
        })
    }
}
