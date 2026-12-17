use super::{role::lists_saml2, validity::LifetimeBounds, MetadataValidity};
use crate::constants::{namespace::METADATA, Binding};
use crate::xml::{any_uri::collapse_whitespace, protocol_element::parse_saml};
use crate::{EndpointUrl, EntityId, MetadataTrustPolicy, SamlError, XmlLimits};

/// The SOAP service of a SAML attribute authority.
#[derive(Debug, Clone)]
pub struct AttributeAuthority {
    pub(crate) entity: EntityId,
    pub(crate) endpoint: EndpointUrl,
    pub(crate) validity: MetadataValidity,
}

impl AttributeAuthority {
    /// Select the first HTTPS SOAP AttributeService in a standalone EntityDescriptor.
    /// With [`MetadataTrustPolicy::Unverified`], authenticate the document independently.
    /// Refresh the metadata according to the publisher's cache policy.
    ///
    /// # Errors
    ///
    /// Returns an error for a trust failure, wrong entity, invalid lifetime or missing service.
    pub fn from_metadata_xml(
        expected: EntityId,
        xml: &str,
        trust: MetadataTrustPolicy<'_>,
    ) -> Result<Self, SamlError> {
        let entity = parse_saml(xml)?;
        if !entity.is(METADATA, "EntityDescriptor")
            || entity.attr("entityID").map(collapse_whitespace).as_deref()
                != Some(expected.as_str())
        {
            return Err(SamlError::Invalid(
                "expected the configured attribute authority's EntityDescriptor".into(),
            ));
        }
        crate::config::ensure_metadata_trust(xml, trust, XmlLimits::default(), None)?;
        for role in entity
            .children
            .iter()
            .filter(|r| r.is(METADATA, "AttributeAuthorityDescriptor") && lists_saml2(r))
        {
            for service in &role.children {
                if !service.is(METADATA, "AttributeService")
                    || service.attr("Binding").map(collapse_whitespace).as_deref()
                        != Some(Binding::Soap.urn())
                {
                    continue;
                }
                let location = collapse_whitespace(&service.required_attr("Location")?);
                let url =
                    url::Url::parse(&location).map_err(|e| SamlError::Invalid(e.to_string()))?;
                if url.scheme() != "https"
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.fragment().is_some()
                {
                    continue;
                }
                let mut bounds = LifetimeBounds::from_path(&[&entity]);
                bounds.push(role);
                return Ok(Self {
                    entity: expected,
                    endpoint: EndpointUrl::try_new(location)?,
                    validity: MetadataValidity::from_bounds(&bounds)?,
                });
            }
        }
        Err(SamlError::MissingMetadata(
            "HTTPS SOAP AttributeService".into(),
        ))
    }
}
