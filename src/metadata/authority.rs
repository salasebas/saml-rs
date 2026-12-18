use super::{role::lists_saml2, validity::LifetimeBounds, MetadataValidity};
use crate::config::MetadataSignatureScope;
use crate::constants::{namespace::METADATA, Binding};
use crate::xml::{any_uri::collapse_whitespace, protocol_element::parse_saml};
use crate::{CertificatePem, EndpointUrl, EntityId, MetadataTrustPolicy, SamlError};

/// The SOAP service of a SAML attribute authority.
#[derive(Debug, Clone)]
pub struct AttributeAuthority {
    pub(crate) entity: EntityId,
    pub(crate) endpoint: EndpointUrl,
    #[cfg(crypto)]
    signing_chains: std::sync::Arc<[Vec<String>]>,
    #[cfg(crypto)]
    signing_keys: std::sync::Arc<std::sync::OnceLock<Vec<CertificatePem>>>,
    pub(crate) validity: MetadataValidity,
}

impl AttributeAuthority {
    #[cfg(crypto)]
    pub(crate) fn signing_keys(&self) -> Result<&[CertificatePem], SamlError> {
        if let Some(keys) = self.signing_keys.get() {
            return Ok(keys);
        }
        let mut chains = crate::crypto::keys::CertificateChains::default();
        let keys = self
            .signing_chains
            .iter()
            .map(|chain| {
                let certificates: Vec<_> = chain.iter().map(String::as_str).collect();
                chains.select(&certificates).map(CertificatePem::new)
            })
            .collect::<Result<_, _>>()?;
        Ok(self.signing_keys.get_or_init(|| keys))
    }

    /// Verify the expected authority's metadata and select its first eligible HTTPS SOAP service.
    ///
    /// Pin the publisher's signing certificates independently of the XML.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`EntityId::try_new`] and [`Self::from_metadata_xml`]
    /// with [`MetadataTrustPolicy::RequireSignature`].
    pub fn from_signed_metadata(
        expected_entity_id: impl Into<String>,
        xml: &str,
        trusted_certificates: &[CertificatePem],
    ) -> Result<Self, SamlError> {
        Self::from_metadata_xml(
            EntityId::try_new(expected_entity_id)?,
            xml,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates,
            },
        )
    }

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
        crate::config::ensure_metadata_trust(xml, &entity, trust, MetadataSignatureScope::Root)?;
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
                    #[cfg(crypto)]
                    signing_chains: super::key_certificates::authority_signing_chains(role),
                    #[cfg(crypto)]
                    signing_keys: Default::default(),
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
