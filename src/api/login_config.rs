use crate::browser::{AcsEndpoint, SloEndpoint};
use crate::config::{
    CertificatePem, Credentials, EntityId, IdpDescriptor, MetadataTrustPolicy, SpConfig,
};

use super::{SamlError, ServiceProvider};

/// Configure one HTTP-POST assertion consumer and an optional HTTP-Redirect logout endpoint.
#[derive(Debug, Clone)]
#[must_use = "call build to validate the service provider"]
pub struct ServiceProviderBuilder {
    entity_id: String,
    acs: Option<String>,
    slo: Option<String>,
    credentials: Credentials,
}

impl ServiceProvider {
    /// Start a service provider with the defaults of [`SpConfig::builder`].
    ///
    /// Set the required [assertion consumer URL](ServiceProviderBuilder::acs) before you build.
    /// Without [signing credentials](ServiceProviderBuilder::credentials), requests
    /// go out unsigned even when the IdP requests a signature.
    /// For other bindings or policy settings, pass a [`SpConfig`] to [`Self::new`].
    pub fn builder(entity_id: impl Into<String>) -> ServiceProviderBuilder {
        ServiceProviderBuilder {
            entity_id: entity_id.into(),
            acs: None,
            slo: None,
            credentials: Credentials::default(),
        }
    }
}

impl ServiceProviderBuilder {
    /// Set the URL that receives SAML responses over HTTP-POST.
    pub fn acs(mut self, url: impl Into<String>) -> Self {
        self.acs = Some(url.into());
        self
    }

    /// Set the single logout URL for HTTP-Redirect.
    ///
    /// To send logout messages, supply a signing key with [`Self::credentials`].
    pub fn slo(mut self, url: impl Into<String>) -> Self {
        self.slo = Some(url.into());
        self
    }

    /// Set the local credentials for signing and decryption.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Validate the configuration and create the service provider.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if the assertion consumer URL is missing.
    /// An invalid entity ID, URL, or credential also fails validation.
    /// See [`crate::SpConfigBuilder::build`] for crypto provider requirements.
    pub fn build(self) -> Result<ServiceProvider, SamlError> {
        let entity_id = EntityId::try_new(self.entity_id)?;
        let acs = self
            .acs
            .ok_or_else(|| SamlError::Invalid("missing assertion consumer URL".into()))?;
        let mut config =
            SpConfig::builder(entity_id, AcsEndpoint::post(acs)?).credentials(self.credentials);
        if let Some(url) = self.slo {
            config = config.slo_endpoint(SloEndpoint::redirect(url)?);
        }
        Ok(ServiceProvider::new(config.build()?))
    }
}

impl IdpDescriptor {
    /// Verify signed IdP metadata against the expected entity ID and pinned certificates.
    ///
    /// Obtain the publisher's signing certificates independently of the XML.
    /// Any one of the pinned certificates can verify the signature.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::from_metadata_xml`] with
    /// [`MetadataTrustPolicy::RequireSignature`], including [`SamlError::SignatureMissing`]
    /// for unsigned metadata.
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
}
