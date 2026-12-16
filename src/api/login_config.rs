use crate::browser::{AcsEndpoint, EndpointUrl, SloEndpoint, SsoEndpoint, SsoRequestBinding};
use crate::config::{
    CertificatePem, Credentials, EntityId, IdpConfig, IdpDescriptor, MetadataTrustPolicy, SpConfig,
    SpDescriptor,
};

use super::{IdentityProvider, SamlError, ServiceProvider};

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
    /// Invalid entity IDs and URLs also fail validation. Without a crypto
    /// provider, the [default response signature policy](crate::ResponseSignaturePolicy::RequireForEncryptedCbc)
    /// causes [`SamlError::Unsupported`], even without signing credentials.
    /// See [`crate::SpConfigBuilder::build`] for credential checks.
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

/// Configure HTTP-POST and HTTP-Redirect login endpoints and optional HTTP-Redirect logout.
#[derive(Debug, Clone)]
#[must_use = "call build to validate the identity provider"]
pub struct IdentityProviderBuilder {
    entity_id: String,
    sso: Vec<(SsoRequestBinding, String)>,
    slo: Option<String>,
    credentials: Credentials,
}

impl IdentityProvider {
    /// Start an identity provider with the defaults of [`IdpConfig::builder`].
    ///
    /// Add at least one [HTTP-POST](IdentityProviderBuilder::sso_post) or
    /// [HTTP-Redirect](IdentityProviderBuilder::sso_redirect) login endpoint.
    /// If multiple URLs share a binding, use [`Self::receive_sso`] with
    /// [`with_recipient_endpoint`](crate::SamlValidationContext::with_recipient_endpoint)
    /// to specify the URL that received the request.
    /// Without [signing credentials](IdentityProviderBuilder::credentials),
    /// you can receive login requests but cannot issue signed responses.
    /// For other bindings or policy settings, pass an [`IdpConfig`] to [`Self::new`].
    pub fn builder(entity_id: impl Into<String>) -> IdentityProviderBuilder {
        IdentityProviderBuilder {
            entity_id: entity_id.into(),
            sso: Vec::new(),
            slo: None,
            credentials: Credentials::default(),
        }
    }
}

impl IdentityProviderBuilder {
    /// Append a URL that receives login requests over HTTP-POST.
    pub fn sso_post(mut self, url: impl Into<String>) -> Self {
        self.sso.push((SsoRequestBinding::Post, url.into()));
        self
    }

    /// Append a URL that receives login requests over HTTP-Redirect.
    pub fn sso_redirect(mut self, url: impl Into<String>) -> Self {
        self.sso.push((SsoRequestBinding::Redirect, url.into()));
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

    /// Validate the configuration and create the identity provider.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] if no login endpoint was supplied.
    /// Invalid entity IDs and URLs also fail validation. Without a crypto
    /// provider, the builder skips key validation and checks the Base64 encoding
    /// of certificates it publishes in metadata.
    /// See [`crate::IdpConfigBuilder::build`] for crypto provider requirements.
    pub fn build(self) -> Result<IdentityProvider, SamlError> {
        let entity_id = EntityId::try_new(self.entity_id)?;
        let mut endpoints = self.sso.into_iter().map(|(binding, url)| {
            EndpointUrl::try_new(url).map(|url| SsoEndpoint::new(binding, url))
        });
        let first = endpoints
            .next()
            .transpose()?
            .ok_or_else(|| SamlError::Invalid("missing single sign-on URL".into()))?;
        let mut config = IdpConfig::builder(entity_id, first).credentials(self.credentials);
        for endpoint in endpoints {
            config = config.sso_endpoint(endpoint?);
        }
        if let Some(url) = self.slo {
            config = config.slo_endpoint(SloEndpoint::redirect(url)?);
        }
        Ok(IdentityProvider::new(config.build()?))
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
    /// [`MetadataTrustPolicy::RequireSignature`]. With a crypto provider, unsigned
    /// metadata returns [`SamlError::SignatureMissing`]. Without one, signature
    /// verification returns [`SamlError::Unsupported`].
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

impl SpDescriptor {
    /// Verify signed SP metadata against the expected entity ID and pinned certificates.
    ///
    /// Obtain the publisher's signing certificates independently of the XML.
    /// Any one of the pinned certificates can verify the signature.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::from_metadata_xml`] with
    /// [`MetadataTrustPolicy::RequireSignature`]. With a crypto provider, unsigned
    /// metadata returns [`SamlError::SignatureMissing`]. Without one, signature
    /// verification returns [`SamlError::Unsupported`].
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
