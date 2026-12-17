use super::{IdpDescriptor, SpDescriptor};
use crate::constants::Binding;
use crate::metadata::{ArtifactResolutionServiceEndpoint, Metadata, SingleLogoutService};
use crate::{EndpointUrl, LogoutBinding, SamlError, SsoRequestBinding};

impl super::IdpMetadataConfig {
    /// SOAP mapping endpoint, if the IdP publishes one.
    pub fn name_id_mapping_service(&self) -> Option<&EndpointUrl> {
        self.name_id_mapping_service.as_ref()
    }
}

impl IdpDescriptor {
    /// All non-empty SSO locations for `binding` in document order, including repeats.
    ///
    /// [`Self::single_sign_on_location`] reads only the first. Login can
    /// prefer a later HTTPS endpoint.
    ///
    /// # Errors
    ///
    /// Each location that is not an absolute HTTP(S) URL yields [`SamlError::Invalid`].
    pub fn single_sign_on_locations(
        &self,
        binding: SsoRequestBinding,
    ) -> impl Iterator<Item = Result<EndpointUrl, SamlError>> + '_ {
        let binding = binding.into();
        self.metadata()
            .single_sign_on_locations(binding)
            .map(move |url| endpoint_url(url, "SingleSignOnService", binding))
    }

    /// All logout declarations for `binding` with a request or response URL.
    ///
    /// Keeps document order and repeats. Browser delivery can prefer a later
    /// HTTPS URL. SOAP replies stay on the request exchange.
    ///
    /// # Errors
    ///
    /// A declaration yields [`SamlError::Invalid`] if either URL is not absolute HTTP(S).
    pub fn single_logout_services(
        &self,
        binding: LogoutBinding,
    ) -> impl Iterator<Item = Result<SingleLogoutService<EndpointUrl>, SamlError>> + '_ {
        single_logout_services(self.raw_metadata(), binding.into())
    }

    /// Look up an exact artifact service index in this peer's selected IdP roles.
    ///
    /// Returns `None` for an unpublished index. This reads the published endpoint
    /// without choosing a fallback or checking its suitability for SOAP.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed or duplicate indexes within
    /// a role or when multiple roles publish the requested index.
    pub fn artifact_resolution_service(
        &self,
        index: u16,
    ) -> Result<Option<ArtifactResolutionServiceEndpoint>, SamlError> {
        self.metadata().artifact_resolution_service(index)
    }
}

impl SpDescriptor {
    /// All logout declarations for `binding` with a request or response URL.
    ///
    /// Keeps document order and repeats. Browser delivery can prefer a later
    /// HTTPS URL. SOAP replies stay on the request exchange.
    ///
    /// # Errors
    ///
    /// A declaration yields [`SamlError::Invalid`] if either URL is not absolute HTTP(S).
    pub fn single_logout_services(
        &self,
        binding: LogoutBinding,
    ) -> impl Iterator<Item = Result<SingleLogoutService<EndpointUrl>, SamlError>> + '_ {
        single_logout_services(self.raw_metadata(), binding.into())
    }
}

fn single_logout_services(
    metadata: &Metadata,
    binding: Binding,
) -> impl Iterator<Item = Result<SingleLogoutService<EndpointUrl>, SamlError>> + '_ {
    metadata
        .single_logout_services(binding)
        .map(move |service| {
            let validate = |url: &str| endpoint_url(url, "SingleLogoutService", binding);
            Ok(SingleLogoutService {
                location: service.location.as_deref().map(validate).transpose()?,
                response_location: service
                    .response_location
                    .as_deref()
                    .map(validate)
                    .transpose()?,
            })
        })
}

pub(super) fn endpoint_url(
    url: impl Into<String>,
    element: &str,
    binding: Binding,
) -> Result<EndpointUrl, SamlError> {
    EndpointUrl::try_new(url).map_err(|error| {
        if let SamlError::Invalid(detail) = error {
            SamlError::Invalid(format!(
                "{element} location for binding {}: {detail}",
                binding.urn()
            ))
        } else {
            error
        }
    })
}
