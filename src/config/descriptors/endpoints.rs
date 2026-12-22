use super::{IdpDescriptor, SpDescriptor};
use crate::constants::Binding;
use crate::metadata::{ArtifactResolutionServiceEndpoint, Metadata, SingleLogoutService};
use crate::{EndpointUrl, LogoutBinding, NameIdManagementBinding, SamlError, SsoRequestBinding};

impl super::IdpMetadataConfig {
    /// SOAP mapping endpoint, if the IdP publishes one.
    pub fn name_id_mapping_service(&self) -> Option<&EndpointUrl> {
        self.name_id_mapping_service.as_ref()
    }
}

impl IdpDescriptor {
    /// The login destination selected by default for this binding.
    /// Login prefers the first HTTPS endpoint and otherwise uses the first
    /// published endpoint. Check the scheme before requiring HTTPS.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is missing or its selected URL is invalid.
    pub fn preferred_single_sign_on_location(
        &self,
        binding: SsoRequestBinding,
    ) -> Result<EndpointUrl, SamlError> {
        let location = crate::model::choose_peer_endpoint(
            self.metadata()
                .single_sign_on_service_locations(binding.into()),
            String::as_str,
            crate::model::PeerEndpointTransport::PreferHttps,
            "Web Browser SSO",
            "SingleSignOnService",
        )?;
        EndpointUrl::try_new(location)
    }

    /// All non-empty SSO locations for `binding` in document order, including repeats.
    ///
    /// [`Self::single_sign_on_location`] reads only the first. Login can
    /// prefer a later HTTPS endpoint.
    ///
    /// # Errors
    ///
    /// Each location that fails [`EndpointUrl::try_new`] yields [`SamlError::Invalid`].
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
    /// A declaration yields [`SamlError::Invalid`] if either URL fails [`EndpointUrl::try_new`].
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
    /// Resolution endpoints from this peer's SAML 2.0 SP roles.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed indexed services.
    pub fn artifact_resolution_services(
        &self,
    ) -> Result<Vec<ArtifactResolutionServiceEndpoint>, SamlError> {
        self.metadata().artifact_resolution_services()
    }

    /// All logout declarations for `binding` with a request or response URL.
    ///
    /// Keeps document order and repeats. Browser delivery can prefer a later
    /// HTTPS URL. SOAP replies stay on the request exchange.
    ///
    /// # Errors
    ///
    /// A declaration yields [`SamlError::Invalid`] if either URL fails [`EndpointUrl::try_new`].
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

/// `ManageNameIDService` published by an identity or service provider.
///
/// Publishing one turns on name identifier management for that binding.
/// Without it, the provider neither sends nor accepts `ManageNameIDRequest`
/// on that binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManageNameIdService {
    binding: NameIdManagementBinding,
    location: EndpointUrl,
    response_location: Option<EndpointUrl>,
}

impl ManageNameIdService {
    /// Publish a SOAP name identifier management endpoint.
    ///
    /// Only an identity provider publishes it:
    /// [`SpConfigBuilder::manage_name_id_redirect_service`](crate::SpConfigBuilder::manage_name_id_redirect_service)
    /// publishes an HTTP-Redirect endpoint.
    pub fn soap(location: EndpointUrl) -> Self {
        Self {
            binding: NameIdManagementBinding::Soap,
            location,
            response_location: None,
        }
    }

    /// Publish an HTTP-Redirect name identifier management endpoint.
    pub fn redirect(location: EndpointUrl) -> Self {
        Self {
            binding: NameIdManagementBinding::Redirect,
            location,
            response_location: None,
        }
    }

    /// Publish separate HTTP-Redirect request and response URLs.
    pub fn redirect_with_response_location(
        location: EndpointUrl,
        response_location: EndpointUrl,
    ) -> Self {
        Self {
            response_location: Some(response_location),
            ..Self::redirect(location)
        }
    }

    /// Separate HTTP-Redirect response URL, if configured.
    pub fn response_location(&self) -> Option<&EndpointUrl> {
        self.response_location.as_ref()
    }

    /// Endpoint binding.
    pub fn binding(&self) -> NameIdManagementBinding {
        self.binding
    }

    /// Endpoint location.
    pub fn location(&self) -> &EndpointUrl {
        &self.location
    }

    pub(crate) fn to_raw(&self) -> crate::metadata::Endpoint {
        let mut endpoint =
            crate::metadata::Endpoint::new(Binding::from(self.binding), self.location.as_str());
        endpoint.manage_name_id_response_location =
            self.response_location().map(|url| url.as_str().to_owned());
        endpoint
    }
}
