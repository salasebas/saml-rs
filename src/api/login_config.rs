use crate::browser::{AcsEndpoint, EndpointUrl, SloEndpoint, SsoEndpoint, SsoRequestBinding};
use crate::config::{
    ArtifactResolutionService, CertificatePem, Credentials, EntityId, IdpConfig, IdpConfigBuilder,
    IdpDescriptor, IdpValidationPolicy, ManageNameIdService, MetadataTrustPolicy, SpConfig,
    SpConfigBuilder, SpDescriptor, SpValidationPolicy, XmlPolicy,
};
use crate::metadata::{AttributeConsumingService, ContactPerson, Organization, RoleDescription};
use crate::DiscoveryService;

use super::{IdentityProvider, SamlError, ServiceProvider};

#[derive(Debug, Clone)]
enum EndpointInput<T, U = String> {
    Url(U),
    Typed(T),
}

impl<T> EndpointInput<T> {
    fn replace_url(endpoints: &mut Vec<Self>, url: String) {
        endpoints.retain(|input| matches!(input, Self::Typed(_)));
        endpoints.push(Self::Url(url));
    }
}

#[derive(Debug, Clone, Default)]
struct ProviderOptions<V> {
    credentials: Option<Credentials>,
    validation: Option<V>,
    xml: Option<XmlPolicy>,
    organization: Option<Organization>,
    contacts: Vec<ContactPerson>,
    role_description: Option<RoleDescription>,
    slo: Vec<EndpointInput<SloEndpoint>>,
}

macro_rules! provider_options {
    ($validation:ty, $builder:ty) => {
        /// Set the HTTP-Redirect logout URL, replacing any earlier `slo_redirect` call.
        ///
        /// Endpoints added with [`Self::slo_endpoint`] keep their place in call order.
        /// To send logout messages, supply a signing key with [`Self::credentials`].
        pub fn slo_redirect(mut self, url: impl Into<String>) -> Self {
            EndpointInput::replace_url(&mut self.options.slo, url.into());
            self
        }

        /// Append a logout endpoint, including its optional response location.
        pub fn slo_endpoint(mut self, endpoint: SloEndpoint) -> Self {
            self.options.slo.push(EndpointInput::Typed(endpoint));
            self
        }

        /// Set the local credentials for signing and decryption.
        pub fn credentials(mut self, credentials: Credentials) -> Self {
            self.options.credentials = Some(credentials);
            self
        }

        /// Set the validation policy for this provider.
        pub fn validation(mut self, validation: $validation) -> Self {
            self.options.validation = Some(validation);
            self
        }

        /// Set the XML policy for this provider.
        pub fn xml(mut self, xml: XmlPolicy) -> Self {
            self.options.xml = Some(xml);
            self
        }

        /// Set the organization and contacts on the SSO role only.
        pub fn role_description(mut self, description: RoleDescription) -> Self {
            self.options.role_description = Some(description);
            self
        }

        /// Set the entity-level organization.
        pub fn organization(mut self, organization: Organization) -> Self {
            self.options.organization = Some(organization);
            self
        }

        /// Append an entity-level contact.
        pub fn contact(mut self, contact: ContactPerson) -> Self {
            self.options.contacts.push(contact);
            self
        }

        /// Append entity-level contacts in iteration order.
        pub fn contacts(mut self, contacts: impl IntoIterator<Item = ContactPerson>) -> Self {
            self.options.contacts.extend(contacts);
            self
        }

        fn apply_options(
            options: ProviderOptions<$validation>,
            mut config: $builder,
        ) -> Result<$builder, SamlError> {
            for endpoint in options.slo {
                config = config.slo_endpoint(match endpoint {
                    EndpointInput::Url(url) => SloEndpoint::redirect(url)?,
                    EndpointInput::Typed(endpoint) => endpoint,
                });
            }
            if let Some(credentials) = options.credentials {
                config = config.credentials(credentials);
            }
            if let Some(validation) = options.validation {
                config = config.validation(validation);
            }
            if let Some(xml) = options.xml {
                config = config.xml(xml);
            }
            if let Some(organization) = options.organization {
                config = config.organization(organization);
            }
            if let Some(description) = options.role_description {
                config = config.role_description(description);
            }
            Ok(config.contacts(options.contacts))
        }
    };
}

/// Configure a service provider or build its [`SpConfig`].
#[derive(Debug, Clone)]
#[must_use = "call build or build_config to validate the service provider"]
pub struct ServiceProviderBuilder {
    entity_id: String,
    acs: Vec<EndpointInput<AcsEndpoint>>,
    options: ProviderOptions<SpValidationPolicy>,
    discovery_service: Option<DiscoveryService>,
    request_initiator: Option<EndpointUrl>,
    attribute_consuming_services: Vec<AttributeConsumingService>,
    manage_name_id_services: Vec<ManageNameIdService>,
}

impl ServiceProvider {
    /// Start a service provider with the defaults of [`SpConfig::builder`].
    ///
    /// Supply at least one assertion consumer with [`ServiceProviderBuilder::acs_post`]
    /// or [`ServiceProviderBuilder::acs_endpoint`].
    /// With the default policy and no [signing credentials](ServiceProviderBuilder::credentials),
    /// requests go out unsigned even when the IdP requests a signature.
    /// For more settings, continue with [`ServiceProviderBuilder::into_config_builder`].
    pub fn builder(entity_id: impl Into<String>) -> ServiceProviderBuilder {
        ServiceProviderBuilder {
            entity_id: entity_id.into(),
            acs: Vec::new(),
            options: ProviderOptions::default(),
            discovery_service: None,
            request_initiator: None,
            attribute_consuming_services: Vec::new(),
            manage_name_id_services: Vec::new(),
        }
    }
}

impl ServiceProviderBuilder {
    provider_options!(SpValidationPolicy, SpConfigBuilder);

    /// Set the HTTP-POST assertion consumer URL, replacing any earlier `acs_post` call.
    ///
    /// Endpoints added with [`Self::acs_endpoint`] keep their place in call order.
    pub fn acs_post(mut self, url: impl Into<String>) -> Self {
        EndpointInput::replace_url(&mut self.acs, url.into());
        self
    }

    /// Append an assertion consumer with its binding, index and default selection.
    pub fn acs_endpoint(mut self, endpoint: AcsEndpoint) -> Self {
        self.acs.push(EndpointInput::Typed(endpoint));
        self
    }

    /// Set the external discovery service and publish its callback in SP metadata.
    pub fn discovery_service(mut self, service: DiscoveryService) -> Self {
        self.discovery_service = Some(service);
        self
    }

    /// Set the GET endpoint to publish for [Request Initiation](crate::RequestInitiation).
    pub fn request_initiator(mut self, location: EndpointUrl) -> Self {
        self.request_initiator = Some(location);
        self
    }

    /// Append an `AttributeConsumingService` to SP metadata.
    /// Select its index with [`crate::StartSso::attribute_consuming_service_index`].
    pub fn attribute_consuming_service(mut self, service: AttributeConsumingService) -> Self {
        self.attribute_consuming_services.push(service);
        self
    }

    /// Append an HTTP-Redirect endpoint for name identifier management.
    pub fn manage_name_id_redirect_service(mut self, location: EndpointUrl) -> Self {
        self.manage_name_id_services
            .push(ManageNameIdService::redirect(location));
        self
    }

    /// Append an HTTP-Redirect name identifier management service with separate URLs.
    pub fn manage_name_id_redirect_service_with_response_location(
        mut self,
        location: EndpointUrl,
        response_location: EndpointUrl,
    ) -> Self {
        self.manage_name_id_services
            .push(ManageNameIdService::redirect_with_response_location(
                location,
                response_location,
            ));
        self
    }

    /// Continue with all settings on a typed builder before final validation.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an empty entity ID, a missing assertion
    /// consumer or an invalid endpoint URL.
    pub fn into_config_builder(self) -> Result<SpConfigBuilder, SamlError> {
        let entity_id = EntityId::try_new(self.entity_id)?;
        let mut endpoints = self.acs.into_iter().map(|input| match input {
            EndpointInput::Url(url) => AcsEndpoint::post(url),
            EndpointInput::Typed(endpoint) => Ok(endpoint),
        });
        let first = endpoints
            .next()
            .transpose()?
            .ok_or_else(|| SamlError::Invalid("missing assertion consumer URL".into()))?;
        let mut config = SpConfig::builder(entity_id, first);
        for endpoint in endpoints {
            config = config.acs_endpoint(endpoint?);
        }
        if let Some(service) = self.discovery_service {
            config = config.discovery_service(service);
        }
        if let Some(location) = self.request_initiator {
            config = config.request_initiator(location);
        }
        for service in self.attribute_consuming_services {
            config = config.attribute_consuming_service(service);
        }
        for service in self.manage_name_id_services {
            config = config.manage_name_id_service(service);
        }
        Self::apply_options(self.options, config)
    }

    /// Validate the service provider configuration and generate its metadata.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::into_config_builder`] and [`SpConfigBuilder::build`].
    /// Without a crypto provider, the [default response signature policy](crate::ResponseSignaturePolicy::RequireForEncryptedCbc)
    /// causes [`SamlError::Unsupported`], even without signing credentials.
    pub fn build_config(self) -> Result<SpConfig, SamlError> {
        self.into_config_builder()?.build()
    }

    /// Validate the configuration and create the service provider.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::build_config`].
    pub fn build(self) -> Result<ServiceProvider, SamlError> {
        self.build_config().map(ServiceProvider::new)
    }
}

/// Configure an identity provider or build its [`IdpConfig`].
#[derive(Debug, Clone)]
#[must_use = "call build or build_config to validate the identity provider"]
pub struct IdentityProviderBuilder {
    entity_id: String,
    sso: Vec<EndpointInput<SsoEndpoint, (SsoRequestBinding, String)>>,
    options: ProviderOptions<IdpValidationPolicy>,
    artifact_resolution_services: Vec<ArtifactResolutionService>,
    manage_name_id_services: Vec<ManageNameIdService>,
    name_id_mapping_service: Option<EndpointUrl>,
    assertion_id_request_service: Option<EndpointUrl>,
}

impl IdentityProvider {
    /// Start an identity provider with the defaults of [`IdpConfig::builder`].
    ///
    /// Add at least one login endpoint with [`IdentityProviderBuilder::sso_post`],
    /// [`IdentityProviderBuilder::sso_redirect`], [`IdentityProviderBuilder::sso_simple_sign`],
    /// or [`IdentityProviderBuilder::sso_endpoint`].
    /// If multiple URLs share a binding, use [`crate::ReceiveLogin::recipient_endpoint`]
    /// to specify the URL that received the request.
    /// Without [signing credentials](IdentityProviderBuilder::credentials),
    /// you can receive login requests but cannot issue signed responses.
    /// For more settings, continue with [`IdentityProviderBuilder::into_config_builder`].
    pub fn builder(entity_id: impl Into<String>) -> IdentityProviderBuilder {
        IdentityProviderBuilder {
            entity_id: entity_id.into(),
            sso: Vec::new(),
            options: ProviderOptions::default(),
            artifact_resolution_services: Vec::new(),
            manage_name_id_services: Vec::new(),
            name_id_mapping_service: None,
            assertion_id_request_service: None,
        }
    }
}

impl IdentityProviderBuilder {
    provider_options!(IdpValidationPolicy, IdpConfigBuilder);

    /// Append a URL that receives login requests over HTTP-POST.
    pub fn sso_post(mut self, url: impl Into<String>) -> Self {
        self.sso
            .push(EndpointInput::Url((SsoRequestBinding::Post, url.into())));
        self
    }

    /// Append a URL that receives login requests over HTTP-Redirect.
    pub fn sso_redirect(mut self, url: impl Into<String>) -> Self {
        self.sso.push(EndpointInput::Url((
            SsoRequestBinding::Redirect,
            url.into(),
        )));
        self
    }

    /// Append a URL that receives login requests over HTTP-POST-SimpleSign.
    ///
    /// [`Self::into_config_builder`], [`Self::build_config`], and [`Self::build`]
    /// validate the URL. Registration does not enable SimpleSign responses in web adapters.
    pub fn sso_simple_sign(mut self, url: impl Into<String>) -> Self {
        self.sso.push(EndpointInput::Url((
            SsoRequestBinding::SimpleSign,
            url.into(),
        )));
        self
    }

    /// Append a typed login endpoint in call order with [`Self::sso_post`],
    /// [`Self::sso_redirect`], and [`Self::sso_simple_sign`].
    pub fn sso_endpoint(mut self, endpoint: SsoEndpoint) -> Self {
        self.sso.push(EndpointInput::Typed(endpoint));
        self
    }

    /// Append a SOAP endpoint for artifact resolution.
    pub fn artifact_resolution_service(mut self, service: ArtifactResolutionService) -> Self {
        self.artifact_resolution_services.push(service);
        self
    }

    /// Append a SOAP or HTTP-Redirect endpoint for name identifier management.
    pub fn manage_name_id_service(mut self, service: ManageNameIdService) -> Self {
        self.manage_name_id_services.push(service);
        self
    }

    /// Set the [SOAP mapping endpoint](IdpConfigBuilder::name_id_mapping_service) in IdP metadata.
    pub fn name_id_mapping_service(mut self, location: EndpointUrl) -> Self {
        self.name_id_mapping_service = Some(location);
        self
    }

    /// Publish an `AssertionIDRequestService` for HTTP GET (Bindings §3.7).
    /// Omitted by default. Use HTTPS without credentials, query or fragment.
    /// The application authenticates the SP and serves [`crate::IssuedAssertion`]s.
    pub fn assertion_id_request_service(mut self, location: EndpointUrl) -> Self {
        self.assertion_id_request_service = Some(location);
        self
    }

    /// Continue with all settings on a typed builder before final validation.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an empty entity ID, a missing login
    /// endpoint or an invalid endpoint URL.
    pub fn into_config_builder(self) -> Result<IdpConfigBuilder, SamlError> {
        let entity_id = EntityId::try_new(self.entity_id)?;
        let mut endpoints = self.sso.into_iter().map(|input| match input {
            EndpointInput::Url((binding, url)) => {
                EndpointUrl::try_new(url).map(|url| SsoEndpoint::new(binding, url))
            }
            EndpointInput::Typed(endpoint) => Ok(endpoint),
        });
        let first = endpoints
            .next()
            .transpose()?
            .ok_or_else(|| SamlError::Invalid("missing single sign-on URL".into()))?;
        let mut config = IdpConfig::builder(entity_id, first);
        for endpoint in endpoints {
            config = config.sso_endpoint(endpoint?);
        }
        for service in self.artifact_resolution_services {
            config = config.artifact_resolution_service(service);
        }
        for service in self.manage_name_id_services {
            config = config.manage_name_id_service(service);
        }
        if let Some(location) = self.name_id_mapping_service {
            config = config.name_id_mapping_service(location);
        }
        if let Some(location) = self.assertion_id_request_service {
            config = config.assertion_id_request_service(location);
        }
        Self::apply_options(self.options, config)
    }

    /// Validate the identity provider configuration and generate its metadata.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::into_config_builder`] and [`IdpConfigBuilder::build`].
    /// Without a crypto provider, the builder skips key validation and
    /// checks the Base64 encoding of certificates it publishes in metadata.
    pub fn build_config(self) -> Result<IdpConfig, SamlError> {
        self.into_config_builder()?.build()
    }

    /// Validate the configuration and create the identity provider.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::build_config`].
    pub fn build(self) -> Result<IdentityProvider, SamlError> {
        self.build_config().map(IdentityProvider::new)
    }
}

impl IdpDescriptor {
    /// Verify signed IdP metadata against the expected entity ID and pinned certificates.
    ///
    /// Obtain the publisher's signing certificates independently of the XML.
    /// Any one of the pinned certificates can verify the signature.
    /// For custom XML limits or schema validation, use [`Self::from_signed_metadata_with_xml_policy`].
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
        Self::from_signed_metadata_with_xml_policy(
            expected_entity_id,
            xml,
            trusted_certificates,
            &crate::XmlPolicy::default(),
        )
    }

    /// Verify signed IdP metadata with custom XML limits and optional schema validation.
    ///
    /// Supply the same independently pinned certificates as for [`Self::from_signed_metadata`].
    /// The XML limits apply to both parsing and signature verification.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`EntityId::try_new`] and [`Self::from_metadata_xml_with_xml_policy`]
    /// with [`MetadataTrustPolicy::RequireSignature`].
    pub fn from_signed_metadata_with_xml_policy(
        expected_entity_id: impl Into<String>,
        xml: &str,
        trusted_certificates: &[CertificatePem],
        xml_policy: &crate::XmlPolicy,
    ) -> Result<Self, SamlError> {
        Self::from_metadata_xml_with_xml_policy(
            EntityId::try_new(expected_entity_id)?,
            xml,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates,
            },
            xml_policy,
        )
    }
}

impl SpDescriptor {
    /// Verify signed SP metadata against the expected entity ID and pinned certificates.
    ///
    /// Obtain the publisher's signing certificates independently of the XML.
    /// Any one of the pinned certificates can verify the signature.
    /// For custom XML limits or schema validation, use [`Self::from_signed_metadata_with_xml_policy`].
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
        Self::from_signed_metadata_with_xml_policy(
            expected_entity_id,
            xml,
            trusted_certificates,
            &crate::XmlPolicy::default(),
        )
    }

    /// Verify signed SP metadata with custom XML limits and optional schema validation.
    ///
    /// Supply the same independently pinned certificates as for [`Self::from_signed_metadata`].
    /// The XML limits apply to both parsing and signature verification.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`EntityId::try_new`] and [`Self::from_metadata_xml_with_xml_policy`]
    /// with [`MetadataTrustPolicy::RequireSignature`].
    pub fn from_signed_metadata_with_xml_policy(
        expected_entity_id: impl Into<String>,
        xml: &str,
        trusted_certificates: &[CertificatePem],
        xml_policy: &crate::XmlPolicy,
    ) -> Result<Self, SamlError> {
        Self::from_metadata_xml_with_xml_policy(
            EntityId::try_new(expected_entity_id)?,
            xml,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates,
            },
            xml_policy,
        )
    }
}
