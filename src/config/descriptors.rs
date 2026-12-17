use std::time::{Duration, SystemTime};

use crate::browser::{
    AcsEndpoint, LogoutBinding, NameIdManagementBinding, SloEndpoint, SsoEndpoint,
    SsoRequestBinding, SsoResponseBinding,
};
use crate::constants::Binding;
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::idp;
use crate::metadata::{
    IdpMetadata, Metadata, MetadataLifetime, MetadataValidity, SpMetadata, SsoDescriptorRole,
};
use crate::model::EndpointUrl;
use crate::sp;
use crate::xml::XmlLimits;

mod aggregate;
mod certificates;
mod deadlines;
mod descriptions;
mod endpoints;
mod entity_id;
mod name_id;

pub use aggregate::MetadataAggregate;
pub(crate) use entity_id::validate_entity_id_syntax;
pub use entity_id::EntityId;
pub use name_id::NameIdFormatSelection;

/// SOAP `ArtifactResolutionService` published by an artifact issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactResolutionService {
    index: u16,
    location: EndpointUrl,
}

impl ArtifactResolutionService {
    /// Publish a SOAP artifact resolution endpoint at `index`.
    pub fn new(index: u16, location: EndpointUrl) -> Self {
        Self { index, location }
    }

    /// Metadata index carried in the artifact's endpoint index.
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Endpoint location.
    pub fn location(&self) -> &EndpointUrl {
        &self.location
    }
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
        }
    }

    /// Publish an HTTP-Redirect name identifier management endpoint.
    pub fn redirect(location: EndpointUrl) -> Self {
        Self {
            binding: NameIdManagementBinding::Redirect,
            location,
        }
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
        crate::metadata::Endpoint::new(Binding::from(self.binding), self.location.as_str())
    }
}

use super::algorithms::NameIdFormat;
use super::credentials::HmacSecret;
use super::metadata_trust::{
    ensure_metadata_trust, parse_peer_metadata, AppliedMetadataTrust, MetadataTrustPolicy,
};

/// Local SP metadata inputs used by typed configuration.
///
/// [`SpConfigBuilder`](crate::SpConfigBuilder) fills it, and
/// [`SpConfig::metadata`](crate::SpConfig::metadata) reads it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpMetadataConfig {
    pub(super) name_id_formats: Vec<NameIdFormat>,
    pub(super) slo_endpoints: Vec<SloEndpoint>,
    pub(super) discovery_service: Option<crate::DiscoveryService>,
    pub(super) request_initiator: Option<EndpointUrl>,
    pub(super) attribute_consuming_services: Vec<crate::metadata::AttributeConsumingService>,
    pub(super) acs_endpoints: Vec<AcsEndpoint>,
    pub(super) artifact_resolution_services: Vec<ArtifactResolutionService>,
    pub(super) manage_name_id_services: Vec<ManageNameIdService>,
    pub(super) lifetime: Option<MetadataLifetime>,
    pub(super) organization: Option<crate::metadata::Organization>,
    pub(super) ui_info: crate::UiInfo,
    pub(super) role_description: crate::RoleDescription,
    pub(super) contacts: Vec<crate::metadata::ContactPerson>,
    pub(super) additional_metadata_locations: Vec<crate::AdditionalMetadataLocation>,
    pub(super) error_url: Option<String>,
    pub(super) entity_algorithm_preferences: crate::metadata::AlgorithmPreferences,
    pub(super) role_algorithm_preferences: crate::metadata::AlgorithmPreferences,
    pub(super) entity_attributes: Vec<crate::Attribute>,
}

impl SpMetadataConfig {
    /// Published SOAP endpoints for request artifacts.
    pub fn artifact_resolution_services(&self) -> &[ArtifactResolutionService] {
        &self.artifact_resolution_services
    }

    /// External discovery configuration, if enabled.
    pub fn discovery_service(&self) -> Option<&crate::DiscoveryService> {
        self.discovery_service.as_ref()
    }

    pub(super) fn new(acs: AcsEndpoint) -> Self {
        Self {
            name_id_formats: Vec::new(),
            slo_endpoints: Vec::new(),
            acs_endpoints: vec![acs],
            discovery_service: None,
            request_initiator: None,
            attribute_consuming_services: Vec::new(),
            artifact_resolution_services: Vec::new(),
            manage_name_id_services: Vec::new(),
            lifetime: None,
            organization: None,
            role_description: crate::RoleDescription::default(),
            ui_info: crate::UiInfo::default(),
            contacts: Vec::new(),
            additional_metadata_locations: Vec::new(),
            error_url: None,
            entity_algorithm_preferences: crate::metadata::AlgorithmPreferences::default(),
            role_algorithm_preferences: crate::metadata::AlgorithmPreferences::default(),
            entity_attributes: Vec::new(),
        }
    }

    /// `<NameIDFormat>` values advertised by the SP.
    pub fn name_id_formats(&self) -> &[NameIdFormat] {
        &self.name_id_formats
    }

    /// `SingleLogoutService` endpoints.
    pub fn slo_endpoints(&self) -> &[SloEndpoint] {
        &self.slo_endpoints
    }

    /// The Request Initiation endpoint published in the SP role.
    pub fn request_initiator(&self) -> Option<&EndpointUrl> {
        self.request_initiator.as_ref()
    }

    /// Services requesting attributes, in publication order.
    pub fn attribute_consuming_services(&self) -> &[crate::metadata::AttributeConsumingService] {
        &self.attribute_consuming_services
    }

    /// `AssertionConsumerService` endpoints, never empty.
    pub fn acs_endpoints(&self) -> &[AcsEndpoint] {
        &self.acs_endpoints
    }

    /// HTTP-Redirect `ManageNameIDService` endpoints.
    pub fn manage_name_id_services(&self) -> &[ManageNameIdService] {
        &self.manage_name_id_services
    }

    /// Configured metadata lifetime. `None` uses a one-day `cacheDuration` in the generated XML.
    pub fn lifetime(&self) -> Option<MetadataLifetime> {
        self.lifetime
    }

    /// Entity-level organization. `None` writes no `Organization`.
    pub fn organization(&self) -> Option<&crate::metadata::Organization> {
        self.organization.as_ref()
    }

    /// Organization and contacts published on the SSO role.
    pub fn role_description(&self) -> &crate::RoleDescription {
        &self.role_description
    }

    /// Entity-level contacts, in publication order.
    pub fn contacts(&self) -> &[crate::metadata::ContactPerson] {
        &self.contacts
    }

    /// Additional metadata documents in publication order.
    pub fn additional_metadata_locations(&self) -> &[crate::AdditionalMetadataLocation] {
        &self.additional_metadata_locations
    }

    /// Error information URI on the SSO role descriptor. `None` omits it.
    pub fn error_url(&self) -> Option<&str> {
        self.error_url.as_deref()
    }

    /// Verification algorithms published on the entity.
    pub fn entity_algorithm_preferences(&self) -> &crate::metadata::AlgorithmPreferences {
        &self.entity_algorithm_preferences
    }

    /// Verification algorithms published on the role.
    pub fn role_algorithm_preferences(&self) -> &crate::metadata::AlgorithmPreferences {
        &self.role_algorithm_preferences
    }

    /// Entity attributes, in publication order.
    pub fn entity_attributes(&self) -> &[crate::Attribute] {
        &self.entity_attributes
    }
}

/// Local IdP metadata inputs used by typed configuration.
///
/// [`IdpConfigBuilder`](crate::IdpConfigBuilder) fills it, and
/// [`IdpConfig::metadata`](crate::IdpConfig::metadata) reads it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpMetadataConfig {
    pub(super) name_id_formats: Vec<NameIdFormat>,
    pub(super) sso_endpoints: Vec<SsoEndpoint>,
    pub(super) slo_endpoints: Vec<SloEndpoint>,
    pub(super) artifact_resolution_services: Vec<ArtifactResolutionService>,
    pub(super) manage_name_id_services: Vec<ManageNameIdService>,
    pub(super) lifetime: Option<MetadataLifetime>,
    pub(super) organization: Option<crate::metadata::Organization>,
    pub(super) ui_info: crate::UiInfo,
    pub(super) role_description: crate::RoleDescription,
    pub(super) contacts: Vec<crate::metadata::ContactPerson>,
    pub(super) additional_metadata_locations: Vec<crate::AdditionalMetadataLocation>,
    pub(super) error_url: Option<String>,
    pub(super) entity_algorithm_preferences: crate::metadata::AlgorithmPreferences,
    pub(super) role_algorithm_preferences: crate::metadata::AlgorithmPreferences,
    pub(super) entity_attributes: Vec<crate::Attribute>,
    pub(super) disco_hints: crate::DiscoHints,
    pub(super) scopes: Vec<crate::metadata::MetadataScope>,
    pub(super) advertised_attributes: Vec<crate::Attribute>,
    pub(super) allow_uppercase_scopes: bool,
}

impl IdpMetadataConfig {
    pub(super) fn new(sso: SsoEndpoint) -> Self {
        Self {
            name_id_formats: Vec::new(),
            sso_endpoints: vec![sso],
            slo_endpoints: Vec::new(),
            artifact_resolution_services: Vec::new(),
            manage_name_id_services: Vec::new(),
            lifetime: None,
            organization: None,
            role_description: crate::RoleDescription::default(),
            ui_info: crate::UiInfo::default(),
            contacts: Vec::new(),
            additional_metadata_locations: Vec::new(),
            error_url: None,
            entity_algorithm_preferences: crate::metadata::AlgorithmPreferences::default(),
            role_algorithm_preferences: crate::metadata::AlgorithmPreferences::default(),
            entity_attributes: Vec::new(),
            disco_hints: crate::DiscoHints::default(),
            scopes: Vec::new(),
            advertised_attributes: Vec::new(),
            allow_uppercase_scopes: false,
        }
    }

    /// `<NameIDFormat>` values advertised by the IdP.
    pub fn name_id_formats(&self) -> &[NameIdFormat] {
        &self.name_id_formats
    }

    /// `SingleSignOnService` endpoints, never empty.
    pub fn sso_endpoints(&self) -> &[SsoEndpoint] {
        &self.sso_endpoints
    }

    /// `SingleLogoutService` endpoints.
    pub fn slo_endpoints(&self) -> &[SloEndpoint] {
        &self.slo_endpoints
    }

    /// SOAP `ArtifactResolutionService` endpoints.
    pub fn artifact_resolution_services(&self) -> &[ArtifactResolutionService] {
        &self.artifact_resolution_services
    }

    /// SOAP and HTTP-Redirect `ManageNameIDService` endpoints.
    pub fn manage_name_id_services(&self) -> &[ManageNameIdService] {
        &self.manage_name_id_services
    }

    /// Configured metadata lifetime. `None` uses a one-day `cacheDuration` in the generated XML.
    pub fn lifetime(&self) -> Option<MetadataLifetime> {
        self.lifetime
    }

    /// Entity-level organization. `None` writes no `Organization`.
    pub fn organization(&self) -> Option<&crate::metadata::Organization> {
        self.organization.as_ref()
    }

    /// Organization and contacts published on the SSO role.
    pub fn role_description(&self) -> &crate::RoleDescription {
        &self.role_description
    }

    /// Entity-level contacts, in publication order.
    pub fn contacts(&self) -> &[crate::metadata::ContactPerson] {
        &self.contacts
    }

    /// Additional metadata documents in publication order.
    pub fn additional_metadata_locations(&self) -> &[crate::AdditionalMetadataLocation] {
        &self.additional_metadata_locations
    }

    /// Error information URI on the SSO role descriptor. `None` omits it.
    pub fn error_url(&self) -> Option<&str> {
        self.error_url.as_deref()
    }

    /// Verification algorithms published on the entity.
    pub fn entity_algorithm_preferences(&self) -> &crate::metadata::AlgorithmPreferences {
        &self.entity_algorithm_preferences
    }

    /// Verification algorithms published on the role.
    pub fn role_algorithm_preferences(&self) -> &crate::metadata::AlgorithmPreferences {
        &self.role_algorithm_preferences
    }

    /// Entity attributes, in publication order.
    pub fn entity_attributes(&self) -> &[crate::Attribute] {
        &self.entity_attributes
    }

    /// Attributes advertised on the IdP role, in publication order.
    pub fn advertised_attributes(&self) -> &[crate::Attribute] {
        &self.advertised_attributes
    }

    /// Scope declarations to publish, in order.
    pub fn scopes(&self) -> &[crate::metadata::MetadataScope] {
        &self.scopes
    }
}

#[derive(Debug, Clone)]
struct ImportedMetadata {
    entity_id: EntityId,
    validity: MetadataValidity,
    trust: AppliedMetadataTrust,
}

impl ImportedMetadata {
    fn new(
        entity_id: EntityId,
        metadata: &Metadata,
        trust: AppliedMetadataTrust,
    ) -> Result<Self, SamlError> {
        Ok(Self {
            entity_id,
            validity: metadata.validity()?,
            trust,
        })
    }

    fn signed_metadata_xml(&self) -> Option<&str> {
        match &self.trust {
            AppliedMetadataTrust::SignedByPinnedCertificates {
                signed_metadata_xml,
                ..
            } => Some(signed_metadata_xml),
            AppliedMetadataTrust::Unverified => None,
        }
    }
}

/// Typed IdP peer descriptor imported from metadata.
///
/// Typed flows refuse it with [`SamlError::TimeWindowInvalid`] once the
/// earliest `validUntil` of its role descriptor, `EntityDescriptor`, and
/// enclosing `EntitiesDescriptor` elements has been reached.
#[derive(Debug, Clone)]
pub struct IdpDescriptor {
    imported: ImportedMetadata,
    provider: idp::Engine,
}

impl IdpDescriptor {
    /// Parse IdP metadata for an expected entity ID and explicit trust policy.
    /// The expected ID must equal the document's `entityID` after XML Schema
    /// whitespace collapse.
    /// Use [`MetadataAggregate`] to look up peers in a document with several entities.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the XML is malformed, the entity ID is absent
    /// or unexpected, the entity has no `IDPSSODescriptor` that lists the SAML 2.0
    /// protocol, the requested trust policy cannot be satisfied, or a
    /// `validUntil` is not an `xs:dateTime` with a timezone.
    /// Returns [`SamlError::Invalid`] when `WantAuthnRequestsSigned` on a
    /// selected descriptor has an invalid `xs:boolean` value or uses the SAML
    /// metadata namespace, and when an `ArtifactResolutionService` of a
    /// selected descriptor has no `Binding`, no `Location` or an empty one, no
    /// `index` or one that is not an integer, or an `isDefault` that is not an
    /// `xs:boolean`.
    /// With a crypto provider, the selected roles also have the certificate
    /// limits and errors of [`Metadata::parse`](crate::metadata::Metadata::parse).
    pub fn from_metadata_xml(
        expected_entity_id: EntityId,
        xml: &str,
        trust: MetadataTrustPolicy<'_>,
    ) -> Result<Self, SamlError> {
        Self::from_metadata_xml_with_xml_policy(
            expected_entity_id,
            xml,
            trust,
            &crate::XmlPolicy::default(),
        )
    }

    /// Parse peer metadata with an explicit trust policy and XML policy.
    /// The XML policy supplies parsing limits and an optional schema validator.
    /// The same limits apply during signature verification.
    ///
    /// Encryption and Redirect limits in the policy do not affect metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] for malformed or rejected XML, an unexpected entity
    /// ID, invalid metadata, or an unsatisfied trust policy.
    pub fn from_metadata_xml_with_xml_policy(
        expected_entity_id: EntityId,
        xml: &str,
        trust: MetadataTrustPolicy<'_>,
        xml_policy: &crate::XmlPolicy,
    ) -> Result<Self, SamlError> {
        let (parsed, trust) = parse_peer_metadata(
            &expected_entity_id,
            xml,
            SsoDescriptorRole::IdentityProvider,
            trust,
            xml_policy,
        )?;
        let metadata = IdpMetadata::from_parsed(parsed)?;
        let imported = ImportedMetadata::new(expected_entity_id, metadata.as_metadata(), trust)?;
        Ok(Self::from_import(metadata, imported))
    }

    fn from_import(metadata: IdpMetadata, imported: ImportedMetadata) -> Self {
        Self {
            imported,
            provider: idp::Engine::from_parsed_metadata(metadata, EntitySetting::default()),
        }
    }

    /// Metadata entity ID.
    pub fn entity_id(&self) -> &EntityId {
        &self.imported.entity_id
    }

    /// Original metadata XML.
    pub fn metadata_xml(&self) -> &str {
        self.raw_metadata().metadata_xml()
    }

    /// Name identifier formats advertised by this peer's SAML 2.0 role, in document order.
    pub fn name_id_formats(&self) -> Vec<NameIdFormat> {
        self.raw_metadata().name_id_formats()
    }

    /// The IdP's support URL, as read by [`IdpMetadata::error_url`].
    ///
    /// Use only current metadata from a trusted source. Import with
    /// [`MetadataTrustPolicy::Unverified`] relies on trust established outside
    /// the crate. Check the destination before displaying a link, including
    /// after optional [`RefedsErrorCode::expand`](crate::metadata::RefedsErrorCode::expand).
    pub fn error_url(&self) -> Option<&str> {
        self.metadata().error_url()
    }

    /// Read the entity and selected roles' algorithm declarations.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for invalid URIs or key size limits.
    pub fn algorithm_support(&self) -> Result<&crate::metadata::AlgorithmSupport, SamlError> {
        self.raw_metadata().algorithm_support()
    }

    /// Attributes that the imported metadata binds to this entity, including
    /// those of the enclosing `EntitiesDescriptor` elements.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an attribute without `Name`, and
    /// [`SamlError::ProtocolProfile`] for an `AttributeValue` whose `xsi:nil`
    /// is not an `xs:boolean`, or is true on an element with content.
    pub fn entity_attributes(&self) -> Result<crate::metadata::EntityAttributes, SamlError> {
        self.raw_metadata().entity_attributes()
    }

    /// The registrar that the imported metadata names for this entity, from
    /// the entity or the nearest enclosing `EntitiesDescriptor`.
    ///
    /// See [`Metadata::registration_authority`] for which element wins, how
    /// far to trust the value, and how it differs from
    /// [`MetadataTrustPolicy::RequireRegistrationAuthoritySignature`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the `mdrpi:RegistrationInfo` that
    /// applies has no `registrationAuthority`.
    pub fn registration_authority(&self) -> Result<Option<&str>, SamlError> {
        self.raw_metadata().registration_authority()
    }

    /// Attributes the selected IdP roles can include in SSO assertions.
    /// These declarations give no information about a particular user.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`crate::metadata::IdpMetadata::advertised_attributes`].
    pub fn advertised_attributes(&self) -> Result<Vec<crate::Attribute>, SamlError> {
        self.metadata().advertised_attributes()
    }

    /// Scope declarations on the entity and its selected SAML 2.0 IdP roles.
    ///
    /// Returns the declarations in the imported metadata, including regular
    /// expressions. Use [`crate::AttributeScopePolicy::RegistrationAuthority`]
    /// to use authorized literal declarations in a session scope check.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed scope declarations.
    pub fn scopes(&self) -> Result<Vec<crate::metadata::MetadataScope>, SamlError> {
        self.metadata().scopes()
    }

    pub(crate) fn registration_authority_scopes(
        &self,
        now: SystemTime,
    ) -> Result<Vec<crate::metadata::MetadataScope>, SamlError> {
        if !matches!(
            self.imported.trust,
            AppliedMetadataTrust::SignedByPinnedCertificates {
                registration_authority: true,
                ..
            }
        ) {
            return Err(SamlError::Invalid(
                "scope authorization requires a trusted registration authority signature".into(),
            ));
        }
        self.ensure_valid_at(now)?;
        self.scopes()
    }

    /// First non-empty logout request location for this peer's SAML 2.0 role and binding.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the selected location is not an absolute HTTP(S) URL.
    pub fn single_logout_location(
        &self,
        binding: LogoutBinding,
    ) -> Result<Option<EndpointUrl>, SamlError> {
        single_logout_location(self.raw_metadata(), binding)
    }

    /// First logout response location, falling back to the endpoint's request location.
    ///
    /// For SOAP this reports the published location; a SOAP response returns on
    /// the request's HTTP exchange and is not sent to that URL.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the selected location is not an absolute HTTP(S) URL.
    pub fn single_logout_response_location(
        &self,
        binding: LogoutBinding,
    ) -> Result<Option<EndpointUrl>, SamlError> {
        single_logout_response_location(self.raw_metadata(), binding)
    }

    /// First non-empty SSO location for this peer's SAML 2.0 IdP role and binding.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the selected location is not an absolute HTTP(S) URL.
    pub fn single_sign_on_location(
        &self,
        binding: SsoRequestBinding,
    ) -> Result<Option<EndpointUrl>, SamlError> {
        endpoint_location(
            self.provider
                .metadata
                .single_sign_on_location(binding.into()),
            "SingleSignOnService",
            binding.into(),
        )
    }

    /// Verify this identity provider's HMAC signatures with `secret`.
    ///
    /// Its metadata certificates still verify its other signatures.
    pub fn with_hmac_secret(mut self, secret: HmacSecret) -> Self {
        self.provider.setting.hmac_secret = Some(secret);
        self
    }

    /// Signed metadata root when the metadata signature verified with a
    /// caller-pinned certificate, including a covering `<EntitiesDescriptor>`.
    ///
    /// `None` under [`MetadataTrustPolicy::Unverified`], even when the
    /// document carries a signature. It reports verification at import and
    /// does not check metadata expiration.
    pub fn signed_metadata_xml(&self) -> Option<&str> {
        self.imported.signed_metadata_xml()
    }

    /// The imported document's root `validUntil`, or `None` if absent.
    ///
    /// # Errors
    /// Returns [`SamlError::TimeWindowInvalid`] if the platform cannot represent the date exactly.
    pub fn root_valid_until(&self) -> Result<Option<SystemTime>, SamlError> {
        self.imported.validity.root().deadline()
    }

    /// Earliest role, entity or enclosing group `validUntil`, or `None` if absent.
    /// Typed flows refuse this descriptor from that instant regardless of `cacheDuration`.
    ///
    /// # Errors
    /// Returns [`SamlError::TimeWindowInvalid`] if the platform cannot represent the date exactly.
    pub fn effective_valid_until(&self) -> Result<Option<SystemTime>, SamlError> {
        self.imported.validity.deadline()
    }

    /// Refuse this descriptor unless the root element of its metadata
    /// carries a `validUntil` at most `max_validity` after `now`.
    ///
    /// The root is the element at the top of the imported document: the
    /// `EntityDescriptor`, or the outermost `EntitiesDescriptor`, including
    /// the aggregate root for a descriptor looked up in a
    /// [`MetadataAggregate`]. A `validUntil` below the root does not satisfy
    /// the requirement. Call this right after import, with the time that the
    /// import is accepted at.
    ///
    /// The check does not refuse a root `validUntil` that has already been
    /// reached; typed flows refuse the descriptor from that instant.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MetadataRootValidUntilRefused`] when the root has no
    /// `validUntil` or it lies more than `max_validity` after `now`.
    /// Returns [`SamlError::Invalid`] when `now` is outside the supported
    /// SAML time range.
    pub fn require_root_valid_until(
        self,
        now: SystemTime,
        max_validity: Duration,
    ) -> Result<Self, SamlError> {
        self.imported
            .validity
            .root()
            .ensure_within(now, max_validity)?;
        Ok(self)
    }

    pub(crate) fn metadata(&self) -> &IdpMetadata {
        &self.provider.metadata
    }

    pub(crate) fn ensure_valid_at(&self, now: SystemTime) -> Result<(), SamlError> {
        self.imported.validity.ensure_valid_at(now)
    }

    pub(crate) fn provider(&self) -> &idp::Engine {
        &self.provider
    }

    fn raw_metadata(&self) -> &Metadata {
        self.provider.metadata.as_metadata()
    }
}

/// Typed SP peer descriptor imported from metadata.
///
/// Typed flows refuse it with [`SamlError::TimeWindowInvalid`] once the
/// earliest `validUntil` of its role descriptor, `EntityDescriptor`, and
/// enclosing `EntitiesDescriptor` elements has been reached.
#[derive(Debug, Clone)]
pub struct SpDescriptor {
    imported: ImportedMetadata,
    provider: sp::Engine,
}

impl SpDescriptor {
    /// Parse SP metadata for an expected entity ID and explicit trust policy.
    /// The expected ID must equal the document's `entityID` after XML Schema
    /// whitespace collapse.
    /// Use [`MetadataAggregate`] to look up peers in a document with several entities.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the XML is malformed, the entity ID is absent
    /// or unexpected, the entity has no `SPSSODescriptor` that lists the SAML 2.0
    /// protocol, the requested trust policy cannot be satisfied, or a
    /// `validUntil` is not an `xs:dateTime` with a timezone.
    /// Returns [`SamlError::Invalid`] when `AuthnRequestsSigned` or
    /// `WantAssertionsSigned` on a selected descriptor has an invalid
    /// `xs:boolean` value or uses the SAML metadata namespace, and when an
    /// `AssertionConsumerService` of a selected descriptor has no `Binding`, no
    /// `Location` or an empty one, no `index` or one that is not an integer, or
    /// an `isDefault` that is not an `xs:boolean`.
    /// With a crypto provider, the selected roles also have the certificate
    /// limits and errors of [`Metadata::parse`](crate::metadata::Metadata::parse).
    pub fn from_metadata_xml(
        expected_entity_id: EntityId,
        xml: &str,
        trust: MetadataTrustPolicy<'_>,
    ) -> Result<Self, SamlError> {
        Self::from_metadata_xml_with_xml_policy(
            expected_entity_id,
            xml,
            trust,
            &crate::XmlPolicy::default(),
        )
    }

    /// Parse peer metadata with an explicit trust policy and XML policy.
    /// The XML policy supplies parsing limits and an optional schema validator.
    /// The same limits apply during signature verification.
    ///
    /// Encryption and Redirect limits in the policy do not affect metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] for malformed or rejected XML, an unexpected entity
    /// ID, invalid metadata, or an unsatisfied trust policy.
    pub fn from_metadata_xml_with_xml_policy(
        expected_entity_id: EntityId,
        xml: &str,
        trust: MetadataTrustPolicy<'_>,
        xml_policy: &crate::XmlPolicy,
    ) -> Result<Self, SamlError> {
        let (parsed, trust) = parse_peer_metadata(
            &expected_entity_id,
            xml,
            SsoDescriptorRole::ServiceProvider,
            trust,
            xml_policy,
        )?;
        let metadata = SpMetadata::from_parsed(parsed)?;
        let imported = ImportedMetadata::new(expected_entity_id, metadata.as_metadata(), trust)?;
        Ok(Self::from_import(metadata, imported))
    }

    fn from_import(metadata: SpMetadata, imported: ImportedMetadata) -> Self {
        Self {
            imported,
            provider: sp::Engine::from_parsed_metadata(metadata, EntitySetting::default()),
        }
    }

    /// Metadata entity ID.
    pub fn entity_id(&self) -> &EntityId {
        &self.imported.entity_id
    }

    /// Original metadata XML.
    pub fn metadata_xml(&self) -> &str {
        self.raw_metadata().metadata_xml()
    }

    /// Name identifier formats advertised by this peer's SAML 2.0 role, in document order.
    pub fn name_id_formats(&self) -> Vec<NameIdFormat> {
        self.raw_metadata().name_id_formats()
    }

    /// Read the entity and selected roles' algorithm declarations.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for invalid URIs or key size limits.
    pub fn algorithm_support(&self) -> Result<&crate::metadata::AlgorithmSupport, SamlError> {
        self.raw_metadata().algorithm_support()
    }

    /// Attributes that the imported metadata binds to this entity, including
    /// those of the enclosing `EntitiesDescriptor` elements.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an attribute without `Name`, and
    /// [`SamlError::ProtocolProfile`] for an `AttributeValue` whose `xsi:nil`
    /// is not an `xs:boolean`, or is true on an element with content.
    pub fn entity_attributes(&self) -> Result<crate::metadata::EntityAttributes, SamlError> {
        self.raw_metadata().entity_attributes()
    }

    /// The registrar that the imported metadata names for this entity, from
    /// the entity or the nearest enclosing `EntitiesDescriptor`.
    ///
    /// See [`Metadata::registration_authority`] for which element wins, how
    /// far to trust the value, and how it differs from
    /// [`MetadataTrustPolicy::RequireRegistrationAuthoritySignature`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the `mdrpi:RegistrationInfo` that
    /// applies has no `registrationAuthority`.
    pub fn registration_authority(&self) -> Result<Option<&str>, SamlError> {
        self.raw_metadata().registration_authority()
    }

    /// First non-empty logout request location for this peer's SAML 2.0 role and binding.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the selected location is not an absolute HTTP(S) URL.
    pub fn single_logout_location(
        &self,
        binding: LogoutBinding,
    ) -> Result<Option<EndpointUrl>, SamlError> {
        single_logout_location(self.raw_metadata(), binding)
    }

    /// First logout response location, falling back to the endpoint's request location.
    ///
    /// For SOAP this reports the published location; a SOAP response returns on
    /// the request's HTTP exchange and is not sent to that URL.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the selected location is not an absolute HTTP(S) URL.
    pub fn single_logout_response_location(
        &self,
        binding: LogoutBinding,
    ) -> Result<Option<EndpointUrl>, SamlError> {
        single_logout_response_location(self.raw_metadata(), binding)
    }

    /// Default assertion consumer location for `binding`, from the first SAML 2.0
    /// SP role of this peer that publishes `binding`.
    ///
    /// Within that role, uses the metadata's indexed endpoint default selection.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the selected location is not an absolute HTTP(S) URL.
    pub fn assertion_consumer_location(
        &self,
        binding: SsoResponseBinding,
    ) -> Result<Option<EndpointUrl>, SamlError> {
        endpoint_location(
            self.provider
                .metadata
                .assertion_consumer_location(binding.into()),
            "AssertionConsumerService",
            binding.into(),
        )
    }

    /// Verify this service provider's HMAC signatures with `secret`.
    ///
    /// Its metadata certificates still verify its other signatures.
    pub fn with_hmac_secret(mut self, secret: HmacSecret) -> Self {
        self.provider.setting.hmac_secret = Some(secret);
        self
    }

    /// The signed metadata root verified at import, or `None` under [`MetadataTrustPolicy::Unverified`].
    /// As with [`IdpDescriptor::signed_metadata_xml`], this does not check expiry.
    pub fn signed_metadata_xml(&self) -> Option<&str> {
        self.imported.signed_metadata_xml()
    }

    /// The imported document's root `validUntil`, or `None` if absent.
    ///
    /// # Errors
    /// Returns [`SamlError::TimeWindowInvalid`] if the platform cannot represent the date exactly.
    pub fn root_valid_until(&self) -> Result<Option<SystemTime>, SamlError> {
        self.imported.validity.root().deadline()
    }

    /// Earliest role, entity or enclosing group `validUntil`, or `None` if absent.
    /// Typed flows refuse this descriptor from that instant regardless of `cacheDuration`.
    ///
    /// # Errors
    /// Returns [`SamlError::TimeWindowInvalid`] if the platform cannot represent the date exactly.
    pub fn effective_valid_until(&self) -> Result<Option<SystemTime>, SamlError> {
        self.imported.validity.deadline()
    }

    /// Require a root `validUntil` no later than `now + max_validity` at import.
    /// As with [`IdpDescriptor::require_root_valid_until`], only the outermost
    /// element counts. Typed flows check whether the deadline has passed.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MetadataRootValidUntilRefused`] for a missing or
    /// excessive deadline and [`SamlError::Invalid`] for an out-of-range `now`.
    pub fn require_root_valid_until(
        self,
        now: SystemTime,
        max_validity: Duration,
    ) -> Result<Self, SamlError> {
        self.imported
            .validity
            .root()
            .ensure_within(now, max_validity)?;
        Ok(self)
    }

    pub(crate) fn metadata(&self) -> &SpMetadata {
        &self.provider.metadata
    }

    pub(crate) fn ensure_valid_at(&self, now: SystemTime) -> Result<(), SamlError> {
        self.imported.validity.ensure_valid_at(now)
    }

    pub(crate) fn provider(&self) -> &sp::Engine {
        &self.provider
    }

    fn raw_metadata(&self) -> &Metadata {
        self.provider.metadata.as_metadata()
    }
}

fn single_logout_location(
    metadata: &Metadata,
    binding: LogoutBinding,
) -> Result<Option<EndpointUrl>, SamlError> {
    endpoint_location(
        metadata.single_logout_location(binding.into()),
        "SingleLogoutService",
        binding.into(),
    )
}

fn single_logout_response_location(
    metadata: &Metadata,
    binding: LogoutBinding,
) -> Result<Option<EndpointUrl>, SamlError> {
    endpoint_location(
        metadata.single_logout_response_location(binding.into()),
        "SingleLogoutService",
        binding.into(),
    )
}

fn endpoint_location(
    location: Option<String>,
    element: &str,
    binding: crate::constants::Binding,
) -> Result<Option<EndpointUrl>, SamlError> {
    location
        .map(EndpointUrl::try_new)
        .transpose()
        .map_err(|error| {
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
