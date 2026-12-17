#[cfg(crypto)]
mod signing;
mod ui;
use std::time::Duration;

use core::fmt;

use crate::browser::{AcsEndpoint, SloEndpoint, SsoEndpoint};
use crate::error::SamlError;
use crate::idp;
use crate::metadata::MetadataLifetime;
use crate::sp;
use crate::xml::name::validate_namespace_prefix;
use crate::xml::write::validate_tag_prefixes;

use super::algorithms::{NameIdFormat, TransformAlgorithm};
use super::credentials::Credentials;
use super::descriptors::{
    ArtifactResolutionService, EntityId, IdpMetadataConfig, ManageNameIdService, SpMetadataConfig,
};
#[cfg(not(crypto))]
use super::policies::{
    assertion_signature_required, authn_request_signature_required,
    encrypted_cbc_response_signature_required, response_signature_required,
};
use super::policies::{
    signs_every_authn_request, AlgorithmPolicy, IdpValidationPolicy, SpValidationPolicy,
    TemplatePolicy, XmlPolicy,
};
use crate::constants::transform_algorithm;
use crate::model::{AuthnContextStrengths, EndpointUrl};

/// Typed Service Provider configuration.
///
/// Build it with [`SpConfig::builder`]. A built config has passed every check
/// in [`SpConfigBuilder::build`] and holds the generated metadata.
/// With crypto enabled, use `with_peer_signing` to select methods for one peer.
///
/// # Examples
///
/// ```
/// use saml_rs::{AcsEndpoint, EntityId, SpConfig, SpValidationPolicy};
///
/// # if cfg!(not(crypto)) { return Ok(()); }
/// let config = SpConfig::builder(
///     EntityId::try_new("https://sp.example.com/metadata")?,
///     AcsEndpoint::post("https://sp.example.com/acs")?,
/// )
/// .build()?;
///
/// assert_eq!(config.entity_id().as_str(), "https://sp.example.com/metadata");
/// assert_eq!(config.validation(), &SpValidationPolicy::default());
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
#[derive(Clone)]
pub struct SpConfig {
    entity_id: EntityId,
    metadata: SpMetadataConfig,
    credentials: Credentials,
    validation: SpValidationPolicy,
    algorithms: AlgorithmPolicy,
    xml: XmlPolicy,
    templates: TemplatePolicy,
    pub(crate) engine: sp::Engine,
}

impl fmt::Debug for SpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpConfig")
            .field("entity_id", &self.entity_id)
            .field("metadata", &self.metadata)
            .field("credentials", &self.credentials)
            .field("validation", &self.validation)
            .field("algorithms", &self.algorithms)
            .field("xml", &self.xml)
            .field("templates", &self.templates)
            .finish_non_exhaustive()
    }
}

impl SpConfig {
    /// Start an SP config builder with its entity ID and first
    /// `AssertionConsumerService` endpoint, on [`SpValidationPolicy::default`].
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{AcsEndpoint, EntityId, SpConfig};
    ///
    /// # fn main() -> Result<(), saml_rs::SamlError> {
    /// # if cfg!(not(crypto)) { return Ok(()); }
    /// let config = SpConfig::builder(
    ///     EntityId::try_new("https://sp.example.com/metadata")?,
    ///     AcsEndpoint::post("https://sp.example.com/acs")?,
    /// ).build()?;
    ///
    /// assert_eq!(config.entity_id().as_str(), "https://sp.example.com/metadata");
    /// # Ok(()) }
    /// ```
    pub fn builder(entity_id: EntityId, acs: AcsEndpoint) -> SpConfigBuilder {
        SpConfigBuilder {
            entity_id,
            metadata: SpMetadataConfig::new(acs),
            credentials: Credentials::default(),
            validation: SpValidationPolicy::default(),
            algorithms: AlgorithmPolicy::default(),
            xml: XmlPolicy::default(),
            templates: TemplatePolicy::default(),
        }
    }

    /// Local SP entity ID.
    pub fn entity_id(&self) -> &EntityId {
        &self.entity_id
    }

    /// Local SP metadata inputs.
    pub fn metadata(&self) -> &SpMetadataConfig {
        &self.metadata
    }

    /// Local credentials.
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Validation and outbound signing policy.
    pub fn validation(&self) -> &SpValidationPolicy {
        &self.validation
    }

    /// Algorithm policy.
    pub fn algorithms(&self) -> &AlgorithmPolicy {
        &self.algorithms
    }

    /// XML parser, redirect, clock, and encryption policy.
    pub fn xml(&self) -> &XmlPolicy {
        &self.xml
    }

    /// Template and prefix policy.
    pub fn templates(&self) -> &TemplatePolicy {
        &self.templates
    }
}

/// Builder for [`SpConfig`].
#[derive(Debug, Clone)]
pub struct SpConfigBuilder {
    pub(super) entity_id: EntityId,
    pub(super) metadata: SpMetadataConfig,
    pub(super) credentials: Credentials,
    pub(super) validation: SpValidationPolicy,
    pub(super) algorithms: AlgorithmPolicy,
    pub(super) xml: XmlPolicy,
    pub(super) templates: TemplatePolicy,
}

impl SpConfigBuilder {
    /// Set the external discovery service, publish its callback and enable [`ServiceProvider::discovery_request`](crate::ServiceProvider::discovery_request).
    pub fn discovery_service(mut self, service: crate::DiscoveryService) -> Self {
        self.metadata.discovery_service = Some(service);
        self
    }

    /// Set the GET endpoint to publish for [Request Initiation](crate::RequestInitiation).
    pub fn request_initiator(mut self, location: crate::EndpointUrl) -> Self {
        self.metadata.request_initiator = Some(location);
        self
    }

    /// Append an `AttributeConsumingService` to SP metadata.
    /// Select its index separately with [`crate::StartSso::attribute_consuming_service_index`].
    pub fn attribute_consuming_service(
        mut self,
        service: crate::metadata::AttributeConsumingService,
    ) -> Self {
        self.metadata.attribute_consuming_services.push(service);
        self
    }

    /// Append an `AssertionConsumerService` endpoint after the ones added
    /// before.
    pub fn acs_endpoint(mut self, endpoint: AcsEndpoint) -> Self {
        self.metadata.acs_endpoints.push(endpoint);
        self
    }

    /// Append `AssertionConsumerService` endpoints after the ones added
    /// before, in iteration order.
    pub fn acs_endpoints(mut self, endpoints: impl IntoIterator<Item = AcsEndpoint>) -> Self {
        self.metadata.acs_endpoints.extend(endpoints);
        self
    }

    /// Append a `SingleLogoutService` endpoint.
    pub fn slo_endpoint(mut self, endpoint: SloEndpoint) -> Self {
        self.metadata.slo_endpoints.push(endpoint);
        self
    }

    /// Append `SingleLogoutService` endpoints, in iteration order.
    pub fn slo_endpoints(mut self, endpoints: impl IntoIterator<Item = SloEndpoint>) -> Self {
        self.metadata.slo_endpoints.extend(endpoints);
        self
    }

    /// Publish a SOAP endpoint for resolving request artifacts.
    pub fn artifact_resolution_service(mut self, service: ArtifactResolutionService) -> Self {
        self.metadata.artifact_resolution_services.push(service);
        self
    }

    /// Append an HTTP-Redirect `ManageNameIDService` endpoint at `location`.
    ///
    /// This turns on name identifier management over HTTP-Redirect for this
    /// service provider. saml-rs does not implement SOAP name identifier
    /// management for a service provider.
    pub fn manage_name_id_redirect_service(mut self, location: EndpointUrl) -> Self {
        self.metadata
            .manage_name_id_services
            .push(ManageNameIdService::redirect(location));
        self
    }

    /// Append an advertised NameID format.
    ///
    /// The request uses the first configured format unless you call
    /// [`StartSso::omit_name_id_policy`](crate::StartSso::omit_name_id_policy)
    /// or [`StartSso::require_subject`](crate::StartSso::require_subject).
    /// With none configured, the service provider advertises no format and
    /// its `NameIDPolicy` has no `Format`, so the identity provider chooses
    /// the identifier format.
    pub fn name_id_format(mut self, format: NameIdFormat) -> Self {
        self.metadata.name_id_formats.push(format);
        self
    }

    /// Append advertised NameID formats, in iteration order.
    /// The first format determines the request as in [`Self::name_id_format`].
    pub fn name_id_formats(mut self, formats: impl IntoIterator<Item = NameIdFormat>) -> Self {
        self.metadata.name_id_formats.extend(formats);
        self
    }

    /// Set the organization and contacts on the SSO role only.
    pub fn role_description(mut self, description: crate::RoleDescription) -> Self {
        self.metadata.role_description = description;
        self
    }

    /// Set the entity-level organization.
    pub fn organization(mut self, organization: crate::metadata::Organization) -> Self {
        self.metadata.organization = Some(organization);
        self
    }

    /// Append an entity-level contact.
    pub fn contact(mut self, contact: crate::metadata::ContactPerson) -> Self {
        self.metadata.contacts.push(contact);
        self
    }

    /// Append entity-level contacts, in iteration order.
    pub fn contacts(
        mut self,
        contacts: impl IntoIterator<Item = crate::metadata::ContactPerson>,
    ) -> Self {
        self.metadata.contacts.extend(contacts);
        self
    }

    /// Append additional metadata locations in iteration order.
    /// The caller supplies the root namespace of each referenced document.
    pub fn additional_metadata_locations(
        mut self,
        locations: impl IntoIterator<Item = crate::AdditionalMetadataLocation>,
    ) -> Self {
        self.metadata
            .additional_metadata_locations
            .extend(locations);
        self
    }

    /// Set the error information URI of the SSO role descriptor.
    ///
    /// [`Self::build`] rejects one that is not an absolute URI reference.
    pub fn error_url(mut self, error_url: impl Into<String>) -> Self {
        self.metadata.error_url = Some(error_url.into());
        self
    }

    /// Replace the verification algorithms advertised on the entity.
    pub fn entity_algorithm_preferences(
        mut self,
        preferences: crate::metadata::AlgorithmPreferences,
    ) -> Self {
        self.metadata.entity_algorithm_preferences = preferences;
        self
    }

    /// Replace the verification algorithms advertised on the role.
    pub fn role_algorithm_preferences(
        mut self,
        preferences: crate::metadata::AlgorithmPreferences,
    ) -> Self {
        self.metadata.role_algorithm_preferences = preferences;
        self
    }

    /// Append an entity attribute, published in the entity's
    /// `mdattr:EntityAttributes`.
    ///
    /// Build one from a name in [`crate::constants::entity_attribute`] with
    /// [`crate::AttributeNameFormat::Uri`], or convert a
    /// [`crate::SubjectIdRequirement`].
    pub fn entity_attribute(mut self, attribute: crate::Attribute) -> Self {
        self.metadata.entity_attributes.push(attribute);
        self
    }

    /// Append entity attributes, in iteration order.
    pub fn entity_attributes(
        mut self,
        attributes: impl IntoIterator<Item = crate::Attribute>,
    ) -> Self {
        self.metadata.entity_attributes.extend(attributes);
        self
    }

    /// Set `validUntil`, `cacheDuration`, or both on generated metadata.
    /// Without this setting, generation writes a one-day `cacheDuration`.
    pub fn metadata_lifetime(mut self, lifetime: MetadataLifetime) -> Self {
        self.metadata.lifetime = Some(lifetime);
        self
    }

    /// Set local credentials.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Set SP validation and outbound signing policy.
    pub fn validation(mut self, validation: SpValidationPolicy) -> Self {
        self.validation = validation;
        self
    }

    /// Set algorithm policy.
    pub fn algorithms(mut self, algorithms: AlgorithmPolicy) -> Self {
        self.algorithms = algorithms;
        self
    }

    /// Set XML policy.
    pub fn xml(mut self, xml: XmlPolicy) -> Self {
        self.xml = xml;
        self
    }

    /// Set the XML tag and signature prefixes.
    pub fn templates(mut self, templates: TemplatePolicy) -> Self {
        self.templates = templates;
        self
    }

    /// Build and validate the SP config.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when:
    ///
    /// - the entity ID is not an absolute URI reference of at most 1024
    ///   characters, or the organization, contacts, additional metadata locations,
    ///   error URI, or entity attributes are invalid;
    /// - the selected policy needs a credential that is not set, or crypto
    ///   that a build without a crypto provider lacks. For
    ///   [`XmlEncryptionPolicy`](crate::XmlEncryptionPolicy), a missing
    ///   decryption credential returns [`SamlError::MissingKey`];
    /// - with a crypto provider, a key or certificate in the credentials does
    ///   not load, a key holds only a public key, or a key does not match its
    ///   certificate ([`SamlError::Crypto`]). External signing checks the key
    ///   against the certificate on each signature instead. It requires an RSA
    ///   certificate of at least 2048 bits and the RSA-SHA256 method;
    /// - the selected `SignatureAlgorithm`, `Custom` included, needs a key of
    ///   another family than the signing key, such as the default
    ///   `RsaSha256` with an EC key ([`SamlError::Invalid`]). For PEM keys, an HMAC method
    ///   signs with the HMAC secret and is not compared. A URI that the crypto
    ///   provider does not recognize is not compared either;
    /// - the `crypto-fips` build selects `SignatureAlgorithm::Ed25519`
    ///   ([`SamlError::Unsupported`]);
    /// - without a crypto provider, a certificate is empty or has malformed
    ///   base64 ([`SamlError::Invalid`] or [`SamlError::Base64`]);
    /// - `AlgorithmPolicy::signed_reference_transforms` is not empty and does
    ///   not start with the enveloped-signature transform
    ///   ([`SamlError::Invalid`]);
    /// - the crypto provider does not encrypt with the selected
    ///   `KeyEncryptionAlgorithm::RsaOaep` digest and mask generation function
    ///   ([`SamlError::Unsupported`]);
    /// - a tag prefix or the signature prefix is not an XML NCName or begins
    ///   with `xml` in any case, or the two tag prefixes are equal;
    /// - an invalid or conflicting `subject-id:req` requirement fails
    ///   [metadata generation](crate::metadata::generate_sp_metadata) ([`SamlError::Invalid`]);
    /// - a published encryption method has no absolute algorithm URI
    ///   reference ([`SamlError::Invalid`]);
    /// - generating SP metadata fails: a NameID format or an endpoint URL that
    ///   is not an absolute URI reference, such as a URL with `[` in its path,
    ///   an invalid attribute consuming service, two ACS endpoints with the same index,
    ///   more ACS endpoints than
    ///   `unsignedShort` indexes, a contact with no detail, or a `validUntil`
    ///   outside the years 0001 through 9999.
    pub fn build(self) -> Result<SpConfig, SamlError> {
        #[cfg(crypto)]
        crate::crypto::keys::check_credentials(&self.credentials, &self.algorithms.signature)?;
        let engine = self.engine()?;
        validate_sp_policy(&self)?;
        Ok(SpConfig {
            entity_id: self.entity_id,
            metadata: self.metadata,
            credentials: self.credentials,
            validation: self.validation,
            algorithms: self.algorithms,
            xml: self.xml,
            templates: self.templates,
            engine,
        })
    }
}

/// Typed Identity Provider configuration.
///
/// Build it with [`IdpConfig::builder`]. A built config has passed every check
/// in [`IdpConfigBuilder::build`] and holds the generated metadata.
/// With crypto enabled, use `with_peer_signing` to select methods for one peer.
///
/// # Examples
///
/// The builder starts on [`IdpValidationPolicy::default`].
///
/// ```
/// use saml_rs::{EntityId, IdpConfig, SsoEndpoint};
/// use std::time::Duration;
///
/// # if cfg!(not(crypto)) { return Ok(()); }
/// let config = IdpConfig::builder(
///     EntityId::try_new("https://idp.example.com/metadata")?,
///     SsoEndpoint::post("https://idp.example.com/sso")?,
/// )
/// .issuance_lifetime(Duration::from_secs(10 * 60))
/// .build()?;
///
/// assert_eq!(config.entity_id().as_str(), "https://idp.example.com/metadata");
/// assert_eq!(config.issuance_lifetime(), Duration::from_secs(10 * 60));
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
#[derive(Clone)]
pub struct IdpConfig {
    entity_id: EntityId,
    metadata: IdpMetadataConfig,
    credentials: Credentials,
    pub(crate) issuance_lifetime: time::Duration,
    pub(crate) authn_context_strengths: Option<AuthnContextStrengths>,
    validation: IdpValidationPolicy,
    algorithms: AlgorithmPolicy,
    xml: XmlPolicy,
    templates: TemplatePolicy,
    pub(crate) engine: idp::Engine,
}

impl fmt::Debug for IdpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdpConfig")
            .field("entity_id", &self.entity_id)
            .field("metadata", &self.metadata)
            .field("credentials", &self.credentials)
            .field("issuance_lifetime", &self.issuance_lifetime)
            .field("authn_context_strengths", &self.authn_context_strengths)
            .field("validation", &self.validation)
            .field("algorithms", &self.algorithms)
            .field("xml", &self.xml)
            .field("templates", &self.templates)
            .finish_non_exhaustive()
    }
}

impl IdpConfig {
    /// Start an IdP config builder with its entity ID and first
    /// `SingleSignOnService` endpoint, on [`IdpValidationPolicy::default`]
    /// and a five-minute issuance lifetime.
    pub fn builder(entity_id: EntityId, sso: SsoEndpoint) -> IdpConfigBuilder {
        IdpConfigBuilder {
            entity_id,
            metadata: IdpMetadataConfig::new(sso),
            credentials: Credentials::default(),
            issuance_lifetime: Duration::from_secs(300),
            authn_context_strengths: None,
            validation: IdpValidationPolicy::default(),
            algorithms: AlgorithmPolicy::default(),
            xml: XmlPolicy::default(),
            templates: TemplatePolicy::default(),
        }
    }

    /// Local IdP entity ID.
    pub fn entity_id(&self) -> &EntityId {
        &self.entity_id
    }

    /// Local IdP metadata inputs.
    pub fn metadata(&self) -> &IdpMetadataConfig {
        &self.metadata
    }

    /// Local credentials.
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Lifetime applied to assertions issued by this IdP and to
    /// Session Authority LogoutRequests.
    ///
    /// The default is exactly five minutes. That value is saml-rs policy, not
    /// an OASIS-mandated duration.
    pub fn issuance_lifetime(&self) -> Duration {
        Duration::new(
            self.issuance_lifetime.whole_seconds().unsigned_abs(),
            self.issuance_lifetime.subsec_nanoseconds().unsigned_abs(),
        )
    }

    /// Strength levels of authentication contexts, when set.
    pub fn authn_context_strengths(&self) -> Option<&AuthnContextStrengths> {
        self.authn_context_strengths.as_ref()
    }

    /// Validation policy.
    pub fn validation(&self) -> &IdpValidationPolicy {
        &self.validation
    }

    /// Algorithm policy.
    pub fn algorithms(&self) -> &AlgorithmPolicy {
        &self.algorithms
    }

    /// XML parser, redirect, clock, and encryption policy.
    pub fn xml(&self) -> &XmlPolicy {
        &self.xml
    }

    /// Template and prefix policy.
    pub fn templates(&self) -> &TemplatePolicy {
        &self.templates
    }
}

/// Builder for [`IdpConfig`].
#[derive(Debug, Clone)]
pub struct IdpConfigBuilder {
    pub(super) entity_id: EntityId,
    pub(super) metadata: IdpMetadataConfig,
    pub(super) credentials: Credentials,
    pub(super) issuance_lifetime: Duration,
    pub(super) authn_context_strengths: Option<AuthnContextStrengths>,
    pub(super) validation: IdpValidationPolicy,
    pub(super) algorithms: AlgorithmPolicy,
    pub(super) xml: XmlPolicy,
    pub(super) templates: TemplatePolicy,
}

impl IdpConfigBuilder {
    /// Append a `SingleSignOnService` endpoint after the ones added before.
    pub fn sso_endpoint(mut self, endpoint: SsoEndpoint) -> Self {
        self.metadata.sso_endpoints.push(endpoint);
        self
    }

    /// Append `SingleSignOnService` endpoints after the ones added before, in
    /// iteration order.
    pub fn sso_endpoints(mut self, endpoints: impl IntoIterator<Item = SsoEndpoint>) -> Self {
        self.metadata.sso_endpoints.extend(endpoints);
        self
    }

    /// Append a `SingleLogoutService` endpoint.
    pub fn slo_endpoint(mut self, endpoint: SloEndpoint) -> Self {
        self.metadata.slo_endpoints.push(endpoint);
        self
    }

    /// Append `SingleLogoutService` endpoints, in iteration order.
    pub fn slo_endpoints(mut self, endpoints: impl IntoIterator<Item = SloEndpoint>) -> Self {
        self.metadata.slo_endpoints.extend(endpoints);
        self
    }

    /// Append a SOAP `ArtifactResolutionService` endpoint.
    pub fn artifact_resolution_service(mut self, service: ArtifactResolutionService) -> Self {
        self.metadata.artifact_resolution_services.push(service);
        self
    }

    /// Append a SOAP or HTTP-Redirect `ManageNameIDService` endpoint.
    ///
    /// This turns on name identifier management over that binding.
    /// [`IdentityProvider::start_name_id_management`](crate::IdentityProvider::start_name_id_management)
    /// and
    /// [`IdentityProvider::receive_name_id_management`](crate::IdentityProvider::receive_name_id_management)
    /// fail without a SOAP endpoint, and the `_redirect` operations without an
    /// HTTP-Redirect one.
    pub fn manage_name_id_service(mut self, service: ManageNameIdService) -> Self {
        self.metadata.manage_name_id_services.push(service);
        self
    }

    /// Set the SOAP `NameIDMappingService` in IdP metadata. The default omits it.
    ///
    /// Use an HTTPS URL without credentials or a fragment.
    pub fn name_id_mapping_service(mut self, location: EndpointUrl) -> Self {
        self.metadata.name_id_mapping_service = Some(location);
        self
    }

    /// Append an advertised NameID format.
    pub fn name_id_format(mut self, format: NameIdFormat) -> Self {
        self.metadata.name_id_formats.push(format);
        self
    }

    /// Append advertised NameID formats, in iteration order.
    pub fn name_id_formats(mut self, formats: impl IntoIterator<Item = NameIdFormat>) -> Self {
        self.metadata.name_id_formats.extend(formats);
        self
    }

    /// Set the organization and contacts on the SSO role only.
    pub fn role_description(mut self, description: crate::RoleDescription) -> Self {
        self.metadata.role_description = description;
        self
    }

    /// Set the entity-level organization.
    pub fn organization(mut self, organization: crate::metadata::Organization) -> Self {
        self.metadata.organization = Some(organization);
        self
    }

    /// Append an entity-level contact.
    pub fn contact(mut self, contact: crate::metadata::ContactPerson) -> Self {
        self.metadata.contacts.push(contact);
        self
    }

    /// Append entity-level contacts, in iteration order.
    pub fn contacts(
        mut self,
        contacts: impl IntoIterator<Item = crate::metadata::ContactPerson>,
    ) -> Self {
        self.metadata.contacts.extend(contacts);
        self
    }

    /// Append additional metadata locations in iteration order.
    /// The caller supplies the root namespace of each referenced document.
    pub fn additional_metadata_locations(
        mut self,
        locations: impl IntoIterator<Item = crate::AdditionalMetadataLocation>,
    ) -> Self {
        self.metadata
            .additional_metadata_locations
            .extend(locations);
        self
    }

    /// Set the error information URI of the SSO role descriptor.
    ///
    /// [`Self::build`] rejects one that is not an absolute URI reference.
    pub fn error_url(mut self, error_url: impl Into<String>) -> Self {
        self.metadata.error_url = Some(error_url.into());
        self
    }

    /// Replace the verification algorithms advertised on the entity.
    pub fn entity_algorithm_preferences(
        mut self,
        preferences: crate::metadata::AlgorithmPreferences,
    ) -> Self {
        self.metadata.entity_algorithm_preferences = preferences;
        self
    }

    /// Replace the verification algorithms advertised on the role.
    pub fn role_algorithm_preferences(
        mut self,
        preferences: crate::metadata::AlgorithmPreferences,
    ) -> Self {
        self.metadata.role_algorithm_preferences = preferences;
        self
    }

    /// Append an entity attribute, published in the entity's
    /// `mdattr:EntityAttributes`.
    ///
    /// Build one from a name in [`crate::constants::entity_attribute`] with
    /// [`crate::AttributeNameFormat::Uri`], or convert a
    /// [`crate::SubjectIdRequirement`].
    pub fn entity_attribute(mut self, attribute: crate::Attribute) -> Self {
        self.metadata.entity_attributes.push(attribute);
        self
    }

    /// Append entity attributes, in iteration order.
    pub fn entity_attributes(
        mut self,
        attributes: impl IntoIterator<Item = crate::Attribute>,
    ) -> Self {
        self.metadata.entity_attributes.extend(attributes);
        self
    }

    /// Append attributes the IdP can include in SSO assertions, in iteration order.
    /// Each declaration accepts zero or more text values. Publishing these
    /// capabilities leaves the attributes issued in assertions unchanged.
    pub fn advertised_attributes(
        mut self,
        attributes: impl IntoIterator<Item = crate::Attribute>,
    ) -> Self {
        self.metadata.advertised_attributes.extend(attributes);
        self
    }

    /// Append scope declarations to the generated IdP role, in iteration order.
    ///
    /// By default, [`Self::build`] rejects literal scopes with uppercase ASCII
    /// letters. See [`Self::allow_uppercase_scopes`].
    pub fn scopes(
        mut self,
        scopes: impl IntoIterator<Item = crate::metadata::MetadataScope>,
    ) -> Self {
        self.metadata.scopes.extend(scopes);
        self
    }

    /// Allow uppercase ASCII letters in literal metadata scopes and in the
    /// scopes of issued `subject-id` and `pairwise-id` values.
    ///
    /// The IdP preserves the case you supply. Relying parties compare literal
    /// scopes case-sensitively, so issue values with the same case you publish.
    pub fn allow_uppercase_scopes(mut self) -> Self {
        self.metadata.allow_uppercase_scopes = true;
        self
    }

    /// Set `validUntil`, `cacheDuration`, or both on generated metadata.
    /// Without this setting, generation writes a one-day `cacheDuration`.
    pub fn metadata_lifetime(mut self, lifetime: MetadataLifetime) -> Self {
        self.metadata.lifetime = Some(lifetime);
        self
    }

    /// Set local credentials.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Set the lifetime for issued assertions and Session Authority
    /// LogoutRequests.
    ///
    /// Whole-second lifetimes produce whole-second timestamps. Fractional
    /// lifetimes preserve the clock and expiration exactly, without trailing
    /// fractional zeros. For peers that accept only milliseconds, supply
    /// both a lifetime and an [IdP clock](crate::IdentityProvider::with_clock)
    /// aligned to milliseconds.
    ///
    /// The value is validated by [`Self::build`].
    pub fn issuance_lifetime(mut self, issuance_lifetime: Duration) -> Self {
        self.issuance_lifetime = issuance_lifetime;
        self
    }

    /// Set the strength levels against which
    /// [`IdentityProvider::respond_sso`](crate::IdentityProvider::respond_sso)
    /// checks the `minimum`, `better`, and `maximum` comparisons of a
    /// requested authentication context.
    ///
    /// Without this setting, it checks only the `exact` comparison.
    /// [`AuthnContextStrengths`] says which contexts meet each comparison.
    pub fn authn_context_strengths(mut self, strengths: AuthnContextStrengths) -> Self {
        self.authn_context_strengths = Some(strengths);
        self
    }

    /// Set IdP validation policy.
    pub fn validation(mut self, validation: IdpValidationPolicy) -> Self {
        self.validation = validation;
        self
    }

    /// Set algorithm policy.
    pub fn algorithms(mut self, algorithms: AlgorithmPolicy) -> Self {
        self.algorithms = algorithms;
        self
    }

    /// Set XML policy.
    pub fn xml(mut self, xml: XmlPolicy) -> Self {
        self.xml = xml;
        self
    }

    /// Set the XML tag and signature prefixes.
    pub fn templates(mut self, templates: TemplatePolicy) -> Self {
        self.templates = templates;
        self
    }

    /// Build and validate the IdP config.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when:
    ///
    /// - the entity ID is not an absolute URI reference of at most 1024
    ///   characters, or the organization, contacts, additional metadata locations,
    ///   error URI, entity attributes, or scope declarations are invalid;
    /// - the issuance lifetime is zero or outside the internal supported
    ///   range;
    /// - the selected policy requires crypto that a build without a crypto
    ///   provider lacks;
    /// - a supplied key or certificate, signature algorithm, reference transform,
    ///   RSA-OAEP parameter or XML prefix fails the shared checks described in
    ///   [`SpConfigBuilder::build`];
    /// - an invalid or conflicting `subject-id:req` requirement fails
    ///   [metadata generation](crate::metadata::generate_idp_metadata) ([`SamlError::Invalid`]);
    /// - a published encryption method has no absolute algorithm URI
    ///   reference ([`SamlError::Invalid`]);
    /// - a mapping URL uses HTTP, credentials or a fragment;
    /// - generating IdP metadata fails: a NameID format or an endpoint URL
    ///   that is not an absolute URI reference, such as a URL with `[` in its
    ///   path, two artifact resolution endpoints with the same index, a
    ///   contact with no detail, or a `validUntil` outside the years 0001
    ///   through 9999.
    pub fn build(self) -> Result<IdpConfig, SamlError> {
        let issuance_lifetime = validated_idp_issuance_lifetime(self.issuance_lifetime)?;
        #[cfg(crypto)]
        crate::crypto::keys::check_credentials(&self.credentials, &self.algorithms.signature)?;
        let engine = self.engine()?;
        validate_idp_policy(&self)?;
        Ok(IdpConfig {
            entity_id: self.entity_id,
            metadata: self.metadata,
            credentials: self.credentials,
            issuance_lifetime,
            authn_context_strengths: self.authn_context_strengths,
            validation: self.validation,
            algorithms: self.algorithms,
            xml: self.xml,
            templates: self.templates,
            engine,
        })
    }
}

fn validate_shared_policy(
    algorithms: &AlgorithmPolicy,
    templates: &TemplatePolicy,
) -> Result<(), SamlError> {
    #[cfg(crypto)]
    super::encryption::validate_algorithms(algorithms)?;
    validate_signed_reference_transforms(&algorithms.signed_reference_transforms)?;
    validate_tag_prefixes(
        &templates.tag_prefix_protocol,
        &templates.tag_prefix_assertion,
    )?;
    validate_namespace_prefix("signature prefix", &templates.signature_prefix)?;
    Ok(())
}

fn validate_signed_reference_transforms(
    transforms: &[TransformAlgorithm],
) -> Result<(), SamlError> {
    match transforms.first() {
        Some(first) if first.as_uri() != transform_algorithm::ENVELOPED_SIGNATURE => {
            Err(SamlError::Invalid(
                "signed_reference_transforms must start with the enveloped-signature transform"
                    .into(),
            ))
        }
        Some(_) | None => Ok(()),
    }
}

fn validate_sp_policy(config: &SpConfigBuilder) -> Result<(), SamlError> {
    #[cfg(not(crypto))]
    validate_sp_crypto_support(config)?;
    validate_shared_policy(&config.algorithms, &config.templates)?;
    #[cfg(crypto)]
    if signs_every_authn_request(config.validation.authn_request_signing) {
        if let Some(key) =
            missing_signing_key(&config.credentials, config.algorithms.signature.as_uri())
        {
            return Err(SamlError::MissingKey(key.into()));
        }
    }
    if config.xml.encryption.selects_any_element()
        && config.credentials.decryption_credentials().is_empty()
    {
        return Err(SamlError::MissingKey("decryption_credential".into()));
    }
    Ok(())
}

fn validate_idp_policy(config: &IdpConfigBuilder) -> Result<(), SamlError> {
    #[cfg(not(crypto))]
    validate_idp_crypto_support(config)?;
    validate_shared_policy(&config.algorithms, &config.templates)
}

fn validated_idp_issuance_lifetime(
    issuance_lifetime: Duration,
) -> Result<time::Duration, SamlError> {
    if issuance_lifetime.is_zero() {
        return Err(SamlError::Invalid(
            "IdP issuance lifetime must be greater than zero".into(),
        ));
    }
    time::Duration::try_from(issuance_lifetime).map_err(|_| {
        SamlError::Invalid(
            "IdP issuance lifetime must fit in time::Duration (at most i64::MAX seconds plus 999,999,999 nanoseconds)".into(),
        )
    })
}

#[cfg(crypto)]
pub(super) fn missing_signing_key(
    credentials: &Credentials,
    signature_uri: &str,
) -> Option<&'static str> {
    if bergshamra::crypto::sign::is_hmac_algorithm(signature_uri) {
        credentials.hmac_secret().is_none().then_some("hmac_secret")
    } else {
        credentials
            .signing_certificate()
            .is_none()
            .then_some("signing_credential")
    }
}

#[cfg(not(crypto))]
fn validate_sp_crypto_support(config: &SpConfigBuilder) -> Result<(), SamlError> {
    if sp_config_requires_crypto(config) {
        return Err(SamlError::Unsupported(
            "selected SP config policy requires a crypto provider feature".into(),
        ));
    }
    Ok(())
}

#[cfg(not(crypto))]
fn validate_idp_crypto_support(config: &IdpConfigBuilder) -> Result<(), SamlError> {
    if idp_config_requires_crypto(config) {
        return Err(SamlError::Unsupported(
            "selected IdP config policy requires a crypto provider feature".into(),
        ));
    }
    Ok(())
}

#[cfg(not(crypto))]
fn sp_config_requires_crypto(config: &SpConfigBuilder) -> bool {
    let validation = &config.validation;
    assertion_signature_required(validation.assertion_signatures)
        || response_signature_required(validation.response_signatures)
        || encrypted_cbc_response_signature_required(validation.response_signatures)
        || signs_every_authn_request(validation.authn_request_signing)
        || config.xml.encryption.selects_any_element()
}

#[cfg(not(crypto))]
fn idp_config_requires_crypto(config: &IdpConfigBuilder) -> bool {
    authn_request_signature_required(config.validation.authn_request_signatures)
        || config.xml.encryption.selects_any_element()
}

#[cfg(all(test, not(crypto)))]
mod no_crypto_tests {
    use super::{IdpConfig, SpConfig};
    use crate::browser::{AcsEndpoint, SsoEndpoint};
    use crate::config::descriptors::EntityId;
    use crate::error::SamlError;
    use crate::tests::policies_without_crypto::sp_validation_without_crypto;

    #[test]
    fn protocol_only_builders_require_crypto_for_the_default_sp_response_policy(
    ) -> Result<(), SamlError> {
        let sp_builder = SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .build();
        assert!(matches!(sp_builder, Err(SamlError::Unsupported(_))));

        SpConfig::builder(
            EntityId::try_new("https://sp.example.com/metadata")?,
            AcsEndpoint::post("https://sp.example.com/acs")?,
        )
        .validation(sp_validation_without_crypto())
        .build()?;
        IdpConfig::builder(
            EntityId::try_new("https://idp.example.com/metadata")?,
            SsoEndpoint::post("https://idp.example.com/sso")?,
        )
        .build()?;
        Ok(())
    }
}
