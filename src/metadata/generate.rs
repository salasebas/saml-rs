use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::config::validate_entity_id_syntax;
use crate::constants::{namespace, Binding};
use crate::error::SamlError;
use crate::metadata::description::{validate_description, write_description};
use crate::metadata::endpoints::{endpoint_location, mapping_location};
use crate::metadata::entity_attributes::{validate_entity_attributes, write_entity_attributes};
use crate::metadata::lifetime::{LifetimeAttributes, MetadataLifetime, DEFAULT_LIFETIME};
use crate::metadata::write::MetadataWriter;
use crate::metadata::{ContactPerson, Organization};
use crate::model::{validate_name_id_format, Attribute};
use crate::util::normalize_cert_string;
use crate::xml::any_uri::is_absolute_uri_reference;

/// A protocol endpoint (`SingleSignOnService` / `SingleLogoutService` / ACS).
///
/// Start from [`Self::new`] and assign the fields you set.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Endpoint {
    /// Protocol binding.
    pub binding: Binding,
    /// Endpoint `Location`, an absolute URI reference.
    pub location: String,
    /// Optional `ResponseLocation` for `SingleLogoutService`. It must be an
    /// absolute URI reference. Only HTTP-Redirect, HTTP-POST and
    /// HTTP-POST-SimpleSign accept it. Other services ignore this field.
    pub response_location: Option<String>,
    /// Optional absolute `ResponseLocation` for HTTP-Redirect `ManageNameIDService`.
    /// Other service types ignore this field.
    pub manage_name_id_response_location: Option<String>,
    /// ACS index for `AssertionConsumerService`; ignored for other endpoint kinds.
    ///
    /// An ACS without one is written with its position in the list. When
    /// another ACS already has that index, it gets the smallest index no
    /// other ACS uses.
    pub index: Option<u16>,
    /// Writes `isDefault="true"` on an `AssertionConsumerService`; ignored for
    /// other endpoint kinds.
    pub is_default: bool,
}

impl Endpoint {
    /// Convenience constructor (non-default).
    pub fn new(binding: Binding, location: impl Into<String>) -> Self {
        Self {
            binding,
            location: location.into(),
            response_location: None,
            manage_name_id_response_location: None,
            index: None,
            is_default: false,
        }
    }
}

/// One encryption certificate and its advertised algorithm URIs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncryptionKey {
    /// PEM or bare base64-encoded DER.
    pub certificate: String,
    /// Algorithm URIs in preference order. Empty publishes no methods.
    pub algorithms: Vec<String>,
}

impl EncryptionKey {
    /// Advertise the data and key transport or agreement algorithms this
    /// key can receive. The caller must check compatibility with the key
    /// and local policy. Generation only checks URI syntax.
    pub fn new(certificate: impl Into<String>, algorithms: Vec<String>) -> Self {
        Self {
            certificate: certificate.into(),
            algorithms,
        }
    }
}

/// SP metadata generation input.
///
/// Start from [`Default`](Default::default) and assign the fields you set.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SpMetadataInput {
    /// `entityID`.
    pub entity_id: String,
    /// Signing X.509 certificates in PEM or as bare base64-encoded DER.
    pub signing_certs: Vec<String>,
    /// Encryption X.509 certificates in PEM or as bare base64-encoded DER.
    pub encrypt_certs: Vec<String>,
    /// Additional encryption descriptors, written after `encrypt_certs` in order.
    pub encryption_keys: Vec<EncryptionKey>,
    /// `AuthnRequestsSigned`.
    pub authn_requests_signed: bool,
    /// `WantAssertionsSigned`.
    pub want_assertions_signed: bool,
    /// `<NameIDFormat>` values. Empty writes none.
    pub name_id_formats: Vec<String>,
    /// `SingleLogoutService` endpoints.
    pub single_logout_services: Vec<Endpoint>,
    /// SOAP services for resolving request artifacts.
    pub artifact_resolution_services: Vec<crate::ArtifactResolutionService>,
    /// Registered SAMLDS callback at index 1. None omits the extension.
    pub discovery_response: Option<String>,
    /// GET endpoint for Request Initiation. None omits the extension.
    pub request_initiator: Option<crate::EndpointUrl>,
    /// Services requesting attributes, in publication order. Empty writes none.
    pub attribute_consuming_services: Vec<super::AttributeConsumingService>,
    /// Supply at least one assertion consumer here or in [`Self::paos_acs`].
    pub assertion_consumer_services: Vec<Endpoint>,
    /// PAOS assertion consumer URLs and indexes, published after browser endpoints.
    pub paos_acs: Vec<(crate::EndpointUrl, u16)>,
    /// `ManageNameIDService` endpoints.
    pub manage_name_id_services: Vec<Endpoint>,
    /// Lifetime of this entity. `None` inherits the group lifetime or defaults to one day at the root.
    pub lifetime: Option<MetadataLifetime>,
    /// Entity-level organization. `None` writes no `Organization`.
    pub organization: Option<crate::metadata::Organization>,
    /// Entity-level contacts, in publication order.
    pub contacts: Vec<crate::metadata::ContactPerson>,
    /// Organization and contacts for the SSO role only.
    pub role_description: super::RoleDescription,
    /// Login and discovery information for this role.
    pub ui_info: super::UiInfo,
    /// Additional metadata documents, in publication order. Empty omits them.
    pub additional_metadata_locations: Vec<super::AdditionalMetadataLocation>,
    /// Error information URI on the SSO role descriptor. `None` omits it.
    pub error_url: Option<String>,
    /// Entity attributes, in publication order, written in one
    /// `mdattr:EntityAttributes`. Empty omits this element. Generation
    /// refuses a value made from a [`crate::NameId`].
    pub entity_attributes: Vec<Attribute>,
    /// Verification algorithms advertised on the entity. Empty lists omit the methods.
    pub entity_algorithm_preferences: super::AlgorithmPreferences,
    /// Verification algorithms advertised on the role. Empty lists omit the methods.
    pub role_algorithm_preferences: super::AlgorithmPreferences,
}

/// IdP metadata generation input.
///
/// Start from [`Default`](Default::default) and assign the fields you set.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct IdpMetadataInput {
    /// `entityID`.
    pub entity_id: String,
    /// Signing X.509 certificates in PEM or as bare base64-encoded DER.
    pub signing_certs: Vec<String>,
    /// Encryption X.509 certificates in PEM or as bare base64-encoded DER.
    pub encrypt_certs: Vec<String>,
    /// Additional encryption descriptors, written after `encrypt_certs` in order.
    pub encryption_keys: Vec<EncryptionKey>,
    /// `WantAuthnRequestsSigned`.
    pub want_authn_requests_signed: bool,
    /// `<NameIDFormat>` values.
    pub name_id_formats: Vec<String>,
    /// `SingleSignOnService` endpoints (required by SAML).
    pub single_sign_on_services: Vec<Endpoint>,
    /// SOAP `NameIDMappingService`. Use an HTTPS URL without credentials or a fragment.
    pub name_id_mapping_service: Option<crate::EndpointUrl>,
    /// HTTPS endpoint for the URI binding.
    pub assertion_id_request_service: Option<crate::EndpointUrl>,
    /// `SingleLogoutService` endpoints.
    pub single_logout_services: Vec<Endpoint>,
    /// `ArtifactResolutionService` endpoints. Each binding is SOAP.
    pub artifact_resolution_services: Vec<crate::ArtifactResolutionService>,
    /// `ManageNameIDService` endpoints.
    pub manage_name_id_services: Vec<Endpoint>,
    /// Lifetime of this entity. `None` inherits the group lifetime or defaults to one day at the root.
    pub lifetime: Option<MetadataLifetime>,
    /// Entity-level organization. `None` writes no `Organization`.
    pub organization: Option<crate::metadata::Organization>,
    /// Entity-level contacts, in publication order.
    pub contacts: Vec<crate::metadata::ContactPerson>,
    /// Organization and contacts for the SSO role only.
    pub role_description: super::RoleDescription,
    /// Login and discovery information for this role.
    pub ui_info: super::UiInfo,
    /// Additional metadata documents, in publication order. Empty omits them.
    pub additional_metadata_locations: Vec<super::AdditionalMetadataLocation>,
    /// Error information URI on the SSO role descriptor. `None` omits it.
    pub error_url: Option<String>,
    /// Entity attributes, in publication order, written in one
    /// `mdattr:EntityAttributes`. Empty omits this element. Generation
    /// refuses a value made from a [`crate::NameId`].
    pub entity_attributes: Vec<Attribute>,
    /// Verification algorithms advertised on the entity. Empty lists omit the methods.
    pub entity_algorithm_preferences: super::AlgorithmPreferences,
    /// Verification algorithms advertised on the role. Empty lists omit the methods.
    pub role_algorithm_preferences: super::AlgorithmPreferences,
    /// Scope declarations published in the IdP role's `Extensions`, in order.
    /// By default, literal scopes (`regexp: false`) must be lowercase.
    pub scopes: Vec<super::MetadataScope>,
    /// Discovery suggestions for this IdP.
    pub disco_hints: super::DiscoHints,
    /// Attributes the IdP can include in SSO assertions, in publication order.
    /// Each declaration may have zero or more text values.
    pub advertised_attributes: Vec<Attribute>,
    /// Allow uppercase ASCII letters in literal scopes. Defaults to `false`.
    /// Relying parties compare literal scopes case-sensitively, so issue
    /// scoped values with the same case you publish.
    pub allow_uppercase_scopes: bool,
}

/// One local entity to publish in an unsigned metadata aggregate.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum MetadataMember<'a> {
    /// A service provider.
    Sp(&'a SpMetadataInput),
    /// An identity provider.
    Idp(&'a IdpMetadataInput),
}

/// Write an unsigned `EntitiesDescriptor` with one entity per member in input order.
///
/// Authenticate the document separately. Publish it at a separate URL from
/// any entity's well-known metadata location (SAML Metadata §4.1.1).
/// The group defaults to a one-day cache duration. Members inherit its
/// lifetime and can shorten it with their own explicit limits.
///
/// # Errors
///
/// Returns [`SamlError::MissingMetadata`] for an empty group,
/// [`SamlError::DuplicateMetadataEntity`] for a repeated entity ID, and
/// [`SamlError::Invalid`] for an unrepresentable group deadline.
/// Member validation returns the same errors as [`generate_sp_metadata`]
/// and [`generate_idp_metadata`].
pub fn generate_metadata_aggregate(
    members: &[MetadataMember<'_>],
    lifetime: Option<MetadataLifetime>,
) -> Result<String, SamlError> {
    if members.is_empty() {
        return Err(SamlError::MissingMetadata("EntityDescriptor".into()));
    }
    let lifetime = LifetimeAttributes::new(lifetime.unwrap_or(DEFAULT_LIFETIME))?;
    let mut attributes = vec![("xmlns", namespace::METADATA)];
    attributes.extend(lifetime.attributes());
    let mut w = MetadataWriter::new();
    w.start("EntitiesDescriptor", &attributes);
    let mut ids = HashSet::new();
    for member in members {
        let id = match member {
            MetadataMember::Sp(sp) => &sp.entity_id,
            MetadataMember::Idp(idp) => &idp.entity_id,
        };
        if !ids.insert(id) {
            return Err(SamlError::DuplicateMetadataEntity {
                entity_id: crate::EntityId::try_new(id)?,
            });
        }
        match member {
            MetadataMember::Sp(sp) => write_sp_descriptor(&mut w, sp, sp.lifetime)?,
            MetadataMember::Idp(idp) => write_idp_descriptor(&mut w, idp, idp.lifetime)?,
        }
    }
    w.end("EntitiesDescriptor");
    Ok(w.finish())
}

struct Description<'a> {
    organization: Option<&'a Organization>,
    contacts: &'a [ContactPerson],
    locations: &'a [super::AdditionalMetadataLocation],
    error_url: Option<&'a str>,
}

fn write_entity_descriptor(
    w: &mut MetadataWriter,
    entity_id: &str,
    lifetime: Option<MetadataLifetime>,
    description: Description<'_>,
    extensions: (&[Attribute], &super::AlgorithmPreferences),
    write_role: impl FnOnce(&mut MetadataWriter) -> Result<(), SamlError>,
) -> Result<(), SamlError> {
    validate_entity_id_syntax(entity_id)?;
    validate_description(
        description.organization,
        description.contacts,
        description.error_url,
    )?;
    let (entity_attributes, preferences) = extensions;
    validate_entity_attributes(entity_attributes)?;
    let lifetime = lifetime.map(LifetimeAttributes::new).transpose()?;
    let mut attributes = vec![("entityID", entity_id)];
    if let Some(lifetime) = &lifetime {
        attributes.extend(lifetime.attributes());
    }
    attributes.extend([
        ("xmlns", namespace::METADATA),
        ("xmlns:assertion", namespace::ASSERTION),
        ("xmlns:ds", namespace::DSIG),
    ]);
    w.start("EntityDescriptor", &attributes);
    if !entity_attributes.is_empty() || !preferences.is_empty() {
        w.start("Extensions", &[]);
        write_entity_attributes(w, entity_attributes)?;
        preferences.write(w)?;
        w.end("Extensions");
    }
    write_role(w)?;
    write_description(w, description.organization, description.contacts);
    for reference in description.locations {
        reference.validate()?;
        w.text_element_with_attrs(
            "AdditionalMetadataLocation",
            &[("namespace", &reference.namespace)],
            &reference.location,
        );
    }
    w.end("EntityDescriptor");
    Ok(())
}

fn write_key_descriptor(
    w: &mut MetadataWriter,
    use_: &str,
    cert: &str,
    algorithms: &[String],
) -> Result<(), SamlError> {
    let cert = normalize_cert_string(cert);
    if cert.is_empty() {
        return Err(SamlError::Invalid(format!("{use_} certificate is empty")));
    }
    STANDARD.decode(&cert).map_err(|source| SamlError::Base64 {
        source: Box::new(source),
    })?;
    w.start("KeyDescriptor", &[("use", use_)]);
    w.start("ds:KeyInfo", &[("xmlns:ds", namespace::DSIG)]);
    w.start("ds:X509Data", &[]);
    w.text_element("ds:X509Certificate", &cert);
    w.end("ds:X509Data");
    w.end("ds:KeyInfo");
    for algorithm in algorithms {
        if !is_absolute_uri_reference(algorithm) {
            return Err(SamlError::Invalid(
                "EncryptionMethod Algorithm must be an absolute URI reference".into(),
            ));
        }
        w.empty("EncryptionMethod", &[("Algorithm", algorithm)]);
    }
    w.end("KeyDescriptor");
    Ok(())
}

fn write_key_descriptors(
    w: &mut MetadataWriter,
    signing: &[String],
    encrypt: &[String],
    keys: &[EncryptionKey],
) -> Result<(), SamlError> {
    for cert in signing {
        write_key_descriptor(w, "signing", cert, &[])?;
    }
    for cert in encrypt {
        write_key_descriptor(w, "encryption", cert, &[])?;
    }
    for key in keys {
        write_key_descriptor(w, "encryption", &key.certificate, &key.algorithms)?;
    }
    Ok(())
}

fn write_name_id_formats(w: &mut MetadataWriter, formats: &[String]) -> Result<(), SamlError> {
    for format in formats {
        validate_name_id_format(Some(format))?;
        w.text_element("NameIDFormat", format);
    }
    Ok(())
}

fn write_endpoint(
    w: &mut MetadataWriter,
    name: &str,
    endpoint: &Endpoint,
    response: Option<&str>,
) -> Result<(), SamlError> {
    let mut attrs = vec![
        ("Binding", endpoint.binding.urn()),
        ("Location", endpoint_location(name, &endpoint.location)?),
    ];
    if let Some(url) = response {
        if !is_absolute_uri_reference(url) {
            return Err(SamlError::Invalid(format!(
                "{name} ResponseLocation must be an absolute URI reference"
            )));
        }
        attrs.push(("ResponseLocation", url));
    }
    w.empty(name, &attrs);
    Ok(())
}

fn write_logout_services(w: &mut MetadataWriter, endpoints: &[Endpoint]) -> Result<(), SamlError> {
    for endpoint in endpoints {
        let response = endpoint.response_location.as_deref();
        if response.is_some()
            && !matches!(
                endpoint.binding,
                Binding::Redirect | Binding::Post | Binding::SimpleSign
            )
        {
            return Err(SamlError::Invalid(
                "SingleLogoutService ResponseLocation requires a browser logout binding".into(),
            ));
        }
        write_endpoint(w, "SingleLogoutService", endpoint, response)?;
    }
    Ok(())
}

fn write_management_services(
    w: &mut MetadataWriter,
    endpoints: &[Endpoint],
) -> Result<(), SamlError> {
    for endpoint in endpoints {
        let response = endpoint.manage_name_id_response_location.as_deref();
        if response.is_some() && endpoint.binding != Binding::Redirect {
            return Err(SamlError::Invalid(
                "ManageNameIDService ResponseLocation requires HTTP-Redirect".into(),
            ));
        }
        write_endpoint(w, "ManageNameIDService", endpoint, response)?;
    }
    Ok(())
}

fn assertion_consumer_service_indexes(cfg: &SpMetadataInput) -> Result<Vec<u16>, SamlError> {
    let endpoints = &cfg.assertion_consumer_services;
    let mut explicit = HashSet::new();
    for index in endpoints
        .iter()
        .filter_map(|endpoint| endpoint.index)
        .chain(cfg.paos_acs.iter().map(|(_, index)| *index))
    {
        if !explicit.insert(index) {
            return Err(SamlError::Invalid(format!(
                "duplicate AssertionConsumerService index {index}"
            )));
        }
    }
    let positional: Vec<Option<u16>> = endpoints
        .iter()
        .enumerate()
        .map(|(position, endpoint)| {
            endpoint.index.or_else(|| {
                u16::try_from(position)
                    .ok()
                    .filter(|index| !explicit.contains(index))
            })
        })
        .collect();
    explicit.extend(positional.iter().flatten().copied());
    let mut unused = (0..=u16::MAX).filter(|index| !explicit.contains(index));
    let mut indexes = Vec::with_capacity(positional.len());
    for index in positional {
        let index = match index {
            Some(index) => index,
            None => unused.next().ok_or_else(|| {
                SamlError::Invalid("more AssertionConsumerService endpoints than indexes".into())
            })?,
        };
        indexes.push(index);
    }
    Ok(indexes)
}

fn write_assertion_consumer_service(
    w: &mut MetadataWriter,
    cfg: &SpMetadataInput,
) -> Result<(), SamlError> {
    let indexes = assertion_consumer_service_indexes(cfg)?;
    for (endpoint, index) in cfg.assertion_consumer_services.iter().zip(indexes) {
        let index = index.to_string();
        let mut attrs = vec![("index", index.as_str())];
        if endpoint.is_default {
            attrs.push(("isDefault", "true"));
        }
        attrs.push(("Binding", endpoint.binding.urn()));
        attrs.push((
            "Location",
            endpoint_location("AssertionConsumerService", &endpoint.location)?,
        ));
        w.empty("AssertionConsumerService", &attrs);
    }
    for (url, index) in &cfg.paos_acs {
        w.empty(
            "AssertionConsumerService",
            &[
                ("index", &index.to_string()),
                ("Binding", super::PAOS_BINDING),
                (
                    "Location",
                    endpoint_location("AssertionConsumerService", url.as_str())?,
                ),
            ],
        );
    }
    Ok(())
}

fn write_artifact_resolution_service(
    w: &mut MetadataWriter,
    endpoints: &[crate::ArtifactResolutionService],
) -> Result<(), SamlError> {
    let mut indexes = HashSet::new();
    for endpoint in endpoints {
        if !indexes.insert(endpoint.index()) {
            return Err(SamlError::Invalid(format!(
                "duplicate ArtifactResolutionService index {}",
                endpoint.index()
            )));
        }
        let index = endpoint.index().to_string();
        w.empty(
            "ArtifactResolutionService",
            &[
                ("index", index.as_str()),
                ("Binding", Binding::Soap.urn()),
                (
                    "Location",
                    endpoint_location("ArtifactResolutionService", endpoint.location().as_str())?,
                ),
            ],
        );
    }
    Ok(())
}

pub(super) fn bool_str(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

/// Generate SP metadata XML with role children in schema order.
///
/// Endpoints within each group appear in input order.
/// Supply actual X.509 certificates. The generator checks their base64 text.
/// With a crypto provider, [`crate::SpConfigBuilder::build`] also loads X.509
/// certificates and checks that the private keys match.
///
/// # Errors
///
/// Returns [`SamlError::Invalid`] for duplicate attribute service indices, multiple defaults,
/// missing names or requested attributes, invalid localized strings or invalid text attributes.
/// Returns [`SamlError::MissingMetadata`] when the config has no
/// `AssertionConsumerService` endpoint.
/// Returns [`SamlError::Invalid`] for a non-Redirect or relative
/// [`Endpoint::manage_name_id_response_location`], or if a `SingleLogoutService` violates the
/// URI or binding requirements of [`Endpoint::response_location`].
/// Returns [`SamlError::Invalid`] for an algorithm URI that is not absolute,
/// a zero key size, or a minimum above the maximum.
/// Returns [`SamlError::Invalid`] when the `entityID` is not an absolute URI
/// reference of at most 1024 characters, when a `<NameIDFormat>` or an
/// endpoint `Location` it writes is not an absolute URI reference, when two
/// `ArtifactResolutionService` endpoints share an index, when two
/// `AssertionConsumerService` endpoints specify the same index across any bindings, or
/// when there are more of them than `unsignedShort` indexes. Also returns [`SamlError::Invalid`] for an
/// incomplete organization, an invalid XML Schema language tag, a contact with
/// no detail, a non-`mailto:` email URI, a non-absolute organization or error
/// URI, or text XML cannot carry,
/// and for an entity attribute whose `Name`, `FriendlyName`, or nonempty
/// value has no non-whitespace character, whose `NameFormat` is not an absolute URI
/// reference, whose [`crate::AttributeNameFormat::Basic`] name is not an XML
/// name, whose [`crate::AttributeNameFormat::Uri`] name is not an absolute URI
/// reference, or whose text XML cannot carry. Also returns
/// [`SamlError::Invalid`] for a `subject-id:req` entity attribute with the
/// `unspecified` or no `NameFormat`, without exactly one value, or with a
/// value outside the four of [`crate::SubjectIdRequirement`], and for two
/// that require different identifiers.
/// Returns [`SamlError::Invalid`] for an empty certificate and
/// [`SamlError::Base64`] for malformed base64 in a certificate.
/// Returns [`SamlError::Invalid`] if an encryption algorithm or either URI in
/// an additional metadata location is not an absolute URI reference.
/// Returns [`SamlError::Invalid`] for invalid UI information.
pub fn generate_sp_metadata(cfg: &SpMetadataInput) -> Result<String, SamlError> {
    let mut w = MetadataWriter::new();
    write_sp_descriptor(&mut w, cfg, cfg.lifetime.or(Some(DEFAULT_LIFETIME)))?;
    Ok(w.finish())
}

fn write_sp_descriptor(
    w: &mut MetadataWriter,
    cfg: &SpMetadataInput,
    lifetime: Option<MetadataLifetime>,
) -> Result<(), SamlError> {
    if cfg.assertion_consumer_services.is_empty() && cfg.paos_acs.is_empty() {
        return Err(SamlError::MissingMetadata(
            "AssertionConsumerService".to_string(),
        ));
    }
    write_entity_descriptor(
        w,
        &cfg.entity_id,
        lifetime,
        Description {
            organization: cfg.organization.as_ref(),
            contacts: &cfg.contacts,
            locations: &cfg.additional_metadata_locations,
            error_url: cfg.error_url.as_deref(),
        },
        (&cfg.entity_attributes, &cfg.entity_algorithm_preferences),
        |w| write_sp_role(w, cfg),
    )
}

fn write_sp_role(w: &mut MetadataWriter, cfg: &SpMetadataInput) -> Result<(), SamlError> {
    let mut role_attributes = vec![
        ("AuthnRequestsSigned", bool_str(cfg.authn_requests_signed)),
        ("WantAssertionsSigned", bool_str(cfg.want_assertions_signed)),
        ("protocolSupportEnumeration", namespace::PROTOCOL),
    ];
    if let Some(error_url) = &cfg.error_url {
        role_attributes.push(("errorURL", error_url));
    }
    w.start("SPSSODescriptor", &role_attributes);
    if cfg.discovery_response.is_some()
        || cfg.request_initiator.is_some()
        || !cfg.role_algorithm_preferences.is_empty()
        || !cfg.ui_info.is_empty()
    {
        w.start("Extensions", &[]);
        cfg.role_algorithm_preferences.write(w)?;
        cfg.ui_info.write(w)?;
        if let Some(location) = &cfg.discovery_response {
            const DS: &str = "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";
            w.empty(
                "idpdisc:DiscoveryResponse",
                &[
                    ("xmlns:idpdisc", DS),
                    ("Binding", DS),
                    (
                        "Location",
                        endpoint_location("DiscoveryResponse", location)?,
                    ),
                    ("index", "1"),
                ],
            );
        }
        if let Some(location) = &cfg.request_initiator {
            const INIT: &str = "urn:oasis:names:tc:SAML:profiles:SSO:request-init";
            w.empty(
                "init:RequestInitiator",
                &[
                    ("xmlns:init", INIT),
                    ("Binding", INIT),
                    (
                        "Location",
                        endpoint_location("RequestInitiator", location.as_str())?,
                    ),
                ],
            );
        }
        w.end("Extensions");
    }
    write_key_descriptors(
        w,
        &cfg.signing_certs,
        &cfg.encrypt_certs,
        &cfg.encryption_keys,
    )?;
    cfg.role_description.write(w)?;
    write_artifact_resolution_service(w, &cfg.artifact_resolution_services)?;
    write_logout_services(w, &cfg.single_logout_services)?;
    write_management_services(w, &cfg.manage_name_id_services)?;
    write_name_id_formats(w, &cfg.name_id_formats)?;
    write_assertion_consumer_service(w, cfg)?;
    super::attribute_services::write_services(w, &cfg.attribute_consuming_services)?;
    w.end("SPSSODescriptor");
    Ok(())
}

/// Generate IdP metadata XML with role children in schema order.
///
/// Endpoints within each group appear in input order.
/// Supply actual X.509 certificates. The generator checks their base64 text.
/// With a crypto provider, [`crate::IdpConfigBuilder::build`] also loads X.509
/// certificates and checks that the private keys match.
///
/// # Errors
///
/// Returns [`SamlError::MissingMetadata`] when the config has no
/// `SingleSignOnService` endpoint.
/// Returns [`SamlError::Invalid`] for a mapping endpoint without HTTPS or with credentials or a fragment.
/// Returns [`SamlError::Invalid`] for a non-Redirect or relative
/// [`Endpoint::manage_name_id_response_location`], or if a `SingleLogoutService` violates the
/// URI or binding requirements of [`Endpoint::response_location`].
/// Returns [`SamlError::Invalid`] for an algorithm URI that is not absolute,
/// a zero key size, or a minimum above the maximum.
/// Returns [`SamlError::Invalid`] when the `entityID` is not an absolute URI
/// reference of at most 1024 characters, when a `<NameIDFormat>` or an
/// endpoint `Location` it writes is not an absolute URI reference, or when two
/// `ArtifactResolutionService` endpoints share an index. Also returns [`SamlError::Invalid`] for an
/// incomplete organization, an invalid XML Schema language tag, a contact with
/// no detail, a non-`mailto:` email URI, a non-absolute organization or error
/// URI, or text XML cannot carry,
/// and for an entity or advertised attribute with a non-text value or whose
/// `Name`, `FriendlyName`, or nonempty
/// value has no non-whitespace character, whose `NameFormat` is not an absolute URI
/// reference, whose [`crate::AttributeNameFormat::Basic`] name is not an XML
/// name, whose [`crate::AttributeNameFormat::Uri`] name is not an absolute URI
/// reference, or whose text XML cannot carry. Also returns
/// [`SamlError::Invalid`] for a `subject-id:req` entity attribute with the
/// `unspecified` or no `NameFormat`, without exactly one value, or with a
/// value outside the four of [`crate::SubjectIdRequirement`], and for two
/// that require different identifiers.
/// Returns [`SamlError::Invalid`] for a scope with invalid XML text or an empty
/// certificate. A literal scope with uppercase ASCII letters also returns this
/// error unless [`IdpMetadataInput::allow_uppercase_scopes`] is set.
/// Returns [`SamlError::Base64`] for malformed base64 in a certificate.
/// Returns [`SamlError::Invalid`] if an encryption algorithm or either URI in
/// an additional metadata location is not an absolute URI reference.
/// Returns [`SamlError::Invalid`] for invalid UI information or discovery hints.
pub fn generate_idp_metadata(cfg: &IdpMetadataInput) -> Result<String, SamlError> {
    let mut w = MetadataWriter::new();
    write_idp_descriptor(&mut w, cfg, cfg.lifetime.or(Some(DEFAULT_LIFETIME)))?;
    Ok(w.finish())
}

fn write_idp_descriptor(
    w: &mut MetadataWriter,
    cfg: &IdpMetadataInput,
    lifetime: Option<MetadataLifetime>,
) -> Result<(), SamlError> {
    if cfg.single_sign_on_services.is_empty() {
        return Err(SamlError::MissingMetadata(
            "SingleSignOnService".to_string(),
        ));
    }
    write_entity_descriptor(
        w,
        &cfg.entity_id,
        lifetime,
        Description {
            organization: cfg.organization.as_ref(),
            contacts: &cfg.contacts,
            locations: &cfg.additional_metadata_locations,
            error_url: cfg.error_url.as_deref(),
        },
        (&cfg.entity_attributes, &cfg.entity_algorithm_preferences),
        |w| write_idp_role(w, cfg),
    )
}

fn write_idp_role(w: &mut MetadataWriter, cfg: &IdpMetadataInput) -> Result<(), SamlError> {
    let mut role_attributes = vec![
        (
            "WantAuthnRequestsSigned",
            bool_str(cfg.want_authn_requests_signed),
        ),
        ("protocolSupportEnumeration", namespace::PROTOCOL),
    ];
    if let Some(error_url) = &cfg.error_url {
        role_attributes.push(("errorURL", error_url));
    }
    if !cfg.advertised_attributes.is_empty() {
        role_attributes.push(("xmlns:saml", namespace::ASSERTION));
    }
    w.start("IDPSSODescriptor", &role_attributes);
    if !cfg.scopes.is_empty()
        || !cfg.disco_hints.is_empty()
        || !cfg.role_algorithm_preferences.is_empty()
        || !cfg.ui_info.is_empty()
    {
        let shibmd = [("xmlns:shibmd", super::scope::NAMESPACE)];
        w.start(
            "Extensions",
            if cfg.scopes.is_empty() { &[] } else { &shibmd },
        );
        cfg.role_algorithm_preferences.write(w)?;
        cfg.ui_info.write(w)?;
        cfg.disco_hints.write(w)?;
        super::scope::write_scopes(w, &cfg.scopes, cfg.allow_uppercase_scopes)?;
        w.end("Extensions");
    }
    write_key_descriptors(
        w,
        &cfg.signing_certs,
        &cfg.encrypt_certs,
        &cfg.encryption_keys,
    )?;
    cfg.role_description.write(w)?;
    write_artifact_resolution_service(w, &cfg.artifact_resolution_services)?;
    write_logout_services(w, &cfg.single_logout_services)?;
    write_management_services(w, &cfg.manage_name_id_services)?;
    write_name_id_formats(w, &cfg.name_id_formats)?;
    for endpoint in &cfg.single_sign_on_services {
        write_endpoint(w, "SingleSignOnService", endpoint, None)?;
    }
    if let Some(location) = &cfg.name_id_mapping_service {
        w.empty(
            "NameIDMappingService",
            &[
                ("Binding", Binding::Soap.urn()),
                ("Location", mapping_location(location)?),
            ],
        );
    }
    if let Some(location) = &cfg.assertion_id_request_service {
        w.empty(
            "AssertionIDRequestService",
            &[
                ("Binding", super::endpoints::URI_BINDING),
                ("Location", super::endpoints::assertion_location(location)?),
            ],
        );
    }
    for attribute in &cfg.advertised_attributes {
        super::entity_attributes::validate_attribute(attribute)?;
        super::entity_attributes::write_attribute(w, "saml:Attribute", attribute, None)?;
    }
    w.end("IDPSSODescriptor");
    Ok(())
}

#[cfg(test)]
mod tests;
