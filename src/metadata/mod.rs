//! SAML metadata parsing and shared SP/IdP metadata accessors.

pub(crate) mod description;
mod description_read;
mod endpoints;
pub mod generate;
pub mod idp;
mod lifetime;
mod role;
pub mod sp;
mod validity;
mod write;

#[cfg(crypto)]
pub use crate::crypto::MetadataSignatureVerification;
pub use description::{ContactPerson, ContactType, LocalizedValue, Organization};
pub use generate::{
    generate_idp_metadata, generate_sp_metadata, try_generate_idp_metadata,
    ArtifactResolutionEndpoint, Endpoint, IdpMetadataConfig, SpMetadataConfig,
};
pub use idp::{ArtifactResolutionServiceEndpoint, IdpMetadata};
pub use lifetime::MetadataLifetime;
pub use sp::SpMetadata;
pub(crate) use validity::MetadataValidity;

use role::SsoDescriptorRole;

use std::collections::HashSet;
use std::ops::Range;

use crate::constants::{Binding, CertUse};
use crate::error::SamlError;
use crate::util::Value;
use crate::xml::{dom, extract_with_limits, ExtractorField, XmlLimits};

fn base_fields() -> Vec<ExtractorField> {
    vec![
        ExtractorField::new("entityID", &["EntityDescriptor"]).attrs(&["entityID"]),
        ExtractorField::new(
            "nameIDFormat",
            &["EntityDescriptor", "~SSODescriptor", "NameIDFormat"],
        ),
    ]
}

/// Normalise a "single object or array of objects" value into a node list.
pub(crate) fn as_object_list(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![value],
        _ => Vec::new(),
    }
}

/// The range of `xml` that metadata fields are extracted from, and the
/// `EntityDescriptor` it holds.
fn entity_descriptor_xml<'n>(
    xml: &str,
    roots: &'n [dom::Node],
) -> Result<(Range<usize>, Option<&'n dom::Node>), SamlError> {
    let [root] = roots else {
        return Ok((0..xml.len(), None));
    };
    if root.local_name != "EntitiesDescriptor" {
        return Ok((
            0..xml.len(),
            Some(root).filter(|root| root.local_name == "EntityDescriptor"),
        ));
    }
    let mut entities = Vec::new();
    collect_entity_descriptors(root, &mut entities);
    match entities.as_slice() {
        [entity] => Ok((entity.start..entity.end, Some(*entity))),
        [] => Err(SamlError::MissingMetadata("EntityDescriptor".into())),
        _ => Err(SamlError::Xml(
            "ERR_MULTIPLE_METADATA_ENTITYDESCRIPTOR".into(),
        )),
    }
}

fn role_xml(
    xml: &str,
    extraction: Range<usize>,
    entity: Option<&dom::Node>,
    descriptors: &[&dom::Node],
) -> String {
    let mut role_xml = String::with_capacity(extraction.len());
    let mut copied = extraction.start;
    let children = entity
        .map(|entity| entity.children.as_slice())
        .unwrap_or_default();
    for unread in children.iter().filter(|child| {
        role::is_sso_descriptor(child)
            && !descriptors
                .iter()
                .any(|descriptor| std::ptr::eq(*descriptor, *child))
    }) {
        role_xml.push_str(&xml[copied..unread.start]);
        copied = unread.end;
    }
    role_xml.push_str(&xml[copied..extraction.end]);
    role_xml
}

fn collect_entity_descriptors<'a>(node: &'a dom::Node, found: &mut Vec<&'a dom::Node>) {
    if node.local_name == "EntityDescriptor" {
        found.push(node);
    }
    for child in &node.children {
        collect_entity_descriptors(child, found);
    }
}

/// The certificates of one `ds:X509Data` whose keys verify signatures and
/// receive encrypted content: the one whose key the `X509Data` gives
/// (XML Signature §4.4.4).
#[cfg(crypto)]
fn x509_data_keys<'a>(certificates: &[&'a str]) -> Result<Vec<&'a str>, SamlError> {
    Ok(vec![crate::crypto::keys::x509_data_key_certificate(
        certificates,
    )?])
}

/// Without a crypto provider no certificate is loaded and no key is used.
#[cfg(not(crypto))]
fn x509_data_keys<'a>(certificates: &[&'a str]) -> Result<Vec<&'a str>, SamlError> {
    Ok(certificates.to_vec())
}

/// X.509 certificates published by the `KeyDescriptor`s of the parsed SSO
/// role descriptors, in document order.
///
/// A `KeyDescriptor` without `use` serves both signing and encryption.
#[derive(Debug, Clone, Default)]
struct KeyCertificates {
    signing: Vec<String>,
    encryption: Vec<String>,
    signing_keys: Vec<String>,
    encryption_keys: Vec<String>,
}

impl KeyCertificates {
    fn from_descriptors(descriptors: &[&dom::Node]) -> Result<Self, SamlError> {
        let mut certificates = Self::default();
        let key_descriptors = descriptors
            .iter()
            .flat_map(|descriptor| &descriptor.children)
            .filter(|child| child.local_name == "KeyDescriptor");
        for key_descriptor in key_descriptors {
            let (signs, encrypts) = match key_descriptor.attr("use") {
                None => (true, true),
                Some(use_) if use_ == CertUse::Signing.as_str() => (true, false),
                Some(use_) if use_ == CertUse::Encryption.as_str() => (false, true),
                Some(_) => continue,
            };
            let x509_data = key_descriptor
                .children_named("KeyInfo")
                .flat_map(|key_info| key_info.children_named("X509Data"));
            for x509_data in x509_data {
                let x509_certificates: Vec<&str> = x509_data
                    .children_named("X509Certificate")
                    .map(|certificate| certificate.text.as_str())
                    .collect();
                if x509_certificates.is_empty() {
                    continue;
                }
                let keys = x509_data_keys(&x509_certificates)?;
                let owned = |certificates: &[&str]| -> Vec<String> {
                    certificates.iter().map(ToString::to_string).collect()
                };
                if signs {
                    certificates.signing.extend(owned(&x509_certificates));
                    certificates.signing_keys.extend(owned(&keys));
                }
                if encrypts {
                    certificates.encryption.extend(owned(&x509_certificates));
                    certificates.encryption_keys.extend(owned(&keys));
                }
            }
        }
        Ok(certificates)
    }

    fn for_use(&self, use_: CertUse) -> &[String] {
        match use_ {
            CertUse::Signing => &self.signing,
            CertUse::Encryption => &self.encryption,
        }
    }

    fn keys_for_use(&self, use_: CertUse) -> &[String] {
        match use_ {
            CertUse::Signing => &self.signing_keys,
            CertUse::Encryption => &self.encryption_keys,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum EndpointDirection {
    Request,
    Response,
}

/// Non-empty locations for the binding and message direction, in document
/// order, including repeats.
fn published_locations(
    value: Option<&Value>,
    binding: Binding,
    direction: EndpointDirection,
) -> impl Iterator<Item = &str> {
    value
        .into_iter()
        .flat_map(as_object_list)
        .filter(move |obj| obj.get_str("binding") == Some(binding.urn()))
        .filter_map(move |obj| match direction {
            EndpointDirection::Request => non_empty_location(obj.get_str("location")),
            EndpointDirection::Response => non_empty_location(obj.get_str("responseLocation"))
                .or_else(|| non_empty_location(obj.get_str("location"))),
        })
}

/// Published locations for the binding and message direction, in document order.
pub(crate) fn published_locations_for_binding(
    value: Option<&Value>,
    binding: Binding,
    direction: EndpointDirection,
) -> Vec<String> {
    let mut seen = HashSet::new();
    published_locations(value, binding, direction)
        .filter(|location| seen.insert(*location))
        .map(str::to_string)
        .collect()
}

/// First published location for the binding and message direction.
pub(crate) fn first_published_location(
    value: Option<&Value>,
    binding: Binding,
    direction: EndpointDirection,
) -> Option<String> {
    published_locations(value, binding, direction)
        .next()
        .map(str::to_string)
}

fn non_empty_location(value: Option<&str>) -> Option<&str> {
    value.filter(|location| !location.is_empty())
}

/// Parsed entity metadata (the base shared by SP and IdP).
#[derive(Debug, Clone)]
pub struct Metadata {
    xml: String,
    pub(crate) meta: Value,
    key_certificates: KeyCertificates,
    valid_until_bounds: Vec<String>,
    description: description_read::EntityDescription,
}

impl Metadata {
    /// Parse `xml`, adding the role-specific `extra` extractor fields.
    ///
    /// Rejects documents carrying more than one `<EntityDescriptor>`. A root
    /// `<EntitiesDescriptor>` is accepted when it contains exactly one entity.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when XML parsing, parser resource limits,
    /// extraction, or the single-`EntityDescriptor` check fails.
    pub fn parse(xml: &str, extra: Vec<ExtractorField>) -> Result<Self, SamlError> {
        Self::parse_with_limits(xml, extra, XmlLimits::default())
    }

    /// Parse `xml` with explicit XML parser resource limits.
    ///
    /// `KeyDescriptor` certificates and `SingleLogoutService` endpoints are
    /// read from every SSO role descriptor of the entity. [`SpMetadata`] and
    /// [`IdpMetadata`] read only their own role's SAML 2.0 descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when XML parsing, parser resource limits,
    /// extraction, or the single-`EntityDescriptor` check fails.
    pub fn parse_with_limits(
        xml: &str,
        extra: Vec<ExtractorField>,
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        Self::parse_role_with_limits(xml, SsoDescriptorRole::Any, extra, limits)
    }

    fn parse_role_with_limits(
        xml: &str,
        role: SsoDescriptorRole,
        extra: Vec<ExtractorField>,
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        let roots = dom::parse_roots_with_limits(xml, limits)?;
        if roots
            .iter()
            .filter(|n| n.local_name == "EntityDescriptor")
            .count()
            > 1
        {
            return Err(SamlError::Xml(
                "ERR_MULTIPLE_METADATA_ENTITYDESCRIPTOR".into(),
            ));
        }

        let (extraction, entity) = entity_descriptor_xml(xml, &roots)?;
        let descriptors = role.descriptors(xml, entity, limits)?;

        let mut fields = base_fields();
        fields.extend(role.fields());
        fields.extend(extra);
        let mut meta = extract_with_limits(
            &role_xml(xml, extraction, entity, &descriptors),
            &fields,
            limits,
        )?;
        endpoints::read_endpoints(
            &mut meta,
            "singleLogoutService",
            &["Binding", "Location", "ResponseLocation"],
        )?;

        Ok(Self {
            xml: xml.to_string(),
            meta,
            key_certificates: KeyCertificates::from_descriptors(&descriptors)?,
            valid_until_bounds: validity::valid_until_bounds(&roots, &descriptors),
            description: description_read::EntityDescription::read(xml, entity, limits)?,
        })
    }

    pub(crate) fn validity(&self) -> Result<MetadataValidity, SamlError> {
        MetadataValidity::from_bounds(&self.valid_until_bounds)
    }

    /// The original metadata XML.
    pub fn get_metadata(&self) -> &str {
        &self.xml
    }

    /// `entityID`.
    pub fn get_entity_id(&self) -> Option<&str> {
        self.meta.get_str("entityID")
    }

    /// Read the entity-level organization without changing the imported XML.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for multiple organizations or a localized
    /// value without `xml:lang`. Import itself does not reject these descriptions.
    pub fn organization(&self) -> Result<Option<Organization>, SamlError> {
        self.description.organization()
    }

    /// Read entity-level contacts in document order without changing the XML.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing or unknown `contactType`.
    /// Import itself does not reject these descriptions.
    pub fn contacts(&self) -> Result<Vec<ContactPerson>, SamlError> {
        self.description.contacts()
    }

    /// `<NameIDFormat>` values of the SSO role descriptors read, in document
    /// order.
    pub fn get_name_id_format(&self) -> Vec<String> {
        match self.meta.get("nameIDFormat") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(Value::Str(s)) => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    /// All X.509 certificates declared for `use` (raw, as written in metadata),
    /// in document order.
    ///
    /// A `KeyDescriptor` without a `use` attribute declares its certificates
    /// for both signing and encryption.
    ///
    /// The list includes the issuer certificates of a chain. The crate
    /// verifies signatures and encrypts with one key from each `ds:X509Data`:
    /// the key of its sole certificate, or of the certificate in which the
    /// chain of its certificates ends. `raw::flow`, `crypto::verify_signature`,
    /// and `crypto::encrypt_assertion` trust or encrypt for every certificate
    /// they are given, so pass them only that end-entity certificate of each
    /// `ds:X509Data`.
    pub fn x509_certificates(&self, use_: CertUse) -> Vec<String> {
        self.key_certificates.for_use(use_).to_vec()
    }

    /// First X.509 certificate declared for `use`.
    ///
    /// When the first `ds:X509Data` holds a chain, this may be an issuer
    /// certificate. The crate encrypts for the key that the `ds:X509Data`
    /// gives, as [`Self::x509_certificates`] describes.
    pub fn get_x509_certificate(&self, use_: CertUse) -> Option<String> {
        self.key_certificates.for_use(use_).first().cloned()
    }

    /// One certificate from each `ds:X509Data` declared for signing: the one
    /// whose key verifies the signatures of this entity.
    pub(crate) fn signing_key_certificates(&self) -> &[String] {
        self.key_certificates.keys_for_use(CertUse::Signing)
    }

    /// The certificate of the first key declared for encryption.
    pub(crate) fn encryption_key_certificate(&self) -> Option<&str> {
        self.key_certificates
            .keys_for_use(CertUse::Encryption)
            .first()
            .map(String::as_str)
    }

    /// First non-empty `SingleLogoutService` `Location` for `binding`.
    ///
    /// Logout requests are sent to this URL. Logout responses use
    /// [`Self::get_single_logout_response_service`].
    pub fn get_single_logout_service(&self, binding: Binding) -> Option<String> {
        self.single_logout_service_location(binding, EndpointDirection::Request)
    }

    /// `SingleLogoutService` URL where logout responses are sent for `binding`.
    ///
    /// Each endpoint for `binding` offers its non-empty `ResponseLocation`, or
    /// else its non-empty `Location`. This is the first such URL.
    pub fn get_single_logout_response_service(&self, binding: Binding) -> Option<String> {
        self.single_logout_service_location(binding, EndpointDirection::Response)
    }

    /// First location published on `SingleLogoutService` for `binding` and
    /// message direction.
    pub(crate) fn single_logout_service_location(
        &self,
        binding: Binding,
        direction: EndpointDirection,
    ) -> Option<String> {
        first_published_location(self.meta.get("singleLogoutService"), binding, direction)
    }

    /// Every location published on `SingleLogoutService` for `binding` and
    /// message direction, in document order.
    pub(crate) fn single_logout_service_locations(
        &self,
        binding: Binding,
        direction: EndpointDirection,
    ) -> Vec<String> {
        published_locations_for_binding(self.meta.get("singleLogoutService"), binding, direction)
    }

    /// Every location published on a `ManageNameIDService` of this role for
    /// `binding` and message direction, in document order.
    pub(crate) fn manage_name_id_service_locations(
        &self,
        binding: Binding,
        direction: EndpointDirection,
    ) -> Vec<String> {
        published_locations_for_binding(self.meta.get("manageNameIDService"), binding, direction)
    }

    /// Write the metadata XML to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if the filesystem write fails.
    pub fn export_metadata(&self, path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
        std::fs::write(path, &self.xml)
    }

    /// Bindings for which a `SingleLogoutService` endpoint declares a
    /// non-empty `Location`.
    pub fn get_support_bindings(&self) -> Vec<Binding> {
        [
            Binding::Redirect,
            Binding::Post,
            Binding::SimpleSign,
            Binding::Soap,
        ]
        .into_iter()
        .filter(|b| self.get_single_logout_service(*b).is_some())
        .collect()
    }

    /// Verify this metadata document's enveloped signature against trusted
    /// certificate(s) (federation trust anchor). Requires a crypto provider.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when XML parsing, certificate loading,
    /// cryptographic verification, or signed `<EntityDescriptor>` coverage
    /// checks fail.
    #[cfg(crypto)]
    pub fn verify_signature(&self, trusted_certificates: &[String]) -> Result<bool, SamlError> {
        self.verify_signature_with_limits(trusted_certificates, XmlLimits::default())
    }

    /// Verify this metadata document's signature with explicit XML parser limits.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when XML parsing, certificate loading,
    /// cryptographic verification, or signed `<EntityDescriptor>` coverage
    /// checks fail.
    #[cfg(crypto)]
    pub fn verify_signature_with_limits(
        &self,
        trusted_certificates: &[String],
        limits: XmlLimits,
    ) -> Result<bool, SamlError> {
        crate::crypto::verify_metadata_signature_with_limits(
            &self.xml,
            trusted_certificates,
            limits,
        )
    }

    /// Verify this metadata document's signature and preserve signed
    /// `<EntityDescriptor>` coverage evidence using default XML parser limits.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when XML parsing, certificate loading,
    /// cryptographic verification, transform policy, or signed
    /// `<EntityDescriptor>` coverage checks fail.
    #[cfg(crypto)]
    pub fn verify_signature_detailed(
        &self,
        trusted_certificates: &[String],
    ) -> Result<crate::crypto::MetadataSignatureVerification, SamlError> {
        crate::crypto::verify_metadata_signature_detailed(&self.xml, trusted_certificates)
    }

    /// Verify this metadata document's signature and preserve signed
    /// `<EntityDescriptor>` coverage evidence.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when XML parsing, certificate loading,
    /// cryptographic verification, transform policy, or signed
    /// `<EntityDescriptor>` coverage checks fail.
    #[cfg(crypto)]
    pub fn verify_signature_detailed_with_limits(
        &self,
        trusted_certificates: &[String],
        limits: XmlLimits,
    ) -> Result<MetadataSignatureVerification, SamlError> {
        crate::crypto::verify_metadata_signature_detailed_with_limits(
            &self.xml,
            trusted_certificates,
            limits,
        )
    }
}

#[cfg(test)]
mod tests;
