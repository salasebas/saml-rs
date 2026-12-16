use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::constants::namespace;
use crate::metadata::RootValidUntil;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::{parse_saml_with_limits, SamlElement};

use super::{
    ensure_metadata_trust, AppliedMetadataTrust, EntityId, IdpDescriptor, IdpMetadata,
    ImportedMetadata, MetadataTrustPolicy, SamlError, SpDescriptor, SpMetadata, XmlLimits,
};

/// Federation metadata loaded once for repeated peer lookups by entity ID.
///
/// Lookups use the trust policy applied at import. A descriptor carries the
/// earliest `validUntil` on its SAML 2.0 roles, entity, and enclosing groups.
/// Each descriptor shares the original aggregate XML and, when verified,
/// the signed root XML with the aggregate.
///
/// ```no_run
/// use saml_rs::{CertificatePem, EntityId, MetadataAggregate, MetadataTrustPolicy, XmlLimits};
///
/// # fn run(xml: &str, federation_certificate: CertificatePem) -> Result<(), saml_rs::SamlError> {
/// let mut limits = XmlLimits::default();
/// limits.max_bytes = 64 * 1024 * 1024;
/// limits.max_elements = 500_000;
/// let aggregate = MetadataAggregate::from_xml(
///     xml,
///     MetadataTrustPolicy::RequireSignature {
///         trusted_certificates: &[federation_certificate],
///     },
///     limits,
/// )?;
/// let idp = aggregate.idp_descriptor(&EntityId::try_new("https://idp.example.com/metadata")?)?;
/// let sp = aggregate.sp_descriptor(&EntityId::try_new("https://sp.example.com/metadata")?)?;
/// # let _ = (idp, sp);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct MetadataAggregate {
    xml: Arc<str>,
    root: SamlElement,
    entities: HashMap<String, EntityMatch>,
    excluded: Vec<String>,
    trust: AppliedMetadataTrust,
    limits: XmlLimits,
}

#[derive(Debug)]
enum EntityMatch {
    Unique(Vec<usize>),
    Duplicate,
    Excluded,
}

impl MetadataAggregate {
    /// Load an `md:EntitiesDescriptor` and index its members with explicit XML limits.
    ///
    /// Signature-requiring policies verify the aggregate root against caller-pinned
    /// certificates once. They also check each signed member against the same
    /// pins. Pin only keys authorized to sign the entire federation. Members
    /// without a signature inherit root coverage. A failed member signature
    /// excludes that member from both lookups. Check [`Self::excluded_entity_ids`]
    /// if you need a complete aggregate. The signed XML retains all members.
    ///
    /// Select [`MetadataTrustPolicy::Unverified`] to accept an
    /// externally authenticated document without checking its signature.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] for malformed XML, an exceeded resource limit, a
    /// root other than `md:EntitiesDescriptor`, or an unsatisfied trust policy.
    /// A signed member without an `entityID`, an invalid signature structure
    /// or placement, or more than
    /// 16 signatures including the root fails the entire verified import.
    pub fn from_xml(
        xml: &str,
        trust: MetadataTrustPolicy<'_>,
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        let root = parse_saml_with_limits(xml, limits)?;
        if !root.is(namespace::METADATA, "EntitiesDescriptor") {
            return Err(SamlError::MissingMetadata("EntitiesDescriptor".into()));
        }
        let (trust, failed) = ensure_metadata_trust(xml, trust, limits, Some(&root))?;
        let (entities, excluded) = index_members(&root, &failed);
        Ok(Self {
            xml: Arc::from(xml),
            root,
            entities,
            excluded,
            trust,
            limits,
        })
    }

    /// Entity IDs omitted from lookups because their signatures did not verify.
    ///
    /// IDs appear in document order, with XML Schema whitespace collapsed.
    /// An unverified import performs no filtering and returns an empty slice.
    #[must_use]
    pub fn excluded_entity_ids(&self) -> &[String] {
        &self.excluded
    }

    /// The outermost `EntitiesDescriptor` element’s `validUntil`, or `None` if absent.
    /// A selected descriptor can expire earlier.
    ///
    /// # Errors
    /// Returns [`SamlError::TimeWindowInvalid`] for a malformed date or one
    /// the platform cannot represent exactly.
    pub fn root_valid_until(&self) -> Result<Option<SystemTime>, SamlError> {
        RootValidUntil::parse(self.root.attr("validUntil"))?.deadline()
    }

    /// Refuse the aggregate unless its root `EntitiesDescriptor` carries a
    /// `validUntil` at most `max_validity` after `now`.
    ///
    /// A `validUntil` below the root does not satisfy the requirement. Call this right after [`Self::from_xml`], with the
    /// time that the import is accepted at.
    ///
    /// The check does not refuse a root `validUntil` that has already been
    /// reached; typed flows refuse descriptors looked up here from that
    /// instant.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MetadataRootValidUntilRefused`] when the root has no
    /// `validUntil` or it lies more than `max_validity` after `now`.
    /// Returns [`SamlError::TimeWindowInvalid`] when the root `validUntil` is
    /// not an `xs:dateTime` with a timezone, and [`SamlError::Invalid`] when
    /// `now` is outside the supported SAML time range.
    pub fn require_root_valid_until(
        self,
        now: SystemTime,
        max_validity: Duration,
    ) -> Result<Self, SamlError> {
        RootValidUntil::parse(self.root.attr("validUntil"))?.ensure_within(now, max_validity)?;
        Ok(self)
    }

    /// Import the named entity's SAML 2.0 identity provider roles.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MetadataEntityNotFound`] or [`SamlError::DuplicateMetadataEntity`]
    /// if the entity ID has zero or several matches after XML Schema whitespace
    /// collapse. Returns an error if the selected entity lacks a SAML 2.0 IdP
    /// role or its metadata is invalid. With a crypto provider, each lookup
    /// applies the [certificate chain limit](crate::ResourceLimit::X509ChainCertificates)
    /// to the selected roles.
    pub fn idp_descriptor(&self, entity_id: &EntityId) -> Result<IdpDescriptor, SamlError> {
        let path = self.entity_path(entity_id)?;
        let metadata = IdpMetadata::from_aggregate_entity(&self.xml, &path, self.limits)?;
        let imported = ImportedMetadata::new(
            entity_id.clone(),
            metadata.as_metadata(),
            self.trust.clone(),
        )?;
        Ok(IdpDescriptor::from_import(metadata, imported))
    }

    /// Import the named entity's SAML 2.0 service provider roles.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::MetadataEntityNotFound`] or [`SamlError::DuplicateMetadataEntity`]
    /// if the entity ID has zero or several matches after XML Schema whitespace
    /// collapse. Returns an error if the selected entity lacks a SAML 2.0 SP
    /// role or its metadata is invalid. With a crypto provider, each lookup
    /// applies the [certificate chain limit](crate::ResourceLimit::X509ChainCertificates)
    /// to the selected roles.
    pub fn sp_descriptor(&self, entity_id: &EntityId) -> Result<SpDescriptor, SamlError> {
        let path = self.entity_path(entity_id)?;
        let metadata = SpMetadata::from_aggregate_entity(&self.xml, &path, self.limits)?;
        let imported = ImportedMetadata::new(
            entity_id.clone(),
            metadata.as_metadata(),
            self.trust.clone(),
        )?;
        Ok(SpDescriptor::from_import(metadata, imported))
    }

    fn entity_path(&self, entity_id: &EntityId) -> Result<Vec<&SamlElement>, SamlError> {
        let indices = match self.entities.get(entity_id.as_str()) {
            Some(EntityMatch::Unique(indices)) => indices,
            Some(EntityMatch::Duplicate) => {
                return Err(SamlError::DuplicateMetadataEntity {
                    entity_id: entity_id.clone(),
                });
            }
            Some(EntityMatch::Excluded) | None => {
                return Err(SamlError::MetadataEntityNotFound {
                    entity_id: entity_id.clone(),
                });
            }
        };
        let mut node = &self.root;
        let mut path = Vec::with_capacity(indices.len() + 1);
        path.push(node);
        for &index in indices {
            node = &node.children[index];
            path.push(node);
        }
        Ok(path)
    }
}

fn index_members(
    root: &SamlElement,
    failed: &[usize],
) -> (HashMap<String, EntityMatch>, Vec<String>) {
    let mut excluded = Vec::new();
    let mut entities = HashMap::new();
    let mut path = Vec::new();
    let mut groups = vec![root.children.iter().enumerate()];
    while let Some(members) = groups.last_mut() {
        let Some((index, member)) = members.next() else {
            groups.pop();
            path.pop();
            continue;
        };
        if *member.namespace != *namespace::METADATA {
            continue;
        }
        match member.local_name.as_str() {
            "EntitiesDescriptor" => {
                path.push(index);
                groups.push(member.children.iter().enumerate());
            }
            "EntityDescriptor" => {
                if let Some(entity_id) = member.attr("entityID") {
                    let id = collapse_whitespace(entity_id);
                    let failed_signature = failed.binary_search(&member.start).is_ok();
                    if failed_signature {
                        excluded.push(id.clone());
                    }
                    entities
                        .entry(id)
                        .and_modify(|entry| *entry = EntityMatch::Duplicate)
                        .or_insert_with(|| {
                            if failed_signature {
                                EntityMatch::Excluded
                            } else {
                                EntityMatch::Unique([path.as_slice(), &[index]].concat())
                            }
                        });
                }
            }
            _ => {}
        }
    }
    (entities, excluded)
}
