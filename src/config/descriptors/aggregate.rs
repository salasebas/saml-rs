use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::constants::namespace;
use crate::metadata::{RootValidUntil, SsoDescriptorRole};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::protocol_element::{parse_saml_with_limits, SamlElement};
use crate::CertificatePem;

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
/// use saml_rs::{CertificatePem, EntityId, MetadataAggregate, XmlLimits};
///
/// # fn run(xml: &str, federation_certificate: CertificatePem) -> Result<(), saml_rs::SamlError> {
/// let mut limits = XmlLimits::default();
/// limits.max_bytes = 64 * 1024 * 1024;
/// limits.max_elements = 500_000;
/// let aggregate = MetadataAggregate::from_signed_metadata(xml, &[federation_certificate], limits)?;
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
    Direct(usize),
    Nested(Box<[usize]>),
    Duplicate,
    Excluded,
}

impl MetadataAggregate {
    /// Verify a federation's signed root and index its members under the supplied XML limits.
    ///
    /// Pin only certificates obtained independently of the XML and authorized
    /// to sign the whole federation. The same pins apply to signed members.
    /// Check [`Self::excluded_entity_ids`] for members whose signatures failed.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::from_xml`] with [`MetadataTrustPolicy::RequireSignature`].
    pub fn from_signed_metadata(
        xml: &str,
        trusted_certificates: &[CertificatePem],
        limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        Self::from_xml(
            xml,
            MetadataTrustPolicy::RequireSignature {
                trusted_certificates,
            },
            limits,
        )
    }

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
    /// A `validUntil` below the root does not satisfy the requirement.
    /// Call this immediately after import with the time you accept the aggregate.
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

    /// Iterate over SAML 2.0 IdPs in document order, once per entity ID.
    ///
    /// Each item uses [the named lookup](Self::idp_descriptor), including
    /// its trust policy and validity bounds. Check the time before displaying
    /// a peer. A local filter leaves named lookups unchanged.
    ///
    /// The iterator skips [excluded members](Self::excluded_entity_ids).
    /// It yields an error for a missing or blank ID, a duplicate ID (even
    /// across roles), or a failed descriptor import. Iteration can continue
    /// after an error.
    ///
    /// ```
    /// # use saml_rs::{MetadataAggregate, SamlError};
    /// # fn list(aggregate: &MetadataAggregate, now: std::time::SystemTime) -> Result<(), SamlError> {
    /// for idp in aggregate.idp_descriptors() {
    ///     let idp = idp?;
    ///     if idp.effective_valid_until()?.is_some_and(|end| now >= end) {
    ///         continue;
    ///     }
    ///     if idp.registration_authority()? == Some("https://federation.example.org") {
    ///         println!("{}", idp.entity_id().as_str());
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn idp_descriptors(&self) -> impl Iterator<Item = Result<IdpDescriptor, SamlError>> + '_ {
        let mut duplicates = HashSet::new();
        Members::new(&self.root).filter_map(move |member| {
            if !SsoDescriptorRole::IdentityProvider.matches_any(member) {
                return None;
            }
            let Some(raw) = member.attr("entityID") else {
                return Some(Err(SamlError::MissingMetadata("entityID".into())));
            };
            let id = collapse_whitespace(raw);
            match self.entities.get_key_value(&id) {
                Some((_, EntityMatch::Excluded)) => return None,
                Some((key, EntityMatch::Duplicate)) if !duplicates.insert(key) => return None,
                _ => {}
            }
            Some(EntityId::try_new(id).and_then(|id| self.idp_descriptor(&id)))
        })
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
            Some(EntityMatch::Direct(index)) => std::slice::from_ref(index),
            Some(EntityMatch::Nested(indices)) => indices.as_ref(),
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
    let mut members = Members::new(root);
    while let Some(member) = members.next() {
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
                        match members.path.as_slice() {
                            [index] => EntityMatch::Direct(*index),
                            path => EntityMatch::Nested(path.into()),
                        }
                    }
                });
        }
    }
    (entities, excluded)
}

struct Members<'a> {
    groups: Vec<std::iter::Enumerate<std::slice::Iter<'a, SamlElement>>>,
    path: Vec<usize>,
}

impl<'a> Members<'a> {
    fn new(root: &'a SamlElement) -> Self {
        Self {
            groups: vec![root.children.iter().enumerate()],
            path: Vec::new(),
        }
    }
}

impl<'a> Iterator for Members<'a> {
    type Item = &'a SamlElement;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(children) = self.groups.last_mut() {
            let Some((index, member)) = children.next() else {
                self.groups.pop();
                continue;
            };
            if *member.namespace != *namespace::METADATA {
                continue;
            }
            self.path.truncate(self.groups.len() - 1);
            self.path.push(index);
            match member.local_name.as_str() {
                "EntitiesDescriptor" => self.groups.push(member.children.iter().enumerate()),
                "EntityDescriptor" => return Some(member),
                _ => {}
            }
        }
        None
    }
}

#[cfg(all(test, crypto, not(feature = "crypto-fips")))]
mod benchmarks {
    use super::*;
    use crate::tests::benchmarks::measure;
    use std::hint::black_box;

    impl MetadataAggregate {
        pub(crate) fn measure_index(&self, case: &str, count: usize) -> Result<(), SamlError> {
            assert_eq!(self.entities.len(), count);
            measure(&format!("{case}/index"), || {
                Ok(index_members(black_box(&self.root), &[]))
            })
        }
    }
}
