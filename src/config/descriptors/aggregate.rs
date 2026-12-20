use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use compact_str::CompactString;

use crate::config::MetadataSignatureScope;
use crate::constants::namespace;
use crate::metadata::members::{self, GroupExtensions};
use crate::metadata::{MetadataSource, ParsedMetadata, RootValidUntil, SsoDescriptorRole};
use crate::xml::any_uri::{collapse_whitespace, collapse_whitespace_cow};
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
    index: MemberIndex,
    trust: AppliedMetadataTrust,
}

#[derive(Debug)]
struct MemberIndex {
    entities: HashMap<CompactString, EntityMatch>,
    excluded: Vec<String>,
    extensions: GroupExtensions,
}

#[derive(Debug)]
enum EntityMatch {
    Unique(usize),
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
        let (trust, failed) =
            ensure_metadata_trust(xml, &root, trust, MetadataSignatureScope::RootAndMembers)?;
        let index = index_members(&root, &failed);
        Ok(Self {
            xml: Arc::from(xml),
            root,
            index,
            trust,
        })
    }

    /// Entity IDs omitted from lookups because their signatures did not verify.
    ///
    /// IDs appear in document order, with XML Schema whitespace collapsed.
    /// An unverified import performs no filtering and returns an empty slice.
    #[must_use]
    pub fn excluded_entity_ids(&self) -> &[String] {
        &self.index.excluded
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
    /// its trust policy and validity bounds. This includes expired IdPs.
    /// For a chooser, use [`Self::unexpired_idp_descriptors`].
    ///
    /// The iterator skips [excluded members](Self::excluded_entity_ids).
    /// It yields an error for a missing or blank ID, a duplicate ID (even
    /// across roles), or a failed descriptor import. Iteration can continue
    /// after an error.
    pub fn idp_descriptors(&self) -> impl Iterator<Item = Result<IdpDescriptor, SamlError>> + '_ {
        let mut duplicates = HashSet::new();
        members::entities(&self.root).filter_map(move |member| {
            if !SsoDescriptorRole::IdentityProvider.matches_any(member) {
                return None;
            }
            let Some(raw) = member.attr("entityID") else {
                return Some(Err(SamlError::MissingMetadata("entityID".into())));
            };
            let id = collapse_whitespace(raw);
            match self.index.entities.get_key_value(id.as_str()) {
                Some((_, EntityMatch::Excluded)) => return None,
                Some((key, EntityMatch::Duplicate)) if !duplicates.insert(key) => return None,
                _ => {}
            }
            Some(EntityId::try_new(id).and_then(|id| self.idp_descriptor(&id)))
        })
    }

    /// List IdPs whose metadata has not expired at `now`.
    ///
    /// This lazily filters [`Self::idp_descriptors`] in document order. It skips an
    /// IdP once `now` reaches its [effective deadline](IdpDescriptor::effective_valid_until).
    /// It keeps IdPs without a deadline. To require a deadline on the aggregate
    /// itself, call [`Self::require_root_valid_until`] at import.
    ///
    /// Import and deadline errors remain in the iterator. You can continue
    /// after each error. Apply your own policy before displaying an IdP.
    ///
    /// ```
    /// # use saml_rs::{MetadataAggregate, SamlError};
    /// # fn list(aggregate: &MetadataAggregate, now: std::time::SystemTime) -> Result<(), SamlError> {
    /// for idp in aggregate.unexpired_idp_descriptors(now) {
    ///     let idp = idp?;
    ///     if idp.registration_authority()? == Some("https://federation.example.org") {
    ///         println!("{}", idp.entity_id().as_str());
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn unexpired_idp_descriptors(
        &self,
        now: SystemTime,
    ) -> impl Iterator<Item = Result<IdpDescriptor, SamlError>> + '_ {
        self.idp_descriptors().filter_map(move |item| {
            item.and_then(|idp| {
                let deadline = idp.effective_valid_until()?;
                Ok(deadline.is_none_or(|end| now < end).then_some(idp))
            })
            .transpose()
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
        let parsed = self.select(entity_id, SsoDescriptorRole::IdentityProvider)?;
        let metadata = IdpMetadata::from_parsed(parsed)?;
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
        let parsed = self.select(entity_id, SsoDescriptorRole::ServiceProvider)?;
        let metadata = SpMetadata::from_parsed(parsed)?;
        let imported = ImportedMetadata::new(
            entity_id.clone(),
            metadata.as_metadata(),
            self.trust.clone(),
        )?;
        Ok(SpDescriptor::from_import(metadata, imported))
    }

    fn select(
        &self,
        entity_id: &EntityId,
        role: SsoDescriptorRole,
    ) -> Result<ParsedMetadata<'_>, SamlError> {
        let start = match self.index.entities.get(entity_id.as_str()) {
            Some(EntityMatch::Unique(start)) => *start,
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
        ParsedMetadata::from_path(
            MetadataSource::Aggregate(&self.xml),
            &members::path(&self.root, start)?,
            role,
            &self.index.extensions,
        )
    }
}

fn index_members(root: &SamlElement, failed: &[usize]) -> MemberIndex {
    let mut excluded = Vec::new();
    let count = members::entities(root)
        .filter(|member| member.attr("entityID").is_some())
        .count();
    let mut entities = HashMap::with_capacity(count);
    let mut extensions = GroupExtensions::default();
    for member in extensions.index_while_iterating(root) {
        if let Some(entity_id) = member.attr("entityID") {
            let id = CompactString::from(collapse_whitespace_cow(entity_id));
            let entry = if failed.binary_search(&member.start).is_ok() {
                excluded.push(id.to_string());
                EntityMatch::Excluded
            } else {
                EntityMatch::Unique(member.start)
            };
            entities
                .entry(id)
                .and_modify(|previous| *previous = EntityMatch::Duplicate)
                .or_insert(entry);
        }
    }
    MemberIndex {
        entities,
        excluded,
        extensions,
    }
}

#[cfg(all(test, crypto, not(feature = "crypto-fips")))]
mod benchmarks {
    use super::*;
    use crate::tests::benchmarks::measure;
    use std::hint::black_box;

    impl MetadataAggregate {
        pub(crate) fn measure_index(&self, case: &str, count: usize) -> Result<(), SamlError> {
            assert_eq!(self.index.entities.len(), count);
            measure(&format!("{case}/index"), || {
                Ok(index_members(black_box(&self.root), &[]))
            })
        }
    }
}
