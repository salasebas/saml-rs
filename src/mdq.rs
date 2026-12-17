use std::time::{Duration, SystemTime};

use crate::{CertificatePem, EntityId, IdpDescriptor, SamlError, SpDescriptor};

/// Shared Metadata Query Protocol (MDQ) settings for a federation.
///
/// Configure the base URL, publisher certificates and maximum remaining
/// lifetime of a signed root independently of any queried entity.
/// Recreate the federation and its resolvers when these settings change.
///
/// ```
/// # use saml_rs::{CertificatePem, EntityId, MdqFederation, SamlError};
/// # use std::time::Duration;
/// # fn example(pins: &[CertificatePem], first: EntityId, second: EntityId) -> Result<(), SamlError> {
/// let federation = MdqFederation::new("https://fed.example/mdq", pins, Duration::from_secs(86400))?;
/// let first_peer = federation.resolver(first)?;
/// let second_peer = federation.resolver(second)?;
/// # Ok(()) }
/// ```
pub struct MdqFederation<'a> {
    base: url::Url,
    pins: &'a [CertificatePem],
    max_validity: Duration,
}

/// On-demand Metadata Query Protocol (MDQ) lookup for one peer in one federation.
///
/// Check [`Self::cached_idp`] or [`Self::cached_sp`] first. On a miss, GET
/// [`Self::request_url`] with `Accept: application/samlmetadata+xml`. Pass only
/// a successful, size-limited response and its original retrieval time to
/// [`Self::import_idp`] or [`Self::import_sp`]. A failed import leaves the
/// previous deadlines unchanged. A zero cache duration allows immediate use only.
///
/// Configure the base URL and signing certificates independently of the peer.
/// Prefer HTTPS, restrict redirects and bound the number of lookups and retained
/// resolvers. Recreate the resolver when the federation's trust settings change.
pub struct MdqResolver<'a> {
    url: String,
    entity: EntityId,
    pins: &'a [CertificatePem],
    max_validity: Duration,
    idp: Option<Entry<IdpDescriptor>>,
    sp: Option<Entry<SpDescriptor>>,
}

struct Entry<T> {
    descriptor: T,
    retrieved: SystemTime,
    refresh: SystemTime,
}

impl<T> Entry<T> {
    fn fresh(&self, now: SystemTime) -> Option<&T> {
        (self.retrieved <= now && now < self.refresh).then_some(&self.descriptor)
    }
}

impl<'a> MdqFederation<'a> {
    /// Validate the federation's base URL once for all its peers.
    ///
    /// # Errors
    /// Returns [`SamlError::Invalid`] for a non-HTTP(S) base, credentials,
    /// query or fragment.
    pub fn new(
        base: &str,
        pins: &'a [CertificatePem],
        max_validity: Duration,
    ) -> Result<Self, SamlError> {
        let base = url::Url::parse(base).map_err(|e| SamlError::Invalid(e.to_string()))?;
        if !matches!(base.scheme(), "https" | "http")
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(SamlError::Invalid("invalid MDQ base URL".into()));
        }
        Ok(Self {
            base,
            pins,
            max_validity,
        })
    }

    /// Create a fresh resolver with separate IdP and SP caches for this entity.
    /// Keep the resolver to reuse verified descriptors across lookups.
    ///
    /// # Errors
    /// Returns [`SamlError::Invalid`] for an entity ID that would navigate the path.
    pub fn resolver(&self, entity: EntityId) -> Result<MdqResolver<'a>, SamlError> {
        if matches!(entity.as_str(), "." | "..") {
            return Err(SamlError::Invalid(
                "MDQ entity ID cannot be a dot segment".into(),
            ));
        }
        let base = self.base.as_str();
        let base = base.strip_suffix('/').unwrap_or(base);
        let id = crate::binding::encode_percent(entity.as_str());
        Ok(MdqResolver {
            url: format!("{base}/entities/{id}"),
            entity,
            pins: self.pins,
            max_validity: self.max_validity,
            idp: None,
            sp: None,
        })
    }
}

impl<'a> MdqResolver<'a> {
    /// Bind one query to the publisher's signing certificates and maximum
    /// remaining lifetime of a signed root. For multiple entities, share
    /// the settings with [`MdqFederation`].
    ///
    /// # Errors
    /// Returns [`SamlError::Invalid`] for a non-HTTP(S) base, credentials,
    /// query, fragment, or an entity ID that would navigate the path.
    pub fn new(
        base: &str,
        entity: EntityId,
        pins: &'a [CertificatePem],
        max_validity: Duration,
    ) -> Result<Self, SamlError> {
        MdqFederation::new(base, pins, max_validity)?.resolver(entity)
    }

    /// The GET target with the entity ID encoded as one path segment.
    pub fn request_url(&self) -> &str {
        &self.url
    }

    /// Return the verified IdP until refresh is due.
    pub fn cached_idp(&self, now: SystemTime) -> Option<&IdpDescriptor> {
        self.idp.as_ref()?.fresh(now)
    }

    /// Return the verified SP until refresh is due.
    pub fn cached_sp(&self, now: SystemTime) -> Option<&SpDescriptor> {
        self.sp.as_ref()?.fresh(now)
    }

    /// Verify and cache a single IdP response.
    ///
    /// # Errors
    /// Returns [`SamlError`] if signed import, entity or role selection,
    /// root lifetime, expiry or refresh checks fail.
    pub fn import_idp(
        &mut self,
        xml: &str,
        retrieved: SystemTime,
    ) -> Result<&IdpDescriptor, SamlError> {
        require_entity_root(xml)?;
        let descriptor = IdpDescriptor::from_signed_metadata(self.entity.as_str(), xml, self.pins)?
            .require_root_valid_until(retrieved, self.max_validity)?;
        descriptor.ensure_valid_at(retrieved)?;
        let refresh = descriptor
            .refresh_at(retrieved)?
            .ok_or_else(|| SamlError::Invalid("missing MDQ refresh deadline".into()))?;
        Ok(&self
            .idp
            .insert(Entry {
                descriptor,
                retrieved,
                refresh,
            })
            .descriptor)
    }

    /// Verify and cache a single SP response.
    ///
    /// # Errors
    /// Returns [`SamlError`] if signed import, entity or role selection,
    /// root lifetime, expiry or refresh checks fail.
    pub fn import_sp(
        &mut self,
        xml: &str,
        retrieved: SystemTime,
    ) -> Result<&SpDescriptor, SamlError> {
        require_entity_root(xml)?;
        let descriptor = SpDescriptor::from_signed_metadata(self.entity.as_str(), xml, self.pins)?
            .require_root_valid_until(retrieved, self.max_validity)?;
        descriptor.ensure_valid_at(retrieved)?;
        let refresh = descriptor
            .refresh_at(retrieved)?
            .ok_or_else(|| SamlError::Invalid("missing MDQ refresh deadline".into()))?;
        Ok(&self
            .sp
            .insert(Entry {
                descriptor,
                retrieved,
                refresh,
            })
            .descriptor)
    }
}

fn require_entity_root(xml: &str) -> Result<(), SamlError> {
    let root = crate::xml::protocol_element::parse_saml(xml)?;
    if !root.is(crate::constants::namespace::METADATA, "EntityDescriptor") {
        return Err(SamlError::Invalid(
            "MDQ requires an EntityDescriptor root".into(),
        ));
    }
    Ok(())
}
