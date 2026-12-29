use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::{Duration, SystemTime};

use crate::{
    Artifact, ArtifactChannelRequirement, ArtifactStore, EntityId, IssuedArtifact, IssuedArtifacts,
    SamlError,
};

/// An SP's outstanding AuthnRequest. Debug omits the XML.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedRequestArtifact(IssuedArtifact);

impl fmt::Debug for IssuedRequestArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedRequestArtifact")
            .field("identity_provider", self.identity_provider())
            .field("expires_at", &self.expires_at())
            .finish_non_exhaustive()
    }
}

impl IssuedRequestArtifact {
    /// Restore the exact values persisted at issuance. Request artifacts always
    /// require a confidential, mutually authenticated channel with integrity.
    pub fn new(
        identity_provider: EntityId,
        message_xml: impl Into<String>,
        expires_at: SystemTime,
    ) -> Self {
        Self(IssuedArtifact::new(
            identity_provider,
            message_xml,
            ArtifactChannelRequirement::Confidential,
            expires_at,
        ))
    }

    /// The only IdP allowed to resolve this request.
    pub fn identity_provider(&self) -> &EntityId {
        self.0.recipient()
    }

    /// Standalone AuthnRequest XML.
    pub fn message_xml(&self) -> &str {
        self.0.message_xml()
    }

    /// The request expires at this instant, including equality.
    pub fn expires_at(&self) -> SystemTime {
        self.0.expires_at()
    }
}

/// Storage for SP-issued requests behind one SOAP endpoint.
///
/// Key each operation by the issuing SP's entity ID and the full artifact,
/// in a namespace separate from IdP-issued responses. Protect the XML and
/// recipient against disclosure and modification. Use the same clock for
/// expiry across replicas and preserve timestamp precision.
///
/// Map backend errors with [`SamlError::artifact_store_unavailable`]. During
/// resolution the SP keeps the cause in [`crate::AnsweredArtifact::error`]
/// and sends Success without the request.
pub trait RequestArtifactStore {
    /// Current time for issuance and expiry.
    ///
    /// # Errors
    /// Return an error if the shared clock is unavailable.
    fn now(&self) -> Result<SystemTime, SamlError> {
        Ok(crate::entity::system_time())
    }

    /// Atomically insert the entry without replacing a live key.
    ///
    /// # Errors
    /// Return [`SamlError::Invalid`] for a live duplicate or a storage error on failure.
    fn store(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
        entry: IssuedRequestArtifact,
    ) -> Result<(), SamlError>;

    /// Read without consuming. Return `None` for a missing or expired entry.
    ///
    /// # Errors
    /// Return a storage error if the read fails.
    fn lookup(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
    ) -> Result<Option<IssuedRequestArtifact>, SamlError>;

    /// In one atomic operation, remove the entry only if it still equals
    /// `expected` in full and has not expired. Return `true` only to the caller
    /// that removed it. A miss, replacement, or expiry returns `false`.
    ///
    /// # Errors
    /// Return a storage error if the outcome is uncertain. The SP releases
    /// the XML only on `Ok(true)`.
    fn consume(
        &mut self,
        issuer: &EntityId,
        artifact: &Artifact,
        expected: &IssuedRequestArtifact,
    ) -> Result<bool, SamlError>;
}

/// Outstanding requests for one SP.
pub struct IssuedRequestArtifacts(Backend);

enum Backend {
    Local(IssuedArtifacts),
    Shared {
        lifetime: Duration,
        store: Box<dyn RequestArtifactStore + Send + Sync + UnwindSafe + RefUnwindSafe>,
    },
}

impl fmt::Debug for IssuedRequestArtifacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_tuple("IssuedRequestArtifacts");
        match &self.0 {
            Backend::Local(local) => debug.field(local).finish(),
            Backend::Shared { .. } => debug.finish_non_exhaustive(),
        }
    }
}

/// Keep requests in this in-memory store, with its lifetime, clock and entry limit.
///
/// ```
/// use saml_rs::{IssuedArtifacts, IssuedRequestArtifacts};
/// use std::time::Duration;
///
/// let requests = IssuedRequestArtifacts::from(
///     IssuedArtifacts::expire_after(Duration::from_secs(60)).with_max_entries(16_384),
/// );
/// # let _ = requests;
/// ```
impl From<IssuedArtifacts> for IssuedRequestArtifacts {
    fn from(store: IssuedArtifacts) -> Self {
        Self(Backend::Local(store))
    }
}

impl IssuedRequestArtifacts {
    /// Whether this handle uses the built-in process-local request store.
    pub fn is_in_memory(&self) -> bool {
        matches!(self.0, Backend::Local(_))
    }

    /// Keep requests in memory. Route callbacks to the issuing process and
    /// serialize access. Choose the shortest lifetime that allows a callback.
    ///
    /// Anyone who can start a login adds an entry. To limit their number,
    /// convert an [`IssuedArtifacts`] that has
    /// [`with_max_entries`](IssuedArtifacts::with_max_entries).
    pub fn expire_after(lifetime: Duration) -> Self {
        IssuedArtifacts::expire_after(lifetime).into()
    }

    /// Give each replica a handle to the same request store. The issuing
    /// replica sets the expiry. A zero lifetime resolves nothing.
    ///
    /// ```
    /// use saml_rs::{IssuedRequestArtifacts, RequestArtifactStore};
    /// use std::panic::{RefUnwindSafe, UnwindSafe};
    /// use std::time::Duration;
    ///
    /// fn replicas<S>(connect: impl Fn() -> S) -> [IssuedRequestArtifacts; 2]
    /// where
    ///     S: RequestArtifactStore + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    /// {
    ///     let lifetime = Duration::from_secs(60);
    ///     std::array::from_fn(|_| IssuedRequestArtifacts::with_store(lifetime, connect()))
    /// }
    /// ```
    pub fn with_store(
        lifetime: Duration,
        store: impl RequestArtifactStore + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) -> Self {
        Self(Backend::Shared {
            lifetime,
            store: Box::new(store),
        })
    }

    pub(super) fn for_issuer<'a>(&'a mut self, issuer: &'a EntityId) -> impl ArtifactStore + 'a {
        RequestStore {
            issuer,
            backend: &mut self.0,
        }
    }
}

struct RequestStore<'a> {
    issuer: &'a EntityId,
    backend: &'a mut Backend,
}

impl ArtifactStore for RequestStore<'_> {
    fn lifetime(&self) -> Result<Duration, SamlError> {
        match &*self.backend {
            Backend::Local(local) => local.lifetime(),
            Backend::Shared { lifetime, .. } => Ok(*lifetime),
        }
    }

    fn now(&self) -> Result<SystemTime, SamlError> {
        match &*self.backend {
            Backend::Local(local) => local.now(),
            Backend::Shared { store, .. } => store.now(),
        }
    }

    fn store(&mut self, artifact: &Artifact, entry: IssuedArtifact) -> Result<(), SamlError> {
        match self.backend {
            Backend::Local(local) => local.store(artifact, entry),
            Backend::Shared { store, .. } => {
                store.store(self.issuer, artifact, IssuedRequestArtifact(entry))
            }
        }
    }

    fn lookup(&mut self, artifact: &Artifact) -> Result<Option<IssuedArtifact>, SamlError> {
        match self.backend {
            Backend::Local(local) => local.lookup(artifact),
            Backend::Shared { store, .. } => {
                Ok(store.lookup(self.issuer, artifact)?.map(|entry| entry.0))
            }
        }
    }

    fn consume(
        &mut self,
        artifact: &Artifact,
        expected: &IssuedArtifact,
    ) -> Result<bool, SamlError> {
        match self.backend {
            Backend::Local(local) => local.consume(artifact, expected),
            Backend::Shared { store, .. } => store.consume(
                self.issuer,
                artifact,
                &IssuedRequestArtifact(expected.clone()),
            ),
        }
    }
}
