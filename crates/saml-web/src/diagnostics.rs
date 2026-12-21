use std::{
    any::Any,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use saml_rs::{
    constants::CertUse, CertificatePem, Credentials, IdpDescriptor, InMemoryReplayCache,
    X509Credential,
};

use crate::MemoryStore;
use DiagnosticField::*;

/// Where callbacks for this connection can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deployment {
    /// One process handles all callbacks.
    SingleProcess,
    /// Multiple processes can handle the same exchange.
    Replicated,
}

/// A setting to inspect. Certificate indices start at zero in configuration or document order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiagnosticField {
    /// Active SP signing certificate.
    SpSigning,
    /// Additional published signing certificate.
    AdditionalSigning(usize),
    /// SP decryption credential, including unpublished keys.
    Decryption(usize),
    /// Certificate used to sign SP metadata.
    MetadataSigning,
    /// IdP metadata signing key entry for messages, including chain certificates.
    IdpSigning(usize),
    /// IdP encryption key entry, including chain certificates.
    IdpEncryption(usize),
    /// Effective IdP metadata validity limit.
    MetadataExpiry,
    /// Recommended IdP metadata refresh time.
    MetadataRefresh,
    /// Pending login and logout exchanges.
    PendingStore,
    /// Replay protection.
    ReplayStore,
    /// Issued authentication request artifacts.
    RequestArtifactStore,
}

/// Stable categories for operator alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiagnosticKind {
    /// The deadline falls within the requested warning window.
    Approaching,
    /// The configured clock has reached or passed the deadline.
    Due,
    /// Replicas cannot share this built-in store.
    ProcessLocal,
    /// The adapter lacks enough information to assess the field.
    Unknown,
}

/// An advisory finding. Builder errors still prevent construction.
///
/// `Display` summarizes the field, category and suggested action.
/// Use [`Self::deadline`] for the exact time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Diagnostic {
    /// Setting that needs attention.
    pub field: DiagnosticField,
    /// Reason for the finding.
    pub kind: DiagnosticKind,
    /// Absolute deadline for time-based warnings.
    pub deadline: Option<SystemTime>,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({:?}) {}", self.field, self.kind, self.action())
    }
}

impl Diagnostic {
    /// Suggested action for the operator.
    pub fn action(&self) -> &'static str {
        match self.field {
            PendingStore | ReplayStore | RequestArtifactStore => match self.kind {
                DiagnosticKind::ProcessLocal => "Use a store shared by all replicas.",
                _ => "Verify that all replicas share the same live entries.",
            },
            MetadataRefresh if self.kind == DiagnosticKind::Unknown => {
                "Check cacheDuration and provide the original retrieval time."
            }
            MetadataExpiry if self.kind == DiagnosticKind::Unknown => {
                "Check the IdP metadata validUntil values."
            }
            MetadataRefresh | MetadataExpiry => "Refresh and verify the IdP metadata.",
            _ if self.kind == DiagnosticKind::Unknown => {
                "Check the X.509 certificate encoding and validity dates."
            }
            IdpSigning(_) | IdpEncryption(_) => {
                "Confirm certificate rotation with the IdP and refresh trusted metadata."
            }
            _ => "Rotate the credential and coordinate the change with relying parties.",
        }
    }
}

/// What the adapter can establish about an enabled store without I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreScope {
    /// The built-in store lives in this process.
    ProcessLocal,
    /// The host must verify sharing across replicas.
    Unknown,
}

impl From<&saml_rs::IssuedRequestArtifacts> for StoreScope {
    fn from(store: &saml_rs::IssuedRequestArtifacts) -> Self {
        if store.is_in_memory() {
            Self::ProcessLocal
        } else {
            Self::Unknown
        }
    }
}

impl StoreScope {
    fn diagnostic(self, field: DiagnosticField) -> Diagnostic {
        Diagnostic {
            field,
            kind: match self {
                Self::ProcessLocal => DiagnosticKind::ProcessLocal,
                Self::Unknown => DiagnosticKind::Unknown,
            },
            deadline: None,
        }
    }
}

/// Public certificate inventory and storage scope of one mounted SP.
#[derive(Clone)]
pub struct SpDiagnostics {
    certificates: Vec<(DiagnosticField, CertificatePem)>,
    stores: Vec<Diagnostic>,
    requests: Option<Diagnostic>,
}

impl SpDiagnostics {
    /// Capture the SP certificates and default process-local stores.
    pub fn new(
        credentials: &Credentials,
        publisher: Option<&X509Credential>,
        request_store: Option<StoreScope>,
    ) -> Self {
        let mut certificates = Vec::new();
        if let Some(cert) = credentials.signing_certificate() {
            certificates.push((SpSigning, cert.clone()));
        }
        for (i, cert) in credentials
            .additional_signing_certificates()
            .iter()
            .enumerate()
        {
            certificates.push((AdditionalSigning(i), cert.clone()));
        }
        for (i, key) in credentials.decryption_credentials().iter().enumerate() {
            certificates.push((Decryption(i), key.certificate().clone()));
        }
        if let Some(key) = publisher {
            certificates.push((MetadataSigning, key.certificate().clone()));
        }

        Self {
            certificates,
            stores: vec![
                StoreScope::ProcessLocal.diagnostic(PendingStore),
                StoreScope::ProcessLocal.diagnostic(ReplayStore),
            ],
            requests: request_store.map(|scope| scope.diagnostic(RequestArtifactStore)),
        }
    }

    /// Inspect concrete store types before the adapter erases them.
    pub fn set_stores(&mut self, pending: &dyn Any, replay: &dyn Any) {
        self.stores.clear();
        for (field, store) in [(PendingStore, pending), (ReplayStore, replay)] {
            #[cfg(feature = "redis")]
            if store.is::<crate::RedisStore>() {
                continue;
            }
            let local = store.is::<MemoryStore>()
                || store.is::<Arc<Mutex<InMemoryReplayCache>>>()
                || store.is::<&Mutex<InMemoryReplayCache>>();
            let scope = if local {
                StoreScope::ProcessLocal
            } else {
                StoreScope::Unknown
            };
            self.stores.push(scope.diagnostic(field));
        }
    }

    /// Check the current trusted peer and configured stores without I/O.
    pub fn check(
        &self,
        idp: &IdpDescriptor,
        now: SystemTime,
        deployment: Deployment,
        warning_window: Duration,
        retrieved_at: Option<SystemTime>,
    ) -> Vec<Diagnostic> {
        let mut findings = Vec::new();
        let mut check = |field, deadline: Option<SystemTime>| {
            let kind = match deadline.map(|date| date.duration_since(now)) {
                None => DiagnosticKind::Unknown,
                Some(Ok(left)) if left > warning_window => return,
                Some(Ok(left)) if !left.is_zero() => DiagnosticKind::Approaching,
                _ => DiagnosticKind::Due,
            };
            findings.push(Diagnostic {
                field,
                kind,
                deadline,
            });
        };

        for (field, cert) in &self.certificates {
            check(*field, cert.not_after());
        }
        for usage in [CertUse::Signing, CertUse::Encryption] {
            for (i, cert) in idp.x509_certificates(usage).iter().enumerate() {
                let field = match usage {
                    CertUse::Signing => IdpSigning(i),
                    CertUse::Encryption => IdpEncryption(i),
                };
                check(field, CertificatePem::new(cert).not_after());
            }
        }

        let expiry = idp.effective_valid_until();
        match expiry {
            Ok(Some(date)) => check(MetadataExpiry, Some(date)),
            Err(_) => check(MetadataExpiry, None),
            Ok(None) => {}
        }
        match retrieved_at.and_then(|at| idp.refresh_at(at).ok()) {
            None => check(MetadataRefresh, None),
            Some(Some(date)) if Some(date) != expiry.ok().flatten() => {
                check(MetadataRefresh, Some(date))
            }
            _ => {}
        }
        if deployment == Deployment::Replicated {
            findings.extend_from_slice(&self.stores);
            findings.extend(self.requests);
        }
        findings
    }
}
