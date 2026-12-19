use std::{
    any::Any,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use saml_rs::{
    constants::CertUse, CertificatePem, Credentials, InMemoryReplayCache, IssuedRequestArtifacts,
    X509Credential,
};

use crate::{MemoryStore, Saml};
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

pub(crate) struct Inputs {
    certificates: Vec<(DiagnosticField, CertificatePem)>,
    stores: Vec<Diagnostic>,
}

impl Inputs {
    pub(crate) fn new(
        credentials: &Credentials,
        publisher: Option<&X509Credential>,
        pending: &dyn Any,
        replay: &dyn Any,
        requests: Option<&IssuedRequestArtifacts>,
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

        let mut stores = Vec::new();
        for (field, store) in [(PendingStore, pending), (ReplayStore, replay)] {
            #[cfg(feature = "redis")]
            if store.is::<crate::RedisStore>() {
                continue;
            }
            let local = store.is::<MemoryStore>()
                || store.is::<Arc<Mutex<InMemoryReplayCache>>>()
                || store.is::<&Mutex<InMemoryReplayCache>>();
            stores.push(storage(field, local));
        }
        if let Some(store) = requests {
            stores.push(storage(RequestArtifactStore, store.is_in_memory()));
        }
        Self {
            certificates,
            stores,
        }
    }
}

fn storage(field: DiagnosticField, local: bool) -> Diagnostic {
    Diagnostic {
        field,
        kind: if local {
            DiagnosticKind::ProcessLocal
        } else {
            DiagnosticKind::Unknown
        },
        deadline: None,
    }
}

impl Saml {
    /// Inspect a built connection locally using one reading of its configured clock.
    ///
    /// Include deadlines at either edge of the warning window and any already due.
    /// Supply the original IdP metadata retrieval time to check cache durations.
    /// Without it, refresh timing is unknown. A known expiry still applies.
    /// Certificate dates help plan rotation and do not determine SAML trust.
    /// No network, storage or validation policy changes occur.
    #[must_use]
    pub fn diagnostics(
        &self,
        deployment: Deployment,
        warning_window: Duration,
        retrieved_at: Option<SystemTime>,
    ) -> Vec<Diagnostic> {
        let inner = &self.0;
        let idp = inner.idp();
        let now = inner.sp.now();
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

        for (field, cert) in &inner.diagnostics.certificates {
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
            findings.extend_from_slice(&inner.diagnostics.stores);
        }
        findings
    }
}
