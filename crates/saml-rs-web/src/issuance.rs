use saml_rs::{
    Artifact, ArtifactDelivery, ArtifactStore, IssuedArtifact, LoginResponse, Outbound, SamlError,
    SsoResponse,
};
use std::time::{Duration, SystemTime};

/// Commit the message only after checking the final browser destination,
/// including the ACS selected by the core for a refusal.
pub fn issue_artifact<T, E: From<SamlError>>(
    login: LoginResponse<'_>,
    delivery: ArtifactDelivery,
    store: Box<dyn ArtifactStore>,
    render: impl FnOnce(Outbound<SsoResponse>) -> Result<T, E>,
) -> Result<T, E> {
    let mut pending = PendingArtifact {
        backend: store,
        record: None,
    };
    let response = render(login.artifact(delivery, &mut pending)?)?;
    let (key, entry) = pending
        .record
        .ok_or_else(|| SamlError::artifact_store_unavailable("missing response artifact"))?;
    pending.backend.store(&key, entry)?;
    Ok(response)
}

struct PendingArtifact {
    backend: Box<dyn ArtifactStore>,
    record: Option<(Artifact, IssuedArtifact)>,
}

impl ArtifactStore for PendingArtifact {
    fn lifetime(&self) -> Result<Duration, SamlError> {
        self.backend.lifetime()
    }

    fn now(&self) -> Result<SystemTime, SamlError> {
        self.backend.now()
    }

    fn store(&mut self, key: &Artifact, entry: IssuedArtifact) -> Result<(), SamlError> {
        if self.record.is_some() {
            return Err(SamlError::artifact_store_unavailable(
                "multiple artifacts for one response",
            ));
        }
        self.record = Some((key.clone(), entry));
        Ok(())
    }

    fn lookup(&mut self, key: &Artifact) -> Result<Option<IssuedArtifact>, SamlError> {
        self.backend.lookup(key)
    }

    fn consume(&mut self, key: &Artifact, entry: &IssuedArtifact) -> Result<bool, SamlError> {
        self.backend.consume(key, entry)
    }
}
