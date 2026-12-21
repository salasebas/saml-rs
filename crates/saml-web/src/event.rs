use saml_rs::{SamlError, SubjectConfirmationReason};
use std::sync::Arc;

/// One completed step in an SP browser exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Event {
    /// The route that processed the request.
    pub stage: Stage,
    /// The adapter's result, independent of the HTTP status.
    pub outcome: Outcome,
}

/// The SP endpoint that produced an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stage {
    /// The built-in login start route.
    Login,
    /// Any assertion consumer.
    Acs,
    /// The local logout route.
    Logout,
    /// The single logout endpoint for requests and responses.
    Slo,
}

/// The result known to the adapter at this step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// The browser can send the request to the IdP.
    Started,
    /// The adapter verified the exchange. The host decides whether to grant a session.
    Verified,
    /// The local logout handler requested no federated logout.
    LocalLogout,
    /// The peer returned a non-success SAML status.
    PeerRefused,
    /// The peer reported an incomplete logout.
    PartialLogout,
    /// The adapter refused an incoming logout request.
    RequestRefused,
    /// Browser state or request correlation failed.
    CorrelationFailed,
    /// The replay cache identified a duplicate.
    ReplayRejected,
    /// A pending, artifact or replay store reported a failure.
    StorageFailed,
    /// Another error prevented completion.
    Failed,
}

impl Outcome {
    /// Suggest an operator check for a failed step without exposing request data.
    pub fn action(self) -> Option<&'static str> {
        match self {
            Self::Started | Self::Verified | Self::LocalLogout => None,
            Self::CorrelationFailed => {
                Some("Check browser cookies, attempt expiry and shared pending storage.")
            }
            Self::ReplayRejected => Some("Check for duplicate delivery. Start a new exchange."),
            Self::StorageFailed => {
                Some("Check store connectivity, capacity and availability across replicas.")
            }
            Self::PeerRefused => {
                Some("Check the peer's access policy and supported request options.")
            }
            Self::PartialLogout => {
                Some("Keep the local session revoked. Check which peer sessions remain active.")
            }
            Self::RequestRefused => {
                Some("Check the peer's logout endpoint, binding and request lifetime.")
            }
            Self::Failed => Some("Check the route, binding and trusted metadata for this step."),
        }
    }

    /// Classify a protocol error without retaining its payload.
    pub fn failure(error: &SamlError) -> Self {
        match error {
            SamlError::ReplayDetected { .. } => Self::ReplayRejected,
            SamlError::StatusNotSuccess { .. } => Self::PeerRefused,
            SamlError::ReplayCacheUnavailable { .. }
            | SamlError::ArtifactStoreUnavailable { .. } => Self::StorageFailed,
            SamlError::RelayStateMismatch { .. }
            | SamlError::InResponseToMismatch { .. }
            | SamlError::SubjectConfirmationInvalid {
                reason: SubjectConfirmationReason::InResponseToMismatch,
                ..
            } => Self::CorrelationFailed,
            _ => Self::Failed,
        }
    }
}

/// Optional synchronous observer shared by clones of one SP.
#[derive(Clone, Default)]
pub struct Observer(Option<Arc<dyn Fn(Event) + Send + Sync>>);

impl Observer {
    /// Register a callback for completed steps.
    pub fn new(observe: impl Fn(Event) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(observe)))
    }

    /// Report the result after the adapter has finished processing the step.
    pub fn emit(&self, stage: Stage, outcome: Outcome) {
        if let Some(observe) = &self.0 {
            observe(Event { stage, outcome });
        }
    }
}

impl std::fmt::Debug for Observer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observer")
            .field("enabled", &self.0.is_some())
            .finish()
    }
}
