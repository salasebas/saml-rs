use axum::response::Response;
use saml_rs::{SamlError, SubjectConfirmationReason};

use crate::{Error, Inner};

/// One completed step in an SP browser exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Event {
    /// The route that processed the request.
    pub stage: Stage,
    /// The adapter's result, independent of the HTTP status.
    pub outcome: Outcome,
    /// The adapter's failure page ID, when available.
    pub request_id: Option<String>,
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
    pub(crate) fn failure(error: &Error) -> Self {
        match error {
            Error::MissingAttempt => Self::CorrelationFailed,
            Error::PartialLogout => Self::PartialLogout,
            Error::Storage(_) => Self::StorageFailed,
            Error::Saml(cause) => match cause.as_ref() {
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
            },
            _ => Self::Failed,
        }
    }
}

pub(crate) struct Failure {
    error: Error,
    outcome: Outcome,
}

impl Failure {
    pub(crate) fn correlation(error: Error) -> Self {
        Self {
            error,
            outcome: Outcome::CorrelationFailed,
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            outcome: Outcome::failure(&error),
            error,
        }
    }
}

impl From<SamlError> for Failure {
    fn from(error: SamlError) -> Self {
        Error::from(error).into()
    }
}

impl Inner {
    pub(crate) fn observe(&self, stage: Stage, outcome: Outcome, request_id: Option<String>) {
        if let Some(observer) = &self.observer {
            observer(Event {
                stage,
                outcome,
                request_id,
            });
        }
    }

    pub(crate) fn failure(&self, stage: Stage, failure: Failure) -> Response {
        let (response, id) = failure.error.respond(self.failure_page.as_deref());
        self.observe(stage, failure.outcome, id);
        response
    }

    pub(crate) fn complete(
        &self,
        stage: Stage,
        result: Result<Response, Error>,
        outcome: Outcome,
    ) -> Response {
        match result {
            Ok(response) => {
                self.observe(stage, outcome, None);
                response
            }
            Err(error) => self.failure(stage, error.into()),
        }
    }
}
