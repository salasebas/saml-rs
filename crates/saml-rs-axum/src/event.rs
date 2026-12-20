use axum::response::Response;
use saml_rs::SamlError;
use saml_rs_web::{Outcome, Stage};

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

impl Error {
    pub(crate) fn outcome(&self) -> Outcome {
        match self {
            Self::MissingAttempt => Outcome::CorrelationFailed,
            Self::PartialLogout => Outcome::PartialLogout,
            Self::Storage(_) => Outcome::StorageFailed,
            Self::Saml(cause) => Outcome::failure(cause),
            _ => Outcome::Failed,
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
            outcome: error.outcome(),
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
