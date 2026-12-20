use crate::{Outcome, Stage};
use actix_web::{error::ErrorServiceUnavailable, Error, HttpResponse, Result};
use saml_rs::SamlError;
use saml_rs_web::Observer;

pub(super) struct Failure {
    error: Error,
    outcome: Outcome,
}

impl Failure {
    pub(super) fn into_response(self) -> (HttpResponse, Outcome) {
        (HttpResponse::from_error(self.error), self.outcome)
    }

    pub(super) fn saml(error: SamlError, respond: impl FnOnce(SamlError) -> Error) -> Self {
        let outcome = Outcome::failure(&error);
        Self {
            error: respond(error),
            outcome,
        }
    }

    pub(super) fn correlation(error: Error) -> Self {
        Self {
            error,
            outcome: Outcome::CorrelationFailed,
        }
    }

    pub(super) fn storage(_: crate::StoreError) -> Self {
        Self {
            error: ErrorServiceUnavailable("SAML storage unavailable"),
            outcome: Outcome::StorageFailed,
        }
    }

    pub(super) fn partial() -> Self {
        Self {
            error: actix_web::error::ErrorForbidden("Partial logout"),
            outcome: Outcome::PartialLogout,
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            error,
            outcome: Outcome::Failed,
        }
    }
}

pub(super) fn complete<T>(
    observer: &Observer,
    stage: Stage,
    result: Result<(T, Outcome), Failure>,
) -> Result<T> {
    match result {
        Ok((value, outcome)) => {
            observer.emit(stage, outcome);
            Ok(value)
        }
        Err(Failure { error, outcome }) => {
            observer.emit(stage, outcome);
            Err(error)
        }
    }
}
