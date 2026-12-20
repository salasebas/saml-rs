use crate::{Outcome, Stage};
use actix_web::{
    error::ErrorServiceUnavailable,
    http::{header, StatusCode},
    Error, HttpResponse, ResponseError, Result,
};
use saml_rs::SamlError;
use saml_rs_web::Observer;

pub(super) struct Failure {
    error: Error,
    outcome: Outcome,
}

/// Failure after an SP logout attempt was consumed. Use
/// `error.as_error::<LogoutError>()` to distinguish failures with the same status.
/// Keep the headers from `error.error_response()` when replacing the body.
#[derive(Debug)]
pub struct LogoutError {
    error: Error,
    outcome: Outcome,
    clear: header::HeaderValue,
}

impl LogoutError {
    /// The same classification reported to the event observer.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }
}

impl std::fmt::Display for LogoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for LogoutError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl ResponseError for LogoutError {
    fn status_code(&self) -> StatusCode {
        self.error.as_response_error().status_code()
    }

    fn error_response(&self) -> HttpResponse {
        let mut response = self.error.error_response();
        response
            .headers_mut()
            .append(header::SET_COOKIE, self.clear.clone());
        response
    }
}

impl Failure {
    pub(super) fn clear_attempt(self, clear: header::HeaderValue) -> Self {
        Self {
            error: LogoutError {
                error: self.error,
                outcome: self.outcome,
                clear,
            }
            .into(),
            outcome: self.outcome,
        }
    }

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
