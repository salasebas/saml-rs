use std::fmt;

use axum::{
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use saml_rs::{ReceivedSoapFaultCode, SamlError};

use crate::{http, StoreError};

/// A failed SAML exchange. Only inspect sources in a trusted diagnostic context.
///
/// Protocol and storage errors can include identifiers and untrusted input.
/// Neither formatting this error nor converting it to an HTTP response reveals them.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The configured endpoints, limits or binding are inconsistent.
    #[error("invalid SAML configuration: {0}")]
    Configuration(&'static str),
    /// The HTTP request did not have the expected form.
    #[error("invalid SAML request: {0}")]
    Invalid(&'static str),
    /// Browser correlation or an application policy refused the operation.
    #[error("SAML operation forbidden")]
    Forbidden,
    /// No live exchange matches this callback.
    #[error("no pending SAML exchange")]
    MissingAttempt,
    /// An HTTP input exceeded a configured limit.
    #[error("SAML request too large")]
    TooLarge,
    /// The endpoint cannot accept this content type or encoding.
    #[error("unsupported SAML request content type")]
    UnsupportedMediaType,
    /// The configured number of operations are already in progress.
    #[error("SAML workers busy")]
    Busy,
    /// The peer reported that only some participants signed out.
    #[error("incomplete single logout")]
    PartialLogout,
    /// A SOAP peer returned a fault. The code is unverified.
    #[error("SOAP peer returned a fault")]
    SoapFault(ReceivedSoapFaultCode),
    /// The core could not prepare or validate a message.
    #[error("SAML operation failed")]
    Saml(#[source] Box<SamlError>),
    /// Pending state could not be saved or consumed.
    #[error("SAML storage failed")]
    Storage(#[from] StoreError),
    /// A required service could not complete the operation.
    #[error("SAML service unavailable")]
    Unavailable,
    /// A local operation failed.
    #[error("internal SAML error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl From<SamlError> for Error {
    fn from(error: SamlError) -> Self {
        Self::Saml(Box::new(error))
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Error {
    /// Default HTTP status for the browser. A SAML processing failure returns
    /// a failure page with HTTP 200. Only the verified handler can grant access.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Configuration(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Invalid(_) | Self::MissingAttempt => StatusCode::BAD_REQUEST,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Busy | Self::Storage(_) | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::PartialLogout | Self::SoapFault(_) => StatusCode::OK,
            Self::Saml(error) => match **error {
                SamlError::ReplayCacheUnavailable { .. }
                | SamlError::ArtifactStoreUnavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
                SamlError::DuplicateBindingParameter { .. }
                | SamlError::MissingBindingParameter { .. } => StatusCode::BAD_REQUEST,
                _ => StatusCode::OK,
            },
        }
    }

    pub(crate) fn respond(
        self,
        page: Option<&(dyn Fn(&Error) -> Response + Send + Sync)>,
    ) -> (Response, Option<String>) {
        let status = self.status();
        let mut response = match page {
            Some(render) => render(&self),
            None if matches!(self, Self::PartialLogout) => (
                status,
                "You signed out here. You may still be signed in to other services.",
            )
                .into_response(),
            None => (status, "SAML request failed").into_response(),
        };
        let request_id = http::token().ok();
        if let Some(id) = &request_id {
            tracing::warn!(request_id = %id, status = status.as_u16(), "SAML exchange failed");
            if let Ok(value) = HeaderValue::from_str(id) {
                response.headers_mut().insert("x-request-id", value);
            }
        }
        http::no_store(&mut response);
        (response, request_id)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        self.respond(None).0
    }
}
