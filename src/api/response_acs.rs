use crate::browser::SsoResponseBinding;
use crate::constants::Binding;
use crate::metadata::{AcsMetadataEndpoint, SpMetadata};
use crate::model::AuthnRequest;
use crate::EndpointUrl;

use super::{SamlError, SsoOutcome};

/// Where a success response to a received `AuthnRequest` can go, from
/// [`IdentityProvider::sso_assertion_location`](crate::IdentityProvider::sso_assertion_location).
///
/// Every variant other than [`Self::Published`] is a fault of the request,
/// so top-level `Requester` is a correct status for one you do not handle.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SsoAssertionLocation {
    /// The SP metadata publishes this assertion consumer service location
    /// for the request and the response binding.
    Published(EndpointUrl),
    /// The request's `AssertionConsumerServiceURL` or
    /// `AssertionConsumerServiceIndex` names no assertion consumer service
    /// that the SP metadata publishes, or the request carries both and the
    /// indexed service has another location. Answer with
    /// [`Status::requester`](crate::Status::requester).
    UnpublishedAcs,
    /// The SP metadata does not publish the request's `ProtocolBinding` at the
    /// requested assertion consumer service, or nowhere when the request names
    /// none. Core §3.2.2.2 defines `Requester` with the subordinate status
    /// `UnsupportedBinding` for it: answer with
    /// [`Status::requester`](crate::Status::requester) and
    /// [`SubordinateStatusCode::unsupported_binding`](crate::SubordinateStatusCode::unsupported_binding).
    UnpublishedProtocolBinding,
}

#[derive(Clone, Copy)]
pub(super) enum ResponseContent {
    Assertion,
    Error,
}

impl From<&SsoOutcome> for ResponseContent {
    fn from(outcome: &SsoOutcome) -> Self {
        match outcome {
            SsoOutcome::Success(_) => Self::Assertion,
            SsoOutcome::Failure(_) => Self::Error,
        }
    }
}

pub(super) fn resolve_response_acs(
    metadata: &SpMetadata,
    request: Option<&AuthnRequest>,
    binding: SsoResponseBinding,
    content: ResponseContent,
) -> Result<AcsMetadataEndpoint, SamlError> {
    let acs_url = request.and_then(AuthnRequest::acs_url);
    let acs_index = request.and_then(AuthnRequest::acs_index);
    let protocol_binding = request.and_then(AuthnRequest::protocol_binding);
    if matches!(content, ResponseContent::Error)
        && unpublished_selection(metadata, acs_url, acs_index, protocol_binding)?.is_some()
    {
        return default_response_acs(metadata, binding);
    }

    if protocol_binding.is_some_and(|requested| requested != binding) {
        return Err(SamlError::Invalid(
            "response binding conflicts with AuthnRequest ProtocolBinding".into(),
        ));
    }

    if let Some(index) = acs_index {
        let endpoint = metadata
            .assertion_consumer_service_by_index(index)?
            .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()))?;
        if let Some(url) = acs_url.filter(|url| url.as_str() != endpoint.location) {
            return Err(SamlError::destination_mismatch(
                url.as_str(),
                Some(&endpoint.location),
            ));
        }
        if SsoResponseBinding::try_from(endpoint.binding)? != binding {
            return Err(SamlError::Invalid(
                "response binding conflicts with AuthnRequest ACS index".into(),
            ));
        }
        return Ok(endpoint);
    }

    if let Some(url) = acs_url {
        return metadata
            .assertion_consumer_service_at(Binding::from(binding), url.as_str())
            .ok_or_else(|| {
                SamlError::destination_mismatch(
                    url.as_str(),
                    metadata
                        .assertion_consumer_location(Binding::from(binding))
                        .as_deref(),
                )
            });
    }

    if protocol_binding.is_some() {
        return metadata
            .assertion_consumer_service_endpoint(Binding::from(binding))
            .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()));
    }
    default_response_acs(metadata, binding)
}

pub(super) fn sso_assertion_location(
    metadata: &SpMetadata,
    request: &AuthnRequest,
    binding: SsoResponseBinding,
) -> Result<SsoAssertionLocation, SamlError> {
    if let Some(unpublished) = unpublished_selection(
        metadata,
        request.acs_url(),
        request.acs_index(),
        request.protocol_binding(),
    )? {
        return Ok(unpublished);
    }
    let acs = resolve_response_acs(metadata, Some(request), binding, ResponseContent::Assertion)?;
    Ok(SsoAssertionLocation::Published(EndpointUrl::try_new(
        acs.location,
    )?))
}

fn unpublished_selection(
    metadata: &SpMetadata,
    acs_url: Option<&EndpointUrl>,
    acs_index: Option<u16>,
    protocol_binding: Option<SsoResponseBinding>,
) -> Result<Option<SsoAssertionLocation>, SamlError> {
    let protocol_binding = protocol_binding.map(Binding::from);
    if let Some(index) = acs_index {
        return Ok(match metadata.assertion_consumer_service_by_index(index)? {
            None => Some(SsoAssertionLocation::UnpublishedAcs),
            Some(endpoint) if acs_url.is_some_and(|url| url.as_str() != endpoint.location) => {
                Some(SsoAssertionLocation::UnpublishedAcs)
            }
            Some(endpoint)
                if protocol_binding.is_some_and(|requested| requested != endpoint.binding) =>
            {
                Some(SsoAssertionLocation::UnpublishedProtocolBinding)
            }
            Some(_) => None,
        });
    }
    let location = acs_url.map(EndpointUrl::as_str);
    if location.is_none() && protocol_binding.is_none()
        || metadata.publishes_assertion_consumer_service(location, protocol_binding)
    {
        return Ok(None);
    }
    if location.is_some() && !metadata.publishes_assertion_consumer_service(location, None) {
        return Ok(Some(SsoAssertionLocation::UnpublishedAcs));
    }
    Ok(Some(SsoAssertionLocation::UnpublishedProtocolBinding))
}

fn default_response_acs(
    metadata: &SpMetadata,
    binding: SsoResponseBinding,
) -> Result<AcsMetadataEndpoint, SamlError> {
    let endpoint = metadata
        .default_assertion_consumer_service_endpoint(|candidate| {
            SsoResponseBinding::try_from(candidate).is_ok()
        })
        .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()))?;
    if endpoint.binding != Binding::from(binding) {
        return Err(SamlError::Invalid(
            "response binding conflicts with default AssertionConsumerService".into(),
        ));
    }
    Ok(endpoint)
}
