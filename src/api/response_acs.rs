use crate::browser::SsoResponseBinding;
use crate::constants::Binding;
use crate::metadata::{AcsMetadataEndpoint, SpMetadata};
use crate::model::AuthnRequest;
use crate::EndpointUrl;

use super::{SamlError, SsoOutcome};

pub(super) fn resolve_response_acs(
    metadata: &SpMetadata,
    request: Option<&AuthnRequest>,
    binding: SsoResponseBinding,
    outcome: &SsoOutcome,
) -> Result<AcsMetadataEndpoint, SamlError> {
    let acs_url = request.and_then(AuthnRequest::acs_url);
    let acs_index = request.and_then(AuthnRequest::acs_index);
    let protocol_binding = request.and_then(AuthnRequest::protocol_binding);
    if matches!(outcome, SsoOutcome::Failure(_))
        && names_no_published_endpoint(metadata, acs_url, acs_index, protocol_binding)?
    {
        return default_response_acs(metadata, binding);
    }

    if protocol_binding.is_some_and(|requested| requested != binding) {
        return Err(SamlError::Invalid(
            "response binding conflicts with AuthnRequest ProtocolBinding".into(),
        ));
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

    if let Some(index) = acs_index {
        let endpoint = metadata
            .assertion_consumer_service_by_index(index)?
            .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()))?;
        if SsoResponseBinding::try_from(endpoint.binding)? != binding {
            return Err(SamlError::Invalid(
                "response binding conflicts with AuthnRequest ACS index".into(),
            ));
        }
        return Ok(endpoint);
    }

    if protocol_binding.is_some() {
        return metadata
            .assertion_consumer_service_endpoint(Binding::from(binding))
            .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()));
    }
    default_response_acs(metadata, binding)
}

fn names_no_published_endpoint(
    metadata: &SpMetadata,
    acs_url: Option<&EndpointUrl>,
    acs_index: Option<u16>,
    protocol_binding: Option<SsoResponseBinding>,
) -> Result<bool, SamlError> {
    let protocol_binding = protocol_binding.map(Binding::from);
    if let Some(index) = acs_index {
        return Ok(match metadata.assertion_consumer_service_by_index(index)? {
            None => true,
            Some(endpoint) => {
                protocol_binding.is_some_and(|requested| requested != endpoint.binding)
            }
        });
    }
    let location = acs_url.map(EndpointUrl::as_str);
    if location.is_none() && protocol_binding.is_none() {
        return Ok(false);
    }
    Ok(!metadata.publishes_assertion_consumer_service(location, protocol_binding))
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
