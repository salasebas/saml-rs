use crate::metadata::SpMetadata;
use crate::{AuthnRequest, EndpointUrl, SamlError};

pub(crate) struct PaosAcs {
    pub(crate) location: String,
    pub(crate) role: usize,
}

impl PaosAcs {
    fn new(role: usize, location: &str) -> Result<Self, SamlError> {
        EndpointUrl::parse(location)?;
        Ok(Self {
            role,
            location: location.to_owned(),
        })
    }
}

pub(super) fn resolve_paos_acs(
    metadata: &SpMetadata,
    request: Option<&AuthnRequest>,
) -> Result<PaosAcs, SamlError> {
    if let Some(index) = request.and_then(AuthnRequest::acs_index) {
        let (role, location) = metadata.paos_acs_by_index(index)?.ok_or_else(missing_acs)?;
        return PaosAcs::new(role, location);
    }
    select_paos_acs(metadata, request.and_then(AuthnRequest::acs_url))
}

pub(super) fn select_paos_acs(
    metadata: &SpMetadata,
    url: Option<&EndpointUrl>,
) -> Result<PaosAcs, SamlError> {
    let (role, location) = metadata
        .paos_acs(url.map(EndpointUrl::as_str))
        .ok_or_else(|| {
            if url.is_some() {
                SamlError::Invalid("unpublished PAOS AssertionConsumerService URL".into())
            } else {
                missing_acs()
            }
        })?;
    PaosAcs::new(role, location)
}

fn missing_acs() -> SamlError {
    SamlError::MissingMetadata("PAOS AssertionConsumerService".into())
}
