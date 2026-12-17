use super::IdpDescriptor;
use crate::metadata::ArtifactResolutionServiceEndpoint;
use crate::SamlError;

impl IdpDescriptor {
    /// Look up an exact artifact service index in this peer's selected IdP roles.
    ///
    /// Returns `None` for an unpublished index. This reads the published endpoint
    /// without choosing a fallback or checking its suitability for SOAP.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed or duplicate indexes within
    /// a role or when multiple roles publish the requested index.
    pub fn artifact_resolution_service(
        &self,
        index: u16,
    ) -> Result<Option<ArtifactResolutionServiceEndpoint>, SamlError> {
        self.metadata().artifact_resolution_service(index)
    }
}
