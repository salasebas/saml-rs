use super::{IdpDescriptor, SpDescriptor};
use crate::{AdditionalMetadataLocation, RoleDescription, SamlError};

impl IdpDescriptor {
    /// Entity-level organization in the imported metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for multiple organizations or a localized
    /// value without `xml:lang`.
    pub fn organization(&self) -> Result<Option<crate::metadata::Organization>, SamlError> {
        self.raw_metadata().organization()
    }

    /// Entity-level contacts in document order.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing or unknown `contactType`.
    pub fn contacts(&self) -> Result<Vec<crate::metadata::ContactPerson>, SamlError> {
        self.raw_metadata().contacts()
    }

    /// Read additional metadata locations in document order without fetching them.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing namespace, a child element,
    /// or a namespace or location that is not an absolute URI reference.
    pub fn additional_metadata_locations(
        &self,
    ) -> Result<Vec<AdditionalMetadataLocation>, SamlError> {
        self.raw_metadata().additional_metadata_locations()
    }

    /// One description per selected SAML 2.0 role, including empty ones, in document order.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed role organizations or contacts.
    pub fn role_descriptions(&self) -> Result<Vec<RoleDescription>, SamlError> {
        self.metadata().role_descriptions()
    }
}

impl SpDescriptor {
    /// Entity-level organization in the imported metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for multiple organizations or a localized
    /// value without `xml:lang`.
    pub fn organization(&self) -> Result<Option<crate::metadata::Organization>, SamlError> {
        self.raw_metadata().organization()
    }

    /// Entity-level contacts in document order.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing or unknown `contactType`.
    pub fn contacts(&self) -> Result<Vec<crate::metadata::ContactPerson>, SamlError> {
        self.raw_metadata().contacts()
    }

    /// Read additional metadata locations in document order without fetching them.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for a missing namespace, a child element,
    /// or a namespace or location that is not an absolute URI reference.
    pub fn additional_metadata_locations(
        &self,
    ) -> Result<Vec<AdditionalMetadataLocation>, SamlError> {
        self.raw_metadata().additional_metadata_locations()
    }

    /// One description per selected SAML 2.0 role, including empty ones, in document order.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed role organizations or contacts.
    pub fn role_descriptions(&self) -> Result<Vec<RoleDescription>, SamlError> {
        self.metadata().role_descriptions()
    }
}
