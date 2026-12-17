use super::{IdpDescriptor, SpDescriptor};
use crate::{RoleDescription, SamlError};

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

    /// One description per selected SAML 2.0 role, including empty ones, in document order.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed role organizations or contacts.
    pub fn role_descriptions(&self) -> Result<Vec<RoleDescription>, SamlError> {
        self.metadata().role_descriptions()
    }
}
