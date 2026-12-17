use super::{IdpDescriptor, SpDescriptor};
use crate::metadata::{IdpRole, SpRole};
use crate::{AdditionalMetadataLocation, RoleDescription, SamlError};

impl IdpDescriptor {
    /// Selected SAML 2.0 IdP roles in document order, including empty roles.
    ///
    /// Read each role's description, UI information, discovery hints, support URL
    /// and advertised attributes independently. Malformed data affects only
    /// the accessor that reads it.
    pub fn roles(&self) -> &[IdpRole] {
        self.metadata().roles()
    }

    /// Login and discovery information per selected SAML 2.0 role in document order.
    /// Absent extensions yield empty values. Treat the results as untrusted.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed UiInfo data.
    pub fn ui_info(&self) -> Result<Vec<crate::UiInfo>, SamlError> {
        self.metadata().ui_info()
    }

    /// Discovery suggestions per selected SAML 2.0 role in document order.
    /// Absent extensions yield empty values. Treat the results as untrusted.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed DiscoHints data.
    pub fn disco_hints(&self) -> Result<Vec<crate::DiscoHints>, SamlError> {
        self.metadata().disco_hints()
    }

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
    /// Selected SAML 2.0 SP roles in document order, including empty roles.
    ///
    /// Read each role's description and UI information independently.
    /// A malformed extension affects only the accessor that reads it.
    pub fn roles(&self) -> &[SpRole] {
        self.metadata().roles()
    }

    /// Login and discovery information per selected SAML 2.0 role in document order.
    /// Absent extensions yield empty values. Treat the results as untrusted.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for malformed UiInfo data.
    pub fn ui_info(&self) -> Result<Vec<crate::UiInfo>, SamlError> {
        self.metadata().ui_info()
    }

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

impl super::SpMetadataConfig {
    /// Login and discovery information configured for publication.
    pub fn ui_info(&self) -> &crate::UiInfo {
        &self.ui_info
    }
}

impl super::IdpMetadataConfig {
    /// Login and discovery information configured for publication.
    pub fn ui_info(&self) -> &crate::UiInfo {
        &self.ui_info
    }
    /// Discovery suggestions configured for publication.
    pub fn disco_hints(&self) -> &crate::DiscoHints {
        &self.disco_hints
    }
}
