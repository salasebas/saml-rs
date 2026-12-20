use crate::error::SamlError;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::dom::is_xml_whitespace_char;
use core::str::FromStr;

const MAX_ENTITY_ID_CHARACTERS: usize = 1024;

/// SAML entity ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityId(String);

impl EntityId {
    pub(crate) fn into_string(self) -> String {
        self.0
    }

    /// Wrap an entity ID.
    ///
    /// Any value with a non-whitespace character is accepted, so this also
    /// names a peer whose entity ID is not a URI, such as `idp.example.com`.
    /// A provider's own entity ID must be an absolute URI reference of at most
    /// 1024 characters with collapsed whitespace; building an `SpConfig` or
    /// `IdpConfig` checks that.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the entity ID has no character
    /// other than XML whitespace: space, tab, carriage return, or line feed.
    pub fn try_new(value: impl Into<String>) -> Result<Self, SamlError> {
        let value = value.into();
        if value.chars().all(is_xml_whitespace_char) {
            return Err(SamlError::Invalid("entity ID must not be empty".into()));
        }
        Ok(Self(value))
    }

    /// Borrow the entity ID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for EntityId {
    type Err = SamlError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for EntityId {
    type Error = SamlError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<String> for EntityId {
    type Error = SamlError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

pub(crate) fn validate_entity_id_syntax(value: &str) -> Result<(), SamlError> {
    if value.chars().count() > MAX_ENTITY_ID_CHARACTERS
        || !is_absolute_uri_reference(value)
        || collapse_whitespace(value) != value
    {
        return Err(SamlError::Invalid(format!(
            "an entity ID must be an absolute URI reference of at most {MAX_ENTITY_ID_CHARACTERS} characters with collapsed whitespace"
        )));
    }
    Ok(())
}
