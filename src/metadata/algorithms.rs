use super::write::MetadataWriter;
use crate::constants::namespace;
use crate::error::SamlError;
use crate::xml::any_uri::{collapse_whitespace, is_absolute_uri_reference};
use crate::xml::protocol_element::SamlElement;

const NS: &str = "urn:oasis:names:tc:SAML:metadata:algsupport";

/// A signature or MAC algorithm the peer can verify.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigningMethod {
    /// XML Signature algorithm URI.
    pub algorithm: String,
    /// Smallest supported key in bits, inclusive.
    pub min_key_size: Option<u32>,
    /// Largest supported key in bits, inclusive.
    pub max_key_size: Option<u32>,
}

impl SigningMethod {
    /// Declare an algorithm without key size limits.
    pub fn new(algorithm: impl Into<String>) -> Self {
        Self {
            algorithm: algorithm.into(),
            min_key_size: None,
            max_key_size: None,
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        validate_uri(&self.algorithm)?;
        if self.min_key_size == Some(0)
            || self.max_key_size == Some(0)
            || matches!((self.min_key_size,self.max_key_size),(Some(min),Some(max)) if min > max)
        {
            return Err("SigningMethod requires positive, ordered key size limits");
        }
        Ok(())
    }
}

/// Verification capabilities declared in one metadata `Extensions` element.
/// Each list starts with the most preferred method. An empty list gives no
/// information. Unknown URIs remain in the list. Algorithm-specific child
/// elements are outside this model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmPreferences {
    /// Signature and MAC methods in preference order.
    pub signing_methods: Vec<SigningMethod>,
    /// Digest algorithm URIs in preference order.
    pub digest_methods: Vec<String>,
}

/// Separate declarations for an entity and its SSO roles.
/// Role declarations take precedence over entity declarations. Do not
/// combine the lists. Reading them does not change the local algorithm policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmSupport {
    /// Preferences on the entity itself.
    pub entity: AlgorithmPreferences,
    /// One entry per selected SSO role in document order, including roles
    /// without declarations.
    pub roles: Vec<AlgorithmPreferences>,
}

fn validate_uri(uri: &str) -> Result<(), &'static str> {
    if !is_absolute_uri_reference(uri) {
        return Err("Algorithm must be an absolute URI reference");
    }
    Ok(())
}

fn key_size(method: &SamlElement, name: &str) -> Result<Option<u32>, &'static str> {
    method
        .attr(name)
        .map(|s| {
            collapse_whitespace(s)
                .parse()
                .map_err(|_| "SigningMethod key size must fit in a positive u32")
        })
        .transpose()
}

impl AlgorithmPreferences {
    fn read(parent: &SamlElement) -> Result<Self, &'static str> {
        let mut preferences = Self::default();
        for method in parent
            .children
            .iter()
            .filter(|e| e.is(namespace::METADATA, "Extensions"))
            .flat_map(|e| &e.children)
        {
            if method.is(NS, "SigningMethod") {
                let signing = SigningMethod {
                    algorithm: collapse_whitespace(
                        method
                            .attr("Algorithm")
                            .ok_or("SigningMethod requires Algorithm")?,
                    ),
                    min_key_size: key_size(method, "MinKeySize")?,
                    max_key_size: key_size(method, "MaxKeySize")?,
                };
                signing.validate()?;
                preferences.signing_methods.push(signing);
            } else if method.is(NS, "DigestMethod") {
                let uri = collapse_whitespace(
                    method
                        .attr("Algorithm")
                        .ok_or("DigestMethod requires Algorithm")?,
                );
                validate_uri(&uri)?;
                preferences.digest_methods.push(uri);
            }
        }
        Ok(preferences)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.signing_methods.is_empty() && self.digest_methods.is_empty()
    }

    pub(super) fn write(&self, w: &mut MetadataWriter) -> Result<(), SamlError> {
        for method in &self.signing_methods {
            method
                .validate()
                .map_err(|e| SamlError::Invalid(e.into()))?;
            let min = method.min_key_size.map(|value| value.to_string());
            let max = method.max_key_size.map(|value| value.to_string());
            let mut attrs = vec![("xmlns:alg", NS), ("Algorithm", method.algorithm.as_str())];
            if let Some(value) = &min {
                attrs.push(("MinKeySize", value));
            }
            if let Some(value) = &max {
                attrs.push(("MaxKeySize", value));
            }
            w.empty("alg:SigningMethod", &attrs);
        }
        for digest in &self.digest_methods {
            validate_uri(digest).map_err(|e| SamlError::Invalid(e.into()))?;
            w.empty(
                "alg:DigestMethod",
                &[("xmlns:alg", NS), ("Algorithm", digest)],
            );
        }
        Ok(())
    }
}

impl AlgorithmSupport {
    pub(super) fn read<'a>(
        entity: &SamlElement,
        roles: impl Iterator<Item = &'a SamlElement>,
    ) -> Result<Self, &'static str> {
        if !entity.is(namespace::METADATA, "EntityDescriptor") {
            return Ok(Self::default());
        }
        Ok(Self {
            entity: AlgorithmPreferences::read(entity)?,
            roles: roles
                .map(AlgorithmPreferences::read)
                .collect::<Result<_, _>>()?,
        })
    }
}
