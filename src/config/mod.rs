//! Typed configuration building blocks for high-level SAML APIs.

mod algorithms;
mod builders;
mod credentials;
mod descriptors;
#[cfg(crypto)]
mod encryption;
mod entity_setting;
mod metadata_signature_shape;
mod metadata_trust;
mod paos;
mod policies;
mod provider;

pub use crate::xml::XmlLimits;
pub use algorithms::{
    DataEncryptionAlgorithm, DigestAlgorithm, KeyEncryptionAlgorithm, MaskGenerationFunction,
    NameIdFormat, SignatureAlgorithm, TransformAlgorithm,
};
pub use builders::{IdpConfig, IdpConfigBuilder, SpConfig, SpConfigBuilder};
pub use credentials::{
    CertificatePem, Credentials, HmacSecret, Passphrase, PrivateKeyPem, X509Credential,
};
pub(crate) use descriptors::validate_entity_id_syntax;
pub use descriptors::{
    ArtifactResolutionService, EntityId, IdpDescriptor, IdpMetadataConfig, ManageNameIdService,
    MetadataAggregate, NameIdFormatSelection, SpDescriptor, SpMetadataConfig,
};
pub(crate) use metadata_signature_shape::MetadataSignatureScope;
pub(crate) use metadata_trust::ensure_metadata_trust;
pub use metadata_trust::MetadataTrustPolicy;
pub(crate) use policies::AssertionElementEncryption;
pub use policies::{
    AlgorithmPolicy, AssertionEncryptionPolicy, AssertionSignaturePolicy,
    AttributeEncryptionPolicy, AudienceValidationPolicy, AuthnRequestSigningPolicy,
    AuthnRequestValidationPolicy, CbcDecryptionPolicy, IdentifierEncryptionPolicy,
    IdpValidationPolicy, NameIdCreationPolicy, PeerEncryptionMethods, ResponseSignaturePolicy,
    Rsa15KeyTransportPolicy, SpValidationPolicy, TemplatePolicy, XmlEncryptionPolicy, XmlPolicy,
    XmlSignatureProfile,
};
