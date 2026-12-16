//! SAML 2.0 for service providers and identity providers.
//!
//! Build a [`ServiceProvider`] from [`SpConfig`] or an [`IdentityProvider`] from
//! [`IdpConfig`]. Start with the [SP](SpValidationPolicy::default) or
//! [IdP](IdpValidationPolicy::default) validation defaults. See the
//! [integration guides](https://samlrs.vercel.app) for complete flows.
//! The documented modules and crate-root re-exports form the supported API.
//!
//! ```
//! use saml_rs::{AcsEndpoint, EntityId, SpConfig};
//!
//! # fn main() -> Result<(), saml_rs::SamlError> {
//! # if cfg!(not(crypto)) { return Ok(()); }
//! let config = SpConfig::builder(
//!     EntityId::try_new("https://sp.example.com/metadata")?,
//!     AcsEndpoint::post("https://sp.example.com/acs")?,
//! ).build()?;
//!
//! assert_eq!(config.entity_id().as_str(), "https://sp.example.com/metadata");
//! # Ok(()) }
//! ```
//!
//! # SP-initiated SSO
//!
//! [`ServiceProvider::start_sso`] creates the browser action and [`PendingAuthnRequest`].
//! Store the pending value and pass it back to [`ServiceProvider::finish_sso`] when the
//! ACS endpoint receives the SAML response.
//!
//! Pin the metadata signer independently of the document. Use
//! [`MetadataTrustPolicy::Unverified`] only for metadata authenticated elsewhere.
//! HTTP-POST SSO responses require a [`ReplayCache`]. Set
//! [`SamlValidationContext::with_replay_retention`] when timestamps give no expiry.
//!
//! ```no_run
//! use saml_rs::{
//!     AcsEndpoint, EntityId, FormField, IdpDescriptor, Inbound,
//!     MetadataTrustPolicy, ReplayPolicy, SamlValidationContext, ServiceProvider, SpConfig,
//!     StartSso,
//! };
//! use std::time::SystemTime;
//!
//! # fn run(
//! #     idp_metadata_xml: &str,
//! #     trusted_metadata_signers: &[saml_rs::CertificatePem],
//! #     form_fields: Vec<FormField>,
//! #     replay_cache: &mut dyn saml_rs::ReplayCache,
//! # ) -> Result<(), saml_rs::SamlError> {
//! let sp = ServiceProvider::new(
//!     SpConfig::builder(
//!         EntityId::try_new("https://sp.example.com/metadata")?,
//!         AcsEndpoint::post("https://sp.example.com/acs")?,
//!     ).build()?,
//! );
//! let idp = IdpDescriptor::from_metadata_xml(
//!     EntityId::try_new("https://idp.example.com/metadata")?,
//!     idp_metadata_xml,
//!     MetadataTrustPolicy::RequireSignature {
//!         trusted_certificates: trusted_metadata_signers,
//!     },
//! )?;
//!
//! let started = sp.start_sso(&idp, StartSso::redirect())?;
//! let redirect_url = started.outbound.redirect_url()?;
//! # let _ = redirect_url;
//!
//! let validation = SamlValidationContext::new(
//!     SystemTime::now(),
//!     ReplayPolicy::RequireCache(replay_cache),
//! );
//! let session = sp.finish_sso(
//!     &idp,
//!     &started.pending,
//!     Inbound::post(form_fields),
//!     validation,
//! )?;
//! let name_id = session.name_id().map(saml_rs::NameId::value);
//! # let _ = name_id;
//! # Ok(()) }
//! ```
//!
//! # Other flows
//!
//! - For IdP-initiated SSO, opt in with [`ServiceProvider::accept_unsolicited_sso`].
//! - To answer a login request, see the [`IdentityProvider`] example.
//!   Write the [common domain cookie](IdentityProvider::common_domain_cookie) separately.
//! - For logout, see [`LogoutSubject`]. Both roles support HTTP-Redirect, HTTP-POST,
//!   HTTP-POST-SimpleSign and SOAP. See [`ServiceProvider::receive_slo`] for
//!   authentication and expiry rules.
//! - For HTTP-Artifact responses, use [`IdentityProvider::respond_sso_artifact`] or
//!   [`IdentityProvider::initiate_sso_artifact`]. Resolve the [`DeliveredArtifact`]
//!   with [`ServiceProvider::resolve_artifact`] over SOAP, then pass [`Inbound::artifact`]
//!   to the SSO method.
//! - Both roles support [name identifier management over HTTP-Redirect](ServiceProvider::start_name_id_management_redirect).
//!   Only the IdP supports [SOAP name identifier management](IdentityProvider::start_name_id_management).
//!
//! Artifact resolution and name identifier management do not imply conformance
//! to the IdP or SP operational mode.
//!
//! ## Unsupported profiles
//!
//! - HTTP-Artifact delivery of an `<AuthnRequest>` or a logout message
//! - SOAP name identifier management at the service provider
//! - SAML query protocols
//! - Name identifier mapping
//! - Other SOAP profiles
//! - Metadata federation
//! - Enhanced Client/Proxy SSO and its PAOS binding
//!
//! # Cargo features
//!
//! XML cryptography (XML-DSig sign/verify with anti-wrapping, XML-Enc, detached
//! message signatures) is delegated to `bergshamra`. The default
//! `crypto-bergshamra` feature selects RustCrypto; applications
//! can instead select `crypto-aws-lc` or `crypto-fips` with default features
//! disabled. Configure assertion, `<EncryptedID>`, and `<EncryptedAttribute>`
//! encryption and RSA-v1.5 key-transport decryption through
//! [`XmlEncryptionPolicy`].
//! Disable default features to build the crypto-free protocol layer; crypto
//! operations then fail closed with [`SamlError::Unsupported`].
//!
//! The `serde` feature, off by default, implements `Serialize` and
//! `Deserialize` for [`PendingAuthnRequestSnapshot`],
//! [`PendingLogoutRequestSnapshot`], and [`PendingManageNameIdRequestSnapshot`],
//! so you can keep pending state in a session store as JSON.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), warn(clippy::wildcard_enum_match_arm))]
#![cfg_attr(not(test), warn(clippy::disallowed_methods))]

#[cfg(test)]
extern crate self as saml_rs;

#[cfg(any(
    all(feature = "crypto-rustcrypto", feature = "crypto-aws-lc"),
    all(feature = "crypto-rustcrypto", feature = "crypto-fips"),
    all(feature = "crypto-aws-lc", feature = "crypto-fips")
))]
compile_error!(
    "crypto-rustcrypto, crypto-aws-lc, and crypto-fips are mutually exclusive; select exactly one"
);

#[cfg(all(
    any(
        feature = "crypto-legacy-algorithms",
        feature = "crypto-post-quantum",
        feature = "crypto-pkcs11"
    ),
    not(any(
        feature = "crypto-rustcrypto",
        feature = "crypto-aws-lc",
        feature = "crypto-fips"
    ))
))]
compile_error!(
    "crypto capability features require one provider: crypto-rustcrypto, crypto-aws-lc, or crypto-fips"
);

mod api;
mod artifact;
mod assertion_acceptance;
mod binding;
pub mod browser;
pub mod config;
pub mod constants;
mod schema;
pub use schema::SchemaValidator;
mod crypto;
mod discovery;
mod encrypted_elements;
mod entity;
pub mod error;
mod flow;
mod http_header;
mod idp;
mod logout;
pub mod metadata;
pub mod model;
mod name_id_management;
mod soap;
mod sp;
mod util;
mod validator;
mod xml;

#[cfg(test)]
mod tests;

pub use api::{
    ForceAuthn, IdentityProvider, IsPassive, MessageDelivery, NameIdManagementRedirectReceipt,
    ReceiveNameIdManagement, RespondNameIdManagement, RespondSlo, RespondSso, ServiceProvider,
    SsoAssertion, SsoAssertionLocation, SsoOutcome, StartNameIdManagement, StartSlo, StartSso,
};
pub use artifact::{
    AnsweredArtifact, Artifact, ArtifactChannelRequirement, ArtifactRelease, ArtifactResolution,
    ArtifactStore, ArtifactWithheld, IssuedArtifact, IssuedArtifacts, ResolvedProtocolMessage,
};
pub use browser::{
    AcsEndpoint, ArtifactDelivery, DeliveredArtifact, EndpointUrl, FormField, Inbound,
    LogoutBinding, NameIdManagementBinding, Outbound, OutboundDelivery, Pending,
    PendingAuthnRequest, PendingAuthnRequestSnapshot, PendingLogoutRequest,
    PendingLogoutRequestSnapshot, PendingManageNameIdRequest, PendingManageNameIdRequestSnapshot,
    PostForm, PostMessage, RedirectMessage, SloEndpoint, SoapMessage, SsoEndpoint,
    SsoRequestBinding, SsoResponseBinding, Started,
};
pub use config::{
    AlgorithmPolicy, ArtifactResolutionService, AssertionEncryptionPolicy,
    AssertionSignaturePolicy, AttributeEncryptionPolicy, AudienceValidationPolicy,
    AuthnRequestSigningPolicy, AuthnRequestValidationPolicy, CbcDecryptionPolicy, CertificatePem,
    Credentials, DataEncryptionAlgorithm, DigestAlgorithm, EntityId, HmacSecret,
    IdentifierEncryptionPolicy, IdpConfig, IdpConfigBuilder, IdpDescriptor, IdpMetadataConfig,
    IdpValidationPolicy, KeyEncryptionAlgorithm, ManageNameIdService, MaskGenerationFunction,
    MetadataAggregate, MetadataTrustPolicy, NameIdCreationPolicy, NameIdFormat, Passphrase,
    PrivateKeyPem, ResponseSignaturePolicy, Rsa15KeyTransportPolicy, SignatureAlgorithm, SpConfig,
    SpConfigBuilder, SpDescriptor, SpMetadataConfig, SpValidationPolicy, TemplatePolicy,
    TransformAlgorithm, X509Credential, XmlEncryptionPolicy, XmlLimits, XmlPolicy,
    XmlSignatureProfile,
};
#[cfg(crypto)]
pub use crypto::{
    crypto_provider_info, initialize_crypto_provider, CryptoFipsStatus, CryptoProvider,
    CryptoProviderInfo,
};
pub use discovery::{CommonDomainCookie, CommonDomainCookieLifetime, RememberIdentityProvider};
pub use error::{
    IdpResolutionReason, ReferenceResolutionReason, ResourceLimit, RootValidUntilReason, SamlError,
    SignatureVerificationReason, SubjectConfirmationReason, TimeWindowField,
};
pub use flow::MessageAuthentication;
pub use http_header::HttpHeader;
pub use metadata::{
    ContactPerson, ContactType, EntityAttributes, LocalizedValue, MetadataLifetime, MetadataScope,
    Organization, SubjectIdRequirement,
};
pub use model::{
    AssertionId, Attribute, AttributeNameFormat, AttributeScopePolicy, AttributeValue, Attributes,
    AudienceRestriction, AuthnContext, AuthnContextComparison, AuthnContextReference,
    AuthnContextReferenceKind, AuthnContextStrengths, AuthnRequest, AuthnRequestRefusalReason,
    AuthnStatement, ClockSkew, ExtensionElement, IdpLogoutAction, InMemoryReplayCache,
    LogoutCompleted, LogoutRequest, LogoutRequestRefusalReason, LogoutResponse, LogoutSubject,
    MessageId, NameId, NameIdCreationRequest, NameIdPolicy, OutstandingLogout, PairwiseId,
    Received, RefusedAuthnRequest, RefusedLogoutRequest, RelayState, ReplayCache, ReplayKey,
    ReplayPolicy, RequestAgePolicy, RequestedAuthnContext, RequestedSubject,
    RequestedSubjectIdentifier, SamlInstant, SamlValidationContext, ScopedAttributeViolation,
    SessionIndex, SsoResponse, SsoSession, Status, StatusMessage, StructuredValue,
    SubjectConfirmation, SubjectId, SubjectLocality, SubordinateStatusCode, TopLevelStatusCode,
    VerifiedXmlSignature, VerifiedXmlSignatureCoverage, MAX_RECEIVED_RELAY_STATE_BYTES,
    MAX_RELAY_STATE_BYTES,
};
pub use name_id_management::{
    ManageNameIdRequest, ManageNameIdResponse, NameIdChange, NameIdManagementReceipt,
    NameIdManagementRefusal, RefusedNameIdManagement, StartedNameIdManagement,
};
pub use soap::{
    MessageConfidentiality, MessageIntegrity, PartyAuthentication, SoapBodyElement, SoapChannel,
    SoapFault, SoapFaultCode, SoapRequest, SoapResponse,
};
