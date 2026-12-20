//! SAML 2.0 for service providers and identity providers.
//!
//! Start with [`ServiceProvider::builder`] or [`IdentityProvider::builder`].
//! Call `validation` on either builder to customize the [SP](SpValidationPolicy::default)
//! or [IdP](IdpValidationPolicy::default) validation defaults. See the
//! [integration guides](https://github.com/salasebas/saml-rs/tree/main/docs/guides) for complete flows.
//! The documented modules and crate-root re-exports form the supported API.
//!
//! # SP-initiated SSO
//!
//! Select an IdP with [`ServiceProvider::identity_provider`]. Keep the [`PendingAuthnRequest`]
//! in the browser's server-side session. Configure the request on [`Login`] and
//! the receiving URL on [`FinishLogin`]. For a custom [`SamlValidationContext`],
//! use [`ServiceProvider::finish_sso`].
//!
//! Pin the metadata signer independently of the document. Use
//! [`MetadataTrustPolicy::Unverified`] only for metadata authenticated elsewhere.
//! HTTP-POST SSO responses require a [`ReplayCache`]. Set
//! [`SamlValidationContext::with_replay_retention`] when timestamps give no expiry.
//!
//! ```no_run
//! use saml_rs::{AcsEndpoint, EndpointUrl, FormField, IdpDescriptor, ServiceProvider, SsoResponseBinding};
//! # fn run(
//! #     idp_metadata_xml: &str,
//! #     trusted_metadata_signers: &[saml_rs::CertificatePem],
//! #     form_fields: Vec<FormField>,
//! #     replay_cache: &mut dyn saml_rs::ReplayCache,
//! # ) -> Result<(), saml_rs::SamlError> {
//! let acs = EndpointUrl::try_new("https://sp.example.com/acs")?;
//! let sp = ServiceProvider::builder("https://sp.example.com/metadata")
//!     .acs_endpoint(AcsEndpoint::new(SsoResponseBinding::Post, acs.clone()))
//!     .build()?;
//! let idp = IdpDescriptor::from_signed_metadata(
//!     "https://idp.example.com/metadata", idp_metadata_xml, trusted_metadata_signers,
//! )?;
//! let provider = sp.identity_provider(&idp);
//! let started = provider.login().redirect()?;
//! let redirect_url = started.outbound.redirect_url()?;
//! # let _ = redirect_url;
//!
//! let session = provider.finish_login(&started.pending)
//!     .recipient_endpoint(acs)
//!     .post(form_fields, replay_cache)?;
//! let display_id = session.name_id_value();
//! # let _ = display_id;
//! # Ok(()) }
//! ```
//!
//! # Other flows
//!
//! - For unsolicited logins, use [`IdentityProviderPeer::accept_unsolicited_login`].
//! - To look up a configured peer by issuer at a shared URL, use
//!   [`IdentityProvider::receive_login`] for requests or
//!   [`ServiceProvider::accept_unsolicited_login`] for unsolicited POST responses.
//! - To answer a login request, see [`IdentityProvider::service_provider`]. Write the
//!   [common domain cookie](IdentityProvider::common_domain_cookie) separately.
//! - For browser or SOAP logout, see [`Logout`], [`ReceiveLogout`], [`RespondLogout`], and [`FinishLogout`].
//! - For asynchronous browser logout, see [`AsyncLogoutSupport`], [`AsyncLogout`], and [`ReceiveLogoutWithAsync`].
//! - For [HTTP-Artifact responses](LoginResponse::artifact), use
//!   [`IdentityProviderPeer::resolve_artifact`] over SOAP, then [`FinishLogin::artifact`].
//! - For identifier changes and termination, see [`ManageNameId`], [`ReceiveManageNameId`],
//!   [`RespondManageNameId`], and [`FinishManageNameId`]. Both roles support HTTP-Redirect.
//!   Only the IdP supports SOAP, which finishes with [`StartedNameIdManagement::finish`].
//! - To translate a persistent identifier for another SP, use
//!   [`IdentityProviderPeer::start_name_id_mapping`] and [`ServiceProviderPeer::answer_name_id_mapping`].
//!
//! See [profile coverage](https://github.com/salasebas/saml-rs/blob/main/docs/conformance/idp-sp-operational-modes.md#feature-matrix) for
//! supported bindings and exclusions. The crate does not claim conformance
//! to the IdP or SP operational mode.
//!
//! # Cargo features
//!
//! The default `crypto-bergshamra` feature selects RustCrypto. Disable defaults
//! to select `crypto-aws-lc` or `crypto-fips`. Without a provider, cryptographic
//! operations return [`SamlError::Unsupported`]. See [`XmlEncryptionPolicy`] for
//! encryption and RSA-v1.5 key transport.
//!
//! Enable `serde` to serialize and deserialize [`PendingAuthnRequestSnapshot`],
//! [`PendingLogoutRequestSnapshot`] and [`PendingManageNameIdRequestSnapshot`].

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
mod attribute_query;
pub use api::{
    check_paos_client_headers, PaosHttpResponse, PaosRequest, PendingPaosSso,
    PendingPaosSsoSnapshot, RefusedPaosRequest, StartPaosSso, StartedPaosSso,
};
pub use api::{AttributeAuthorityPeer, BoundAttributeQuery};
pub use attribute_query::{AttributeQuery, AttributeQueryOutcome};
pub use attribute_query::{MultiAttributeQuery, MultiAttributeQueryOutcome};
pub use metadata::AttributeAuthority;
mod binding;
pub mod browser;
pub mod config;
pub mod constants;
mod schema;
pub use schema::SchemaValidator;
mod crypto;
mod discovery;
mod discovery_service;
pub use discovery_service::DiscoveryService;
mod encrypted_elements;
mod entity;
pub mod error;
mod flow;
mod http_header;
mod idp;
mod logout;
mod mdq;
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

pub use api::BoundMultiAttributeQuery;
#[cfg(crypto)]
pub use api::{AssertionRetrieval, SigningIdentityProviderPeer, SigningServiceProviderPeer};
pub use api::{AsyncLogout, AsyncLogoutSupport, ReceiveLogoutWithAsync};
pub use api::{
    FinishLogin, FinishLogout, ForceAuthn, IdentityProvider, IdentityProviderBuilder,
    IdentityProviderPeer, IsPassive, IssuedAssertion, IssuedRequestArtifact,
    IssuedRequestArtifacts, Login, LoginResponse, Logout, ManageNameId, MessageDelivery,
    NameIdManagementRedirectReceipt, NameIdMappingRequest, ReceiveLogin, ReceiveLogout,
    ReceiveNameIdManagement, RequestArtifactResolution, RequestArtifactStore, RequestInitiation,
    ResolveArtifact, ResolveLoginRequest, ResolveUnsolicitedLogin, RespondLogout,
    RespondNameIdManagement, RespondSlo, RespondSso, ServiceProvider, ServiceProviderBuilder,
    ServiceProviderPeer, SsoAssertion, SsoAssertionLocation, SsoOutcome, StartNameIdManagement,
    StartSlo, StartSso, StartedNameIdMapping,
};
pub use api::{FinishManageNameId, ReceiveManageNameId, RespondManageNameId};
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
    MetadataAggregate, MetadataTrustPolicy, NameIdCreationPolicy, NameIdFormat,
    NameIdFormatSelection, Passphrase, PeerEncryptionMethods, PrivateKeyPem,
    ResponseSignaturePolicy, Rsa15KeyTransportPolicy, SignatureAlgorithm, SpConfig,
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
    SignatureVerificationReason, SpResolutionReason, SubjectConfirmationReason, TimeWindowField,
};
pub use flow::MessageAuthentication;
pub use http_header::HttpHeader;
pub use mdq::{MdqFederation, MdqResolver};
pub use metadata::{
    AdditionalMetadataLocation, ContactPerson, ContactType, DiscoHints, EntityAttributes,
    LocalizedValue, Logo, MetadataDeadlines, MetadataLifetime, MetadataScope, Organization,
    RoleDescription, SubjectIdRequirement, UiInfo,
};
pub use model::AttributesInFormat;
pub use model::AuthnContextCandidate;
pub use model::{
    AssertionId, Attribute, AttributeNameFormat, AttributeScopePolicy, AttributeValue, Attributes,
    AudienceRestriction, AuthnContext, AuthnContextComparison, AuthnContextReference,
    AuthnContextReferenceKind, AuthnContextStrengths, AuthnRequest, AuthnRequestRefusalReason,
    AuthnStatement, ClockSkew, ExtensionElement, IdpEntry, IdpLogoutAction, InMemoryReplayCache,
    LogoutCompleted, LogoutRequest, LogoutRequestRefusalReason, LogoutResponse, LogoutSubject,
    MessageId, NameId, NameIdCreationRequest, NameIdPolicy, OutstandingLogout, PairwiseId,
    Received, RefusedAuthnRequest, RefusedLogoutRequest, RelayState, ReplayCache, ReplayKey,
    ReplayPolicy, RequestAgePolicy, RequestedAuthnContext, RequestedSubject,
    RequestedSubjectIdentifier, SamlInstant, SamlValidationContext, ScopedAttributeViolation,
    Scoping, SessionIndex, SsoResponse, SsoSession, Status, StatusMessage, StructuredValue,
    SubjectConfirmation, SubjectId, SubjectLocality, SubordinateStatusCode, TopLevelStatusCode,
    VerifiedXmlSignature, VerifiedXmlSignatureCoverage, MAX_RECEIVED_RELAY_STATE_BYTES,
    MAX_RELAY_STATE_BYTES,
};
pub use name_id_management::{
    ManageNameIdRequest, ManageNameIdResponse, NameIdChange, NameIdManagementReceipt,
    NameIdManagementRefusal, RefusedNameIdManagement, StartedNameIdManagement,
};
pub use soap::{
    MessageConfidentiality, MessageIntegrity, PartyAuthentication, ReceivedSoapFaultCode,
    SoapBodyElement, SoapChannel, SoapFault, SoapFaultCode, SoapRequest, SoapResponse,
};
