//! `saml-rs` - SAML 2.0 Service Provider and Identity Provider support.
//!
//! # Start here
//!
//! Guides are at <https://samlrs.vercel.app>.
//!
//! Start new browser SSO/SLO integrations with [`ServiceProvider`] or
//! [`IdentityProvider`]. Each one holds the local role's config, accepts peer
//! metadata through typed descriptors, and returns pending transaction values
//! that callers can store with browser session state.
//!
//! The SP and IdP config builders use [`SpValidationPolicy::default`] and
//! [`IdpValidationPolicy::default`], respectively. To customize validation,
//! start from the role default and assign the field you want to change.
//!
//! HTTP-POST SSO responses require a caller-owned replay cache.
//! Pass [`ReplayPolicy::RequireCache`] with a caller-owned [`ReplayCache`] in the
//! [`SamlValidationContext`] for [`ServiceProvider::finish_sso`] or
//! [`ServiceProvider::accept_unsolicited_sso`].
//! Set [`SamlValidationContext::with_replay_retention`] when protocol timestamps
//! do not provide an expiry.
//!
//! ```
//! use saml_rs::{AcsEndpoint, EntityId, SpConfig};
//!
//! # fn main() -> Result<(), saml_rs::SamlError> {
//! # if cfg!(not(crypto)) { return Ok(()); }
//! let config = SpConfig::builder(EntityId::try_new("https://sp.example.com/metadata")?, AcsEndpoint::post("https://sp.example.com/acs")?)
//!     .build()?;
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
//!     SpConfig::builder(EntityId::try_new("https://sp.example.com/metadata")?, AcsEndpoint::post("https://sp.example.com/acs")?)
//!         .build()?,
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
//! [`SsoSession::verified_xml_signatures`] preserves structured evidence for
//! each successfully verified embedded XML signature that covers the Response
//! root or consumed Assertion. Its exact algorithm URI comes from the same
//! verifier-owned signature node as the successful verdict.
//! [`SsoSession::binding_signature_algorithm_uri`] reports the `SigAlg` of a
//! verified HTTP-POST-SimpleSign signature, which travels next to the message
//! instead of inside the XML. Neither accessor imposes an application
//! algorithm allowlist.
//!
//! # IdP-initiated SSO
//!
//! Use [`ServiceProvider::accept_unsolicited_sso`] for IdP-initiated responses. This
//! method is separate from `finish_sso` so unsolicited responses are an explicit
//! caller choice rather than a missing pending request.
//!
//! ```no_run
//! use saml_rs::{FormField, IdpDescriptor, Inbound, ReplayPolicy, SamlValidationContext, ServiceProvider};
//! use std::time::SystemTime;
//!
//! # fn accept(
//! #     sp: &ServiceProvider,
//! #     idp: &IdpDescriptor,
//! #     form_fields: Vec<FormField>,
//! #     replay_cache: &mut dyn saml_rs::ReplayCache,
//! # ) -> Result<(), saml_rs::SamlError> {
//! let validation = SamlValidationContext::new(
//!     SystemTime::now(),
//!     ReplayPolicy::RequireCache(replay_cache),
//! );
//! let session = sp.accept_unsolicited_sso(
//!     idp,
//!     Inbound::post(form_fields),
//!     validation,
//! )?;
//! let issuer = session.issuer().as_str();
//! # let _ = issuer;
//! # Ok(()) }
//! ```
//!
//! # Identity Provider flows
//!
//! [`IdentityProvider::receive_sso`] parses an SP `AuthnRequest`; [`IdentityProvider::respond_sso`]
//! returns the typed browser response. An [`SsoAssertion`] answers with a
//! successful response, and [`SsoOutcome::Failure`] with an error status and no
//! assertion. [`RespondSso`] says how the IdP delivers the response.
//!
//! ```no_run
//! use saml_rs::{
//!     FormField, IdentityProvider, Inbound, NameId, NameIdFormat, ReplayPolicy, RespondSso,
//!     SamlValidationContext, SpDescriptor, SsoAssertion,
//! };
//! use std::time::SystemTime;
//!
//! # fn respond(
//! #     idp: &IdentityProvider,
//! #     sp: &SpDescriptor,
//! #     request_fields: Vec<FormField>,
//! # ) -> Result<(), saml_rs::SamlError> {
//! let validation = SamlValidationContext::new(
//!     SystemTime::now(),
//!     ReplayPolicy::NoCache,
//! );
//! let request = idp.receive_sso(
//!     sp,
//!     Inbound::post(request_fields),
//!     validation,
//! )?;
//! let response = idp.respond_sso(
//!     sp,
//!     &request,
//!     SsoAssertion::new(
//!         NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress),
//!         SystemTime::now(),
//!     ),
//!     RespondSso::post(),
//! )?;
//! let form = response.post_form()?;
//! # let _ = form;
//! # Ok(()) }
//! ```
//!
//! [`IdentityProvider::common_domain_cookie`] returns the `_saml_idp` cookie
//! for the caller to write after authentication.
//! [`IdentityProvider::respond_sso`] does not write that cookie, and a service
//! provider has no method for it.
//!
//! # Single Logout
//!
//! Typed SLO uses the same pattern: start with a [`LogoutSubject`], store the
//! returned [`PendingLogoutRequest`], and finish only with the matching
//! [`LogoutResponse`]. Receiving and responding to peer-initiated logout uses
//! [`Received<LogoutRequest>`] instead of free-form request ID strings.
//! Inbound LogoutRequest messages require a UTC `IssueInstant`, but saml-rs
//! applies no maximum age by default. Use
//! [`SamlValidationContext::with_logout_request_fallback_max_age`] for
//! requests without `NotOnOrAfter`. Optional UTC
//! `NotOnOrAfter` values are rejected at their skew-adjusted exclusive
//! deadline as a fail-closed saml-rs policy, not an OASIS receiver `MUST`.
//! A new [`SamlValidationContext`] allows five minutes of skew on that
//! deadline. [`ClockSkew::strict`] keeps the tolerance at zero, and replay
//! storage uses the same effective deadline when it is present.
//!
//! [`StartSlo::soap`] and [`RespondSlo::soap`] run the same four calls over
//! SOAP. [`Outbound::soap_request`] is the envelope the deployment POSTs, and
//! [`Inbound::soap`] reads the envelope that comes back. Each SOAP
//! logout message saml-rs writes carries an XML signature and no RelayState.
//! A received one must be signed, unless the [`SoapChannel`] passed to
//! [`Inbound::soap`] attests that the deployment mutually authenticated the
//! peer.
//!
//! ```no_run
//! use saml_rs::{
//!     FormField, IdpDescriptor, Inbound, ReplayPolicy, SamlValidationContext, ServiceProvider,
//!     SsoSession, StartSlo,
//! };
//! use std::time::SystemTime;
//!
//! # fn logout(
//! #     sp: &ServiceProvider,
//! #     idp: &IdpDescriptor,
//! #     session: &SsoSession,
//! #     response_fields: Vec<FormField>,
//! # ) -> Result<(), saml_rs::SamlError> {
//! if let Some(subject) = session.logout_subject() {
//!     let started = sp.start_slo(idp, &subject, StartSlo::post())?;
//!     let validation = SamlValidationContext::new(
//!         SystemTime::now(),
//!         ReplayPolicy::NoCache,
//!     );
//!     let completed = sp.finish_slo(
//!         idp,
//!         &started.pending,
//!         Inbound::post(response_fields),
//!         validation,
//!     )?;
//!     let peer = completed.peer_entity_id().as_str();
//!     # let _ = peer;
//! }
//! # Ok(()) }
//! ```
//!
//! # Compile-time flow boundaries
//!
//! SSO and SLO pending values are different types. A logout pending value cannot
//! be used to finish Web SSO:
//!
//! ```compile_fail
//! use saml_rs::{
//!     IdpDescriptor, Inbound, PendingLogoutRequest, SamlValidationContext, ServiceProvider,
//!     SsoResponse,
//! };
//!
//! fn wrong(
//!     sp: &ServiceProvider,
//!     idp: &IdpDescriptor,
//!     pending: &PendingLogoutRequest,
//!     input: Inbound<SsoResponse>,
//!     validation: SamlValidationContext<'_>,
//! ) -> Result<(), saml_rs::SamlError> {
//!     let _ = sp.finish_sso(idp, pending, input, validation)?;
//!     Ok(())
//! }
//! ```
//!
//! SLO responses are correlated through [`Received<LogoutRequest>`], not
//! arbitrary request ID strings:
//!
//! ```compile_fail
//! use saml_rs::{IdentityProvider, RespondSlo, SpDescriptor, Status};
//!
//! fn wrong(
//!     idp: &IdentityProvider,
//!     sp: &SpDescriptor,
//!     request_id: &str,
//! ) -> Result<(), saml_rs::SamlError> {
//!     let _ = idp.respond_slo(sp, request_id, &Status::success(), RespondSlo::post())?;
//!     Ok(())
//! }
//! ```
//!
//! # Metadata trust
//!
//! Pin the metadata publisher's certificate independently of the document and
//! import with [`MetadataTrustPolicy::RequireSignature`]. If your application
//! authenticates the document through another trusted channel, such as a locally
//! provisioned file, [`MetadataTrustPolicy::Unverified`] skips signature
//! verification.
//! [`MetadataTrustPolicy::RequireSignatureAllowingInclusiveCanonicalization`]
//! also accepts inclusive Canonical XML 1.0 and 1.1 reference transforms, with
//! or without comments. Both signature policies reject MD5 and RIPEMD-160
//! signatures and RSA keys shorter than 2048 bits.
//! [`MetadataTrustPolicy::RequireSignatureAllowingWeakAlgorithms`] accepts them
//! when the provider supports them.
//! For scope authorization, pin the certificate of a trusted third-party
//! registration authority and import with
//! [`MetadataTrustPolicy::RequireRegistrationAuthoritySignature`]. Use the
//! descriptor with [`SsoSession::scoped_attribute_violations`].
//! The policy checks who signed the metadata. It does not read the registrar
//! that the metadata names, which [`IdpDescriptor::registration_authority`]
//! returns.
//!
//! The documented modules and crate-root re-exports are the supported public API.
//!
//! # Artifact resolution
//!
//! [`IdentityProvider::issue_artifact`] stores a protocol message for one service
//! provider in an [`ArtifactStore`] (such as the in-memory [`IssuedArtifacts`]
//! or a shared store across clustered identity provider nodes).
//! [`IdentityProvider::answer_artifact_resolve`] returns that message in
//! `ArtifactResponse` only when the presenter is that provider and the store
//! atomically consumes the entry.
//! [`ServiceProvider::resolve_artifact`] sends `ArtifactResolve` to the identity
//! provider's `ArtifactResolutionService`, and [`ArtifactResolution::finish`]
//! reads the message back. The deployment POSTs the SOAP envelope with
//! [`SoapRequest::headers`] and answers with [`SoapResponse::headers`], or
//! with a [`SoapFault`] when SOAP processing fails. The
//! service provider stores each artifact it resolves in its
//! [`ReplayCache`], like the message IDs it receives. This does not claim the
//! IdP or SP operational mode.
//!
//! # HTTP-Artifact response
//!
//! [`IdentityProvider::respond_sso_artifact`] and
//! [`IdentityProvider::initiate_sso_artifact`] store a Web SSO `<Response>` and
//! return the browser action that carries its artifact. The service provider
//! reads the artifact with [`DeliveredArtifact`], resolves it with
//! [`ServiceProvider::resolve_artifact`], and passes [`Inbound::artifact`] to
//! [`ServiceProvider::finish_sso`] or [`ServiceProvider::accept_unsolicited_sso`]. An
//! `<AuthnRequest>` is not delivered as an artifact.
//!
//! # Name identifier management
//!
//! An identity provider that publishes a SOAP `ManageNameIDService` changes
//! or ends a principal's identifier at a service provider with
//! [`IdentityProvider::start_name_id_management`] and
//! [`StartedNameIdManagement::finish`]. It answers a service provider's
//! request with [`IdentityProvider::receive_name_id_management`] and
//! [`IdentityProvider::respond_name_id_management`]. The service provider has no
//! SOAP name identifier management.
//!
//! Over HTTP-Redirect, both roles publish a `ManageNameIDService` and use
//! `start_name_id_management_redirect`, `receive_name_id_management_redirect`,
//! `respond_name_id_management_redirect`, and
//! `finish_name_id_management_redirect`, for example
//! [`ServiceProvider::start_name_id_management_redirect`]. This does not claim the IdP
//! or SP operational mode.
//!
//! # Profile coverage
//!
//! [`ServiceProvider`] and [`IdentityProvider`] support browser Web SSO and
//! metadata-driven setup. Both roles support Single Logout over HTTP-Redirect,
//! HTTP-POST, and HTTP-POST-SimpleSign, and name identifier management over
//! HTTP-Redirect.
//!
//! ## Supported SOAP exchanges
//!
//! - Artifact resolution
//! - Single Logout at both the identity provider and the service provider
//! - Name identifier management at the identity provider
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
//! To request support for a profile, open an issue with the profile, binding,
//! peer product, and a minimal expected flow.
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
