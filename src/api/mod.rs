//! Typed high-level API contract for `saml-rs`.
//!
//! ```compile_fail
//! use saml_rs::{
//!     AuthnRequest, NameId, Received, RespondSso, ServiceProvider, SpDescriptor, SsoAssertion,
//! };
//!
//! let sp: ServiceProvider = unreachable!();
//! let peer: SpDescriptor = unreachable!();
//! let request: Received<AuthnRequest> = unreachable!();
//! let name_id: NameId = unreachable!();
//!
//! let _ = sp.respond_sso(&peer, &request, SsoAssertion::new(name_id, std::time::SystemTime::now()), RespondSso::post());
//! ```
//!
//! ```compile_fail
//! use saml_rs::{IdentityProvider, IdpDescriptor, StartSso};
//!
//! let idp: IdentityProvider = unreachable!();
//! let peer: IdpDescriptor = unreachable!();
//!
//! let _ = idp.start_sso(&peer, StartSso::post());
//! ```
//!
//! `respond_sso_artifact` stores the response and takes `RespondSso<ArtifactDelivery>`.
//! `respond_sso` takes `RespondSso<MessageDelivery>`.
//!
//! ```compile_fail
//! use saml_rs::{
//!     ArtifactDelivery, AuthnRequest, IdentityProvider, NameId, Received, RespondSso,
//!     SpDescriptor, SsoAssertion,
//! };
//!
//! let idp: IdentityProvider = unreachable!();
//! let peer: SpDescriptor = unreachable!();
//! let request: Received<AuthnRequest> = unreachable!();
//! let name_id: NameId = unreachable!();
//!
//! let options = RespondSso::artifact(ArtifactDelivery::redirect(0));
//! let _ = idp.respond_sso(&peer, &request, SsoAssertion::new(name_id, std::time::SystemTime::now()), options);
//! ```
//!
//! ```compile_fail
//! use saml_rs::{
//!     AuthnRequest, IdentityProvider, IssuedArtifacts, NameId, Received, RespondSso, SpDescriptor,
//!     SsoAssertion,
//! };
//!
//! let idp: IdentityProvider = unreachable!();
//! let peer: SpDescriptor = unreachable!();
//! let request: Received<AuthnRequest> = unreachable!();
//! let name_id: NameId = unreachable!();
//! let mut issued = IssuedArtifacts::expire_after(std::time::Duration::from_secs(60));
//! let assertion = SsoAssertion::new(name_id, std::time::SystemTime::now());
//!
//! let _ = idp.respond_sso_artifact(&peer, &request, assertion, RespondSso::post(), &mut issued);
//! ```
//!
//! ```compile_fail
//! use saml_rs::{CommonDomainCookieLifetime, RememberIdentityProvider, ServiceProvider};
//!
//! let sp: ServiceProvider = unreachable!();
//! let _ = sp.common_domain_cookie(RememberIdentityProvider::new(
//!     "example.org",
//!     CommonDomainCookieLifetime::Session,
//! ));
//! ```
//!
//! Name identifier management over SOAP is an identity-provider operation.
//! The service provider cannot send or answer it.
//!
//! ```compile_fail
//! use saml_rs::{
//!     NameId, NameIdChange, ServiceProvider, SoapChannel, SpDescriptor, IdentifierEncryptionPolicy,
//! };
//!
//! let sp: ServiceProvider = unreachable!();
//! let peer: SpDescriptor = unreachable!();
//! let name_id: NameId = unreachable!();
//! let channel: SoapChannel = unreachable!();
//!
//! let _ = sp.start_name_id_management(
//!     &peer,
//!     &name_id,
//!     &NameIdChange::Terminate,
//!     IdentifierEncryptionPolicy::PlaintextIdentifiers,
//!     channel,
//! );
//! ```
//!
//! ```compile_fail
//! use saml_rs::{SamlValidationContext, ServiceProvider, SoapChannel, SpDescriptor};
//!
//! let sp: ServiceProvider = unreachable!();
//! let peer: SpDescriptor = unreachable!();
//! let channel: SoapChannel = unreachable!();
//! let validation: SamlValidationContext<'static> = unreachable!();
//!
//! let _ = sp.receive_name_id_management(&peer, "", channel, validation);
//! ```

mod artifact;
mod assertion_uri;
mod attribute_query;
mod request_artifact;
pub use request_artifact::{
    IssuedRequestArtifact, IssuedRequestArtifacts, RequestArtifactResolution, RequestArtifactStore,
};
mod clock;
mod idp;
mod login;
mod login_artifact;
mod login_config;
mod login_resolution;
mod login_response;
mod logout;
mod logout_async;
mod name_id_management;
mod name_id_mapping;
mod options;
mod paos;
pub use paos::{
    check_paos_client_headers, PaosHttpResponse, PaosRequest, PendingPaosSso,
    PendingPaosSsoSnapshot, RefusedPaosRequest, StartPaosSso, StartedPaosSso,
};
mod peer;
mod peer_name_id;
#[cfg(crypto)]
mod peer_signing;
mod request_initiation;
mod requested_subject;
mod response_acs;
mod slo;
mod sp;
mod sso_outcome;

use crate::error::SamlError;

#[cfg(crypto)]
pub use assertion_uri::AssertionRetrieval;
pub use assertion_uri::IssuedAssertion;
pub use attribute_query::{AttributeAuthorityPeer, BoundAttributeQuery, BoundMultiAttributeQuery};
pub use idp::IdentityProvider;
pub use login::{FinishLogin, IdentityProviderPeer, Login};
pub use login_artifact::ResolveArtifact;
pub use login_config::{IdentityProviderBuilder, ServiceProviderBuilder};
pub use login_resolution::{ResolveLoginRequest, ResolveUnsolicitedLogin};
pub use login_response::{LoginResponse, ReceiveLogin, ServiceProviderPeer};
pub use logout::{FinishLogout, Logout, ReceiveLogout, RespondLogout};
pub use logout_async::{AsyncLogout, AsyncLogoutSupport, ReceiveLogoutWithAsync};
pub use name_id_management::NameIdManagementRedirectReceipt;
pub use name_id_mapping::{NameIdMappingRequest, StartedNameIdMapping};
pub use options::{
    ForceAuthn, IsPassive, MessageDelivery, ReceiveNameIdManagement, RespondNameIdManagement,
    RespondSlo, RespondSso, StartNameIdManagement, StartSlo, StartSso,
};
pub use peer_name_id::{
    FinishManageNameId, ManageNameId, ReceiveManageNameId, RespondManageNameId,
};
#[cfg(crypto)]
pub use peer_signing::{SigningIdentityProviderPeer, SigningServiceProviderPeer};
pub use request_initiation::RequestInitiation;
pub use response_acs::SsoAssertionLocation;
pub use sp::ServiceProvider;
pub use sso_outcome::{SsoAssertion, SsoOutcome};
