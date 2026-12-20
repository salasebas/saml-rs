#![doc = include_str!("../README.md")]

use std::time::Duration;

use saml_rs::{
    CertificatePem, Credentials, EntityId, IdentityProvider, InMemoryReplayCache,
    MetadataTrustPolicy, PostForm, PrivateKeyPem, SamlError, SpDescriptor, SsoOutcome,
};

/// Signing certificate to trust only in the test instance of the application.
pub const IDP_CERTIFICATE: &str =
    include_str!("../../../examples/axum-sp/keys/keycloak-realm-cert.pem");
const KEY: &str = include_str!("../../../examples/axum-sp/keys/keycloak-realm-key.pem");

/// A local identity provider with its own request replay cache.
pub struct TestIdp {
    idp: IdentityProvider,
    sso_url: String,
    sp: SpDescriptor,
    requests: InMemoryReplayCache,
}

impl TestIdp {
    /// Register the SP using XML obtained directly from the application under test.
    ///
    /// Use the IdP entity ID and Redirect endpoint configured in the test app.
    /// The local metadata is trusted without verifying its publisher.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata or IdP configuration is invalid.
    pub fn new(
        idp_id: &str,
        sso_url: &str,
        sp_id: EntityId,
        metadata: &str,
    ) -> Result<Self, SamlError> {
        let sp = SpDescriptor::from_metadata_xml(sp_id, metadata, MetadataTrustPolicy::Unverified)?;
        let idp = IdentityProvider::builder(idp_id)
            .sso_redirect(sso_url)
            .credentials(Credentials::signing(
                CertificatePem::new(IDP_CERTIFICATE),
                PrivateKeyPem::new(KEY),
            ))
            .build()?;
        Ok(Self {
            idp,
            sso_url: sso_url.to_owned(),
            sp,
            requests: InMemoryReplayCache::new(),
        })
    }

    /// Answer the complete login `Location` header with a signed POST form.
    ///
    /// The endpoint and its fixed query parameters must match the configured
    /// URL byte for byte. Pass the header unchanged to preserve the signature.
    ///
    /// # Errors
    ///
    /// Rejects a different target, userinfo, or a fragment before recording
    /// the request. Request verification and signing can also fail as in
    /// [`Self::respond`].
    pub fn respond_to_redirect(
        &mut self,
        location: &str,
        outcome: impl Into<SsoOutcome>,
    ) -> Result<PostForm, SamlError> {
        let mismatch = || SamlError::Invalid("unexpected login redirect target".into());
        let (target, query) = location.split_once('?').ok_or_else(mismatch)?;
        let (endpoint, fixed) = self.sso_url.split_once('?').unwrap_or((&self.sso_url, ""));
        let (_, authority_and_path) = target.split_once("://").ok_or_else(mismatch)?;
        let authority = authority_and_path.split('/').next().ok_or_else(mismatch)?;
        if target != endpoint
            || authority.is_empty()
            || authority.contains(['@', '\\'])
            || authority.chars().any(char::is_control)
            || location.contains('#')
        {
            return Err(mismatch());
        }
        let parameters = if fixed.is_empty() {
            query
        } else {
            query
                .strip_prefix(fixed)
                .and_then(|rest| rest.strip_prefix('&'))
                .ok_or_else(mismatch)?
        };
        for parameter in parameters.split('&') {
            let (name, _) = parameter.split_once('=').ok_or_else(mismatch)?;
            if !matches!(
                name,
                "SAMLRequest" | "RelayState" | "SigAlg" | "Signature" | "SAMLEncoding"
            ) {
                return Err(mismatch());
            }
        }
        self.respond(query, outcome)
    }

    /// Answer a raw query without checking the redirect target.
    ///
    /// Use [`Self::respond_to_redirect`] for application tests.
    ///
    /// Pass a [synthetic assertion](saml_rs::SsoAssertion) or
    /// [deny login](SsoOutcome::request_denied). To test replay, submit the
    /// same form twice with the original browser cookies.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails validation,
    /// including the age and replay checks, or if signing fails.
    pub fn respond(
        &mut self,
        query: &str,
        outcome: impl Into<SsoOutcome>,
    ) -> Result<PostForm, SamlError> {
        let peer = self.idp.service_provider(&self.sp);
        let request = peer
            .receive_login(Duration::from_secs(300))
            .redirect(query, &mut self.requests)?;
        let response = peer.respond_login(&request, outcome).post()?;
        response.post_form().cloned()
    }
}
