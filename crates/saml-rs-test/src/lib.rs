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
            sp,
            requests: InMemoryReplayCache::new(),
        })
    }

    /// Answer the raw query from the login redirect with a signed POST form.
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
