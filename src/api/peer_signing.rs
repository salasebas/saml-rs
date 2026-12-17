use super::{
    IdentityProvider, IdentityProviderPeer, Login, LoginResponse, SamlError, ServiceProvider,
    ServiceProviderPeer, SsoOutcome,
};
use crate::{
    AuthnRequest, DigestAlgorithm, IdpDescriptor, Received, RefusedAuthnRequest,
    SignatureAlgorithm, SpDescriptor,
};

/// Login requests with signing algorithms selected for one IdP role.
#[derive(Debug)]
pub struct SigningIdentityProviderPeer<'a> {
    sp: ServiceProvider,
    idp: &'a IdpDescriptor,
}

impl<'a> IdentityProviderPeer<'a> {
    /// Select login signing algorithms for one trusted IdP role.
    ///
    /// The zero-based index refers to [`IdpDescriptor::roles`]. The SP keeps
    /// its clock, signing policy and endpoint selection. A login fails with
    /// [`SamlError::Invalid`] if the chosen SSO endpoint belongs to another role.
    /// Select again after refreshing metadata. Other peers keep their settings.
    ///
    /// # Errors
    ///
    /// Returns the selection errors of [`crate::SpConfig::with_peer_signing`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use saml_rs::{DigestAlgorithm, IdpDescriptor, SamlError, ServiceProvider, SignatureAlgorithm};
    /// # fn start(sp: &ServiceProvider, idp: &IdpDescriptor) -> Result<(), SamlError> {
    /// let peer = sp.identity_provider(idp).signing_for_role(
    ///     0,
    ///     &[SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512],
    ///     &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha384],
    /// )?;
    /// let started = peer.login().redirect()?;
    /// # Ok(()) }
    /// ```
    pub fn signing_for_role(
        self,
        role: usize,
        signatures: &[SignatureAlgorithm],
        digests: &[DigestAlgorithm],
    ) -> Result<SigningIdentityProviderPeer<'a>, SamlError> {
        let mut config = self
            .sp
            .config
            .clone()
            .with_peer_signing(self.idp, role, signatures, digests)?;
        config.engine.setting.login_signing_role = Some(role);
        Ok(SigningIdentityProviderPeer {
            sp: ServiceProvider {
                config,
                clock: self.sp.clock.clone(),
            },
            idp: self.idp,
        })
    }
}

impl SigningIdentityProviderPeer<'_> {
    /// Prepare a login request for the bound IdP.
    pub fn login(&self) -> Login<'_> {
        self.sp.identity_provider(self.idp).login()
    }
}

/// Login responses with signing algorithms selected for one SP role.
#[derive(Debug)]
pub struct SigningServiceProviderPeer<'a> {
    idp: IdentityProvider,
    sp: &'a SpDescriptor,
}

impl<'a> ServiceProviderPeer<'a> {
    /// Select login signing algorithms for one trusted SP role.
    ///
    /// The zero-based index refers to [`SpDescriptor::roles`]. The IdP keeps
    /// its clock and ACS selection. Issuance fails with [`SamlError::Invalid`]
    /// if the chosen ACS belongs to another role, including for an error response.
    /// Select again after refreshing metadata. Other peers keep their settings.
    ///
    /// # Errors
    ///
    /// Returns the selection errors of [`crate::IdpConfig::with_peer_signing`].
    pub fn signing_for_role(
        self,
        role: usize,
        signatures: &[SignatureAlgorithm],
        digests: &[DigestAlgorithm],
    ) -> Result<SigningServiceProviderPeer<'a>, SamlError> {
        let mut config = self
            .idp
            .config
            .clone()
            .with_peer_signing(self.sp, role, signatures, digests)?;
        config.engine.setting.login_signing_role = Some(role);
        Ok(SigningServiceProviderPeer {
            idp: IdentityProvider {
                config,
                clock: self.idp.clock.clone(),
            },
            sp: self.sp,
        })
    }
}

impl SigningServiceProviderPeer<'_> {
    /// Answer a request from the bound SP.
    pub fn respond_login<'a>(
        &'a self,
        request: &'a Received<AuthnRequest>,
        outcome: impl Into<SsoOutcome>,
    ) -> LoginResponse<'a> {
        self.idp
            .service_provider(self.sp)
            .respond_login(request, outcome)
    }

    /// Answer a refused request from the bound SP.
    pub fn respond_login_refusal<'a>(
        &'a self,
        refusal: &'a RefusedAuthnRequest,
    ) -> LoginResponse<'a> {
        self.idp
            .service_provider(self.sp)
            .respond_login_refusal(refusal)
    }

    /// Initiate an unsolicited login at the bound SP.
    pub fn initiate_login(&self, outcome: impl Into<SsoOutcome>) -> LoginResponse<'_> {
        self.idp.service_provider(self.sp).initiate_login(outcome)
    }
}
