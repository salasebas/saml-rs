use crate::artifact::ResolvedProtocolMessage;
use crate::browser::{
    DeliveredArtifact, FormField, Inbound, PendingAuthnRequest, SsoRequestBinding,
    SsoResponseBinding, Started,
};
use crate::config::IdpDescriptor;
use crate::model::{
    AuthnRequest, RelayState, ReplayCache, ReplayPolicy, SamlValidationContext, SsoResponse,
    SsoSession,
};

use super::{ForceAuthn, RequestInitiation, SamlError, ServiceProvider, StartSso};

/// A service provider paired with the identity provider for login and logout.
#[derive(Debug, Clone, Copy)]
pub struct LoginProvider<'a> {
    pub(super) sp: &'a ServiceProvider,
    pub(super) idp: &'a IdpDescriptor,
}

impl ServiceProvider {
    /// Select the identity provider for login and logout.
    pub fn provider<'a>(&'a self, idp: &'a IdpDescriptor) -> LoginProvider<'a> {
        LoginProvider { sp: self, idp }
    }
}

impl<'a> LoginProvider<'a> {
    /// Prepare an authentication request with the defaults of [`StartSso`].
    pub fn login(self) -> Login<'a> {
        Login {
            provider: self,
            options: StartSso::redirect(),
            link: None,
        }
    }

    /// Match a response to the request you saved for this browser session.
    pub fn finish_login(self, pending: &'a PendingAuthnRequest) -> FinishLogin<'a> {
        FinishLogin {
            provider: self,
            correlation: Correlation::Pending(pending),
        }
    }

    /// Accept a login that this IdP initiated without a request from the SP.
    ///
    /// Use this only at a handler that allows IdP-initiated login. A missing
    /// or expired pending request does not establish who started a login.
    pub fn accept_unsolicited_login(self) -> FinishLogin<'a> {
        FinishLogin {
            provider: self,
            correlation: Correlation::Unsolicited,
        }
    }
}

/// Configure a login before you choose how to send the request.
#[derive(Debug)]
#[must_use = "call redirect, post, or simple_sign to create the authentication request"]
pub struct Login<'a> {
    provider: LoginProvider<'a>,
    options: StartSso,
    link: Option<&'a RequestInitiation>,
}

impl<'a> Login<'a> {
    /// Set the sign-in link to apply when creating the request.
    ///
    /// [Request initiation](RequestInitiation::start_sso) checks the selected
    /// IdP and preserves your authentication requirements. Validate the link's
    /// target separately. It never becomes `RelayState`.
    pub fn request_initiation(mut self, link: &'a RequestInitiation) -> Self {
        self.link = Some(link);
        self
    }

    /// Set `ForceAuthn` to require fresh authentication at the identity provider.
    pub fn force_authentication(mut self) -> Self {
        self.options = self.options.force_authn(ForceAuthn::Required);
        self
    }

    /// Set the relay state the identity provider must return.
    pub fn relay_state(mut self, state: RelayState) -> Self {
        self.options = self.options.relay_state(state);
        self
    }

    /// Set the index of the assertion consumer that should receive the response.
    pub fn acs_index(mut self, index: u16) -> Self {
        self.options = self.options.acs_index(index);
        self
    }

    /// Set the binding for the response, independently of how you send the request.
    ///
    /// The default is HTTP-POST unless [an ACS index](Self::acs_index)
    /// selects another binding. If you set both, they must agree.
    pub fn response_binding(mut self, binding: SsoResponseBinding) -> Self {
        self.options = self.options.response_binding(binding);
        self
    }

    /// Create an HTTP-Redirect request. Save the pending request for the callback.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::start_sso`] and, for a
    /// sign-in link, [`RequestInitiation::start_sso`].
    pub fn redirect(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.start(SsoRequestBinding::Redirect)
    }

    /// Create an HTTP-POST request. Save the pending request for the callback.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect`] for HTTP-POST.
    pub fn post(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.start(SsoRequestBinding::Post)
    }

    /// Create an HTTP-POST-SimpleSign request under the SP's [signing policy](StartSso::simple_sign).
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::redirect`] for HTTP-POST-SimpleSign.
    pub fn simple_sign(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.start(SsoRequestBinding::SimpleSign)
    }

    fn start(mut self, binding: SsoRequestBinding) -> Result<Started<AuthnRequest>, SamlError> {
        self.options.binding = binding;
        let LoginProvider { sp, idp } = self.provider;
        match self.link {
            Some(link) => link.start_sso(sp, idp, self.options),
            None => sp.start_sso(idp, self.options),
        }
    }
}

#[derive(Debug)]
enum Correlation<'a> {
    Pending(&'a PendingAuthnRequest),
    Unsolicited,
}

/// A login awaiting the identity provider's response.
///
/// Verification uses the SP clock and default skew. For a pending request
/// the expected recipient is [`PendingAuthnRequest::acs`]. For an unsolicited
/// login it is the default assertion consumer for the incoming binding.
/// If your handlers grant different access, check the URL against the handler's URL.
#[derive(Debug)]
#[must_use = "call post, simple_sign, or artifact to verify the login response"]
pub struct FinishLogin<'a> {
    provider: LoginProvider<'a>,
    correlation: Correlation<'a>,
}

impl FinishLogin<'_> {
    /// Verify an HTTP-POST response. Pass all decoded fields, including duplicates.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::finish_sso`] or
    /// [`ServiceProvider::accept_unsolicited_sso`], including replay errors.
    pub fn post(
        self,
        form: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        self.finish(Inbound::post(form), cache)
    }

    /// Verify an HTTP-POST-SimpleSign response. Pass all decoded fields, including duplicates.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::post`] for HTTP-POST-SimpleSign.
    pub fn simple_sign(
        self,
        form: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        self.finish(Inbound::simple_sign(form), cache)
    }

    /// Verify the response from [`crate::ArtifactResolution::finish`] for this artifact.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::post`] for HTTP-Artifact.
    pub fn artifact(
        self,
        delivered: DeliveredArtifact,
        resolved: ResolvedProtocolMessage,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        self.finish(Inbound::artifact(delivered, resolved), cache)
    }

    fn finish(
        self,
        input: Inbound<SsoResponse>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        let LoginProvider { sp, idp } = self.provider;
        let validation = SamlValidationContext::new(sp.now(), ReplayPolicy::RequireCache(cache));
        match self.correlation {
            Correlation::Pending(pending) => sp.finish_sso(idp, pending, input, validation),
            Correlation::Unsolicited => sp.accept_unsolicited_sso(idp, input, validation),
        }
    }
}
