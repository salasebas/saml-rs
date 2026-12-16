use crate::browser::{FormField, Inbound, PendingAuthnRequest, SsoRequestBinding, Started};
use crate::config::IdpDescriptor;
use crate::model::{
    AuthnRequest, LogoutRequest, RelayState, ReplayCache, ReplayPolicy, SamlValidationContext,
    SsoSession,
};

use super::{ForceAuthn, SamlError, ServiceProvider, StartSlo, StartSso};

/// A service provider paired with the identity provider for login and logout.
#[derive(Debug, Clone, Copy)]
pub struct LoginProvider<'a> {
    sp: &'a ServiceProvider,
    idp: &'a IdpDescriptor,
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
        }
    }

    /// Match a response to the request you saved for this browser session.
    pub fn finish_login(self, pending: &'a PendingAuthnRequest) -> FinishLogin<'a> {
        FinishLogin {
            provider: self,
            pending,
        }
    }

    /// Start Single Logout for a session issued by this IdP.
    ///
    /// Use [`ServiceProvider::start_slo`] for a separately stored logout subject.
    pub fn logout(self, session: &'a SsoSession) -> Logout<'a> {
        Logout {
            provider: self,
            session,
        }
    }
}

/// Configure a login before you choose how to send the request.
#[derive(Debug)]
#[must_use = "call redirect or post to create the authentication request"]
pub struct Login<'a> {
    provider: LoginProvider<'a>,
    options: StartSso,
}

impl Login<'_> {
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

    /// Create an HTTP-Redirect request. Save the pending request for the callback.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::start_sso`] for HTTP-Redirect.
    pub fn redirect(self) -> Result<Started<AuthnRequest>, SamlError> {
        self.provider.sp.start_sso(self.provider.idp, self.options)
    }

    /// Create an HTTP-POST request. Save the pending request for the callback.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::start_sso`] for HTTP-POST.
    pub fn post(mut self) -> Result<Started<AuthnRequest>, SamlError> {
        self.options.binding = SsoRequestBinding::Post;
        self.provider.sp.start_sso(self.provider.idp, self.options)
    }
}

/// A login awaiting the identity provider's response.
#[derive(Debug)]
#[must_use = "call post to verify the login response"]
pub struct FinishLogin<'a> {
    provider: LoginProvider<'a>,
    pending: &'a PendingAuthnRequest,
}

impl FinishLogin<'_> {
    /// Verify the HTTP-POST response with the provider's clock and the default
    /// clock skew. Pass all form fields, including duplicates.
    ///
    /// The expected recipient is the assertion consumer in [`PendingAuthnRequest::acs`].
    /// If your handlers grant different access, check that this URL matches the handler's URL.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ServiceProvider::finish_sso`], including a
    /// replay or a failure to store the replay keys.
    pub fn post(
        self,
        form: Vec<FormField>,
        cache: &mut dyn ReplayCache,
    ) -> Result<SsoSession, SamlError> {
        let validation =
            SamlValidationContext::new(self.provider.sp.now(), ReplayPolicy::RequireCache(cache));
        self.provider.sp.finish_sso(
            self.provider.idp,
            self.pending,
            Inbound::post(form),
            validation,
        )
    }
}

/// A logout request for the subject and session indexes from a verified login.
#[derive(Debug)]
#[must_use = "call redirect or post to create the logout request"]
pub struct Logout<'a> {
    provider: LoginProvider<'a>,
    session: &'a SsoSession,
}

impl Logout<'_> {
    /// Create an HTTP-Redirect logout request.
    ///
    /// # Errors
    ///
    /// Fails if the session issuer differs from the selected IdP, the session
    /// has no usable NameID, or [`ServiceProvider::start_slo`] fails.
    pub fn redirect(self) -> Result<Started<LogoutRequest>, SamlError> {
        self.start(StartSlo::redirect())
    }

    /// Create an HTTP-POST logout request.
    ///
    /// # Errors
    ///
    /// Applies the same session and signing checks as [`Self::redirect`].
    pub fn post(self) -> Result<Started<LogoutRequest>, SamlError> {
        self.start(StartSlo::post())
    }

    fn start(self, options: StartSlo) -> Result<Started<LogoutRequest>, SamlError> {
        let LoginProvider { sp, idp } = self.provider;
        super::peer::ensure_entity_id(idp.entity_id(), self.session.issuer())?;
        let subject = self.session.logout_subject().ok_or_else(|| {
            SamlError::Invalid("the session has no usable NameID for logout".into())
        })?;
        sp.start_slo(idp, &subject, options)
    }
}
