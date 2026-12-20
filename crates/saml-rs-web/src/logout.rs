use crate::{local_return, Outcome, StoreError};
use saml_rs::{
    EndpointUrl, FormField, IdpDescriptor, Inbound, LogoutBinding, LogoutRequest, LogoutResponse,
    LogoutSubject, Outbound, OutstandingLogout, PendingLogoutRequest, Received, RelayState,
    ReplayCache, SamlError, ServiceProvider, Started, Status, SubordinateStatusCode,
};
use std::sync::Arc;
use url::{form_urlencoded, Url};

/// An authenticated request for the connection that owns the hooks.
pub struct VerifiedLogout<'a>(&'a Received<LogoutRequest>);

impl VerifiedLogout<'_> {
    /// Select sessions with `matches_sp_session` using the stored assertion issuer and subject.
    pub fn request(&self) -> &Received<LogoutRequest> {
        self.0
    }

    /// Build a record for late assertions when the request has a NameID and deadline.
    ///
    /// # Errors
    /// Returns an error if the deadline cannot be represented.
    pub fn outstanding_logout(&self) -> Result<Option<OutstandingLogout>, SamlError> {
        self.0.outstanding_logout()
    }
}

/// Application storage for one SP connection. Methods run on a blocking worker.
/// Bound any I/O and share the same records across replicas of this connection.
pub trait LogoutSessions: Send + Sync {
    /// Revoke all matching sessions and save the outstanding logout atomically.
    /// Succeed if none match. Recheck outstanding records when committing a login.
    ///
    /// # Errors
    /// Return an error to send a signed Responder status when revocation fails.
    fn revoke(&self, logout: VerifiedLogout<'_>) -> Result<(), StoreError>;

    /// Load this connection's outstanding records before accepting any assertion.
    ///
    /// # Errors
    /// Return an error to refuse login when storage is unavailable.
    fn outstanding(&self) -> Result<Vec<OutstandingLogout>, StoreError>;

    /// Notify the application after a verified, complete SP-initiated logout.
    fn completed(&self) {}
}

/// Optional callbacks scoped to one SP. The default rejects IdP requests.
#[derive(Clone, Default)]
pub struct LogoutHooks(Option<Arc<dyn LogoutSessions>>);

impl LogoutHooks {
    /// Enable peer logout using this connection's session store.
    pub fn new(sessions: impl LogoutSessions + 'static) -> Self {
        Self(Some(Arc::new(sessions)))
    }

    /// Read the records for SSO validation.
    ///
    /// # Errors
    /// Returns a storage error when records cannot be read.
    pub fn outstanding(&self) -> Result<Vec<OutstandingLogout>, SamlError> {
        match &self.0 {
            Some(sessions) => sessions
                .outstanding()
                .map_err(SamlError::replay_cache_unavailable),
            None => Ok(Vec::new()),
        }
    }

    /// Notify the host after full success.
    pub fn completed(&self) {
        if let Some(sessions) = &self.0 {
            sessions.completed();
        }
    }
}

/// Check the local target before revocation. Store the path with the attempt.
///
/// # Errors
/// Rejects duplicate, oversized, malformed and nonlocal targets.
pub fn logout_return(base: &Url, query: &str) -> Result<Option<String>, &'static str> {
    let mut paths = form_urlencoded::parse(query.as_bytes()).filter(|(k, _)| k == "return_to");
    let Some((_, path)) = paths.next() else {
        return Ok(None);
    };
    if paths.next().is_some() || path.len() > 4096 || path.contains(char::REPLACEMENT_CHARACTER) {
        return Err("invalid logout return path");
    }
    local_return(base, &path)?;
    Ok(Some(path.into_owned()))
}

/// A browser message classified before any attempt is consumed.
pub enum LogoutMessage {
    /// Verify against the configured peer before revocation.
    Request(Inbound<LogoutRequest>),
    /// Requires a matching browser attempt.
    Response(Inbound<LogoutResponse>),
}

impl LogoutMessage {
    /// Preserve the raw signed query.
    ///
    /// # Errors
    /// Rejects ambiguous binding fields.
    pub fn redirect(query: &str) -> Result<Self, SamlError> {
        let fields = form_urlencoded::parse(query.as_bytes());
        if crate::login::message_field(saml_rs::constants::Binding::Redirect, fields)
            .map_err(invalid)?
            == "SAMLRequest"
        {
            Ok(Self::Request(Inbound::redirect(query)))
        } else {
            Ok(Self::Response(Inbound::redirect(query)))
        }
    }

    /// Preserve the ordered form fields.
    ///
    /// # Errors
    /// Rejects ambiguous fields and unsupported bindings.
    pub fn form(binding: LogoutBinding, fields: Vec<FormField>) -> Result<Self, SamlError> {
        let request = crate::login::message_field(
            binding.into(),
            fields.iter().map(|f| (f.name(), f.value())),
        )
        .map_err(invalid)?;
        match (binding, request) {
            (LogoutBinding::Post, "SAMLRequest") => Ok(Self::Request(Inbound::post(fields))),
            (LogoutBinding::Post, "SAMLResponse") => Ok(Self::Response(Inbound::post(fields))),
            (LogoutBinding::SimpleSign, "SAMLRequest") => {
                Ok(Self::Request(Inbound::simple_sign(fields)))
            }
            (LogoutBinding::SimpleSign, "SAMLResponse") => {
                Ok(Self::Response(Inbound::simple_sign(fields)))
            }
            _ => Err(invalid("expected logout form")),
        }
    }
}

fn invalid(reason: &'static str) -> SamlError {
    SamlError::Invalid(reason.into())
}

/// Start logout for a subject from a revoked local session.
///
/// # Errors
/// Returns signing, metadata or binding errors.
pub fn start_logout(
    sp: &ServiceProvider,
    idp: &IdpDescriptor,
    subject: &LogoutSubject,
    relay: RelayState,
    binding: LogoutBinding,
) -> Result<Started<LogoutRequest>, SamlError> {
    let start = sp
        .identity_provider(idp)
        .logout_subject(subject)
        .relay_state(relay);
    match binding {
        LogoutBinding::Redirect => start.redirect(),
        LogoutBinding::Post => start.post(),
        LogoutBinding::SimpleSign => start.simple_sign(),
        _ => Err(invalid("expected browser logout binding")),
    }
}

/// Verify, claim replay and revoke in one blocking job, even after disconnect.
///
/// # Errors
/// Rejects disabled or invalid requests and failures to sign the reply.
pub fn answer_logout(
    sp: &ServiceProvider,
    idp: &IdpDescriptor,
    cache: &mut dyn ReplayCache,
    endpoint: EndpointUrl,
    binding: LogoutBinding,
    input: Inbound<LogoutRequest>,
    hooks: &LogoutHooks,
) -> Result<Outbound<LogoutResponse>, SamlError> {
    answer_logout_with_outcome(sp, idp, cache, endpoint, binding, input, hooks)
        .map(|(reply, _)| reply)
}

/// Return the signed reply and the result of handling the request.
/// A refusal or failed revocation can still produce a deliverable reply.
///
/// # Errors
/// Returns the same errors as [`answer_logout`].
pub fn answer_logout_with_outcome(
    sp: &ServiceProvider,
    idp: &IdpDescriptor,
    cache: &mut dyn ReplayCache,
    endpoint: EndpointUrl,
    binding: LogoutBinding,
    input: Inbound<LogoutRequest>,
    hooks: &LogoutHooks,
) -> Result<(Outbound<LogoutResponse>, Outcome), SamlError> {
    hooks.answer(
        sp.identity_provider(idp),
        crate::Execution::default().validation(sp, cache, endpoint),
        binding,
        input,
    )
}

/// Return true for a verified partial logout under either top-level status.
///
/// # Errors
/// Returns validation errors and other unsuccessful statuses.
pub fn finish_logout(
    sp: &ServiceProvider,
    idp: &IdpDescriptor,
    cache: &mut dyn ReplayCache,
    endpoint: EndpointUrl,
    pending: &PendingLogoutRequest,
    input: Inbound<LogoutResponse>,
) -> Result<bool, SamlError> {
    crate::Execution::default().finish_logout(sp, idp, cache, endpoint, pending, input)
}

impl LogoutHooks {
    /// Return the signed reply and the result of handling the request.
    /// A refusal or failed revocation can still produce a deliverable reply.
    ///
    /// # Errors
    /// Returns the same errors as [`answer_logout`].
    pub fn answer(
        &self,
        peer: saml_rs::IdentityProviderPeer<'_>,
        validation: saml_rs::SamlValidationContext<'_>,
        binding: LogoutBinding,
        input: Inbound<LogoutRequest>,
    ) -> Result<(Outbound<LogoutResponse>, Outcome), SamlError> {
        let sessions = self
            .0
            .as_ref()
            .ok_or_else(|| invalid("peer logout disabled"))?;
        let validation =
            validation.with_logout_request_fallback_max_age(std::time::Duration::from_secs(300));
        let send = |reply: saml_rs::RespondLogout<'_>| match binding {
            LogoutBinding::Redirect => reply.redirect(),
            LogoutBinding::Post => reply.post(),
            LogoutBinding::SimpleSign => reply.simple_sign(),
            _ => Err(invalid("expected browser logout binding")),
        };
        match peer.receive_logout(validation).inbound(input) {
            Ok(request) => {
                let (status, outcome) = match sessions.revoke(VerifiedLogout(&request)) {
                    Ok(()) => (Status::success(), Outcome::Verified),
                    Err(_) => (Status::responder(), Outcome::StorageFailed),
                };
                Ok((send(peer.respond_logout(&request, &status))?, outcome))
            }
            Err(SamlError::LogoutRequestRefused { refusal, .. }) => Ok((
                send(peer.respond_logout_refusal(&refusal))?,
                Outcome::RequestRefused,
            )),
            Err(error) => Err(error),
        }
    }
}

impl crate::Execution {
    /// Return true for a verified partial logout under either top-level status.
    ///
    /// # Errors
    /// Returns validation errors and other unsuccessful statuses.
    pub fn finish_logout(
        &self,
        sp: &ServiceProvider,
        idp: &IdpDescriptor,
        cache: &mut dyn ReplayCache,
        endpoint: EndpointUrl,
        pending: &PendingLogoutRequest,
        input: Inbound<LogoutResponse>,
    ) -> Result<bool, SamlError> {
        let validation = self.validation(sp, cache, endpoint);
        let result = sp
            .identity_provider(idp)
            .finish_logout(pending, validation)
            .inbound(input);
        let subordinate = match &result {
            Ok(completed) => completed.response().status().subordinate(),
            Err(error) => error.status().and_then(Status::subordinate),
        };
        if subordinate == Some(&SubordinateStatusCode::partial_logout()) {
            return Ok(true);
        }
        result.map(|_| false)
    }
}

/// A stored logout snapshot with an optional local destination.
/// Flatten the snapshot so existing attempts remain readable during deployment.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct LogoutAttempt<T> {
    /// The core's pending request snapshot.
    #[serde(flatten)]
    pub snapshot: T,
    /// Validated local return path, if the caller supplied one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}
