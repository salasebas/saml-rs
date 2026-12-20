//! Enhanced Client/Proxy SSO at the two provider endpoints.
mod acs;
mod idp;
mod protocol;

use super::{IdentityProviderPeer, SamlError};
use crate::config::EntityId;
use crate::flow::{Peer, ReceivedMessage};
use crate::http_header::{HttpHeader, PRAGMA};
use crate::model::{
    AuthnRequest, EndpointUrl, ForceAuthn, IsPassive, MessageId, OutstandingLogout, RelayState,
    SamlValidationContext, SessionIndex, SsoResponse, SsoSession,
};
use crate::soap::RESPONSE_CACHE_CONTROL;
use crate::sp::LoginResponseParseOptions;
use crate::xml::{is_xml_char, write::Prefixes};
use acs::resolve_paos_acs;
pub use idp::{PaosRequest, RefusedPaosRequest};
pub use protocol::check_paos_client_headers;
use protocol::{sp_to_ecp_envelope, SpToEcp, PAOS_MEDIA_TYPE};
use std::marker::PhantomData;

/// Options for a service provider starting PAOS login.
///
/// PAOS signs by default, even when the browser policy is
/// [`crate::AuthnRequestSigningPolicy::DoNotSign`]. Starting login fails without
/// a usable signing key unless you call [`Self::allow_unsigned_authn_request`]
/// and neither the SP's `AuthnRequestsSigned` nor the IdP's
/// `WantAuthnRequestsSigned` is true.
#[derive(Debug, Clone)]
pub struct StartPaosSso {
    soap_endpoint: EndpointUrl,
    relay_state: Option<RelayState>,
    force_authn: Option<ForceAuthn>,
    passive: Option<IsPassive>,
    provider_name: Option<String>,
    acs_url: Option<EndpointUrl>,
    sign_authn_request: bool,
}

impl StartPaosSso {
    /// Start PAOS login at the identity provider's SOAP single sign-on
    /// endpoint.
    ///
    /// `soap_endpoint` is the AuthnRequest `Destination` and the `Loc` of the
    /// identity provider entry on `ecp:Request`. The AuthnRequest is signed by
    /// default.
    pub fn new(soap_endpoint: EndpointUrl) -> Self {
        Self {
            soap_endpoint,
            relay_state: None,
            force_authn: None,
            passive: None,
            provider_name: None,
            acs_url: None,
            sign_authn_request: true,
        }
    }

    /// Set the `ecp:RelayState` value the enhanced client must bring back.
    /// The request carries none by default.
    pub fn relay_state(mut self, relay_state: RelayState) -> Self {
        self.relay_state = Some(relay_state);
        self
    }

    /// Set `ForceAuthn` on the AuthnRequest.
    pub fn force_authn(mut self, force_authn: ForceAuthn) -> Self {
        self.force_authn = Some(force_authn);
        self
    }

    /// Set `IsPassive` on the AuthnRequest and on `ecp:Request`.
    ///
    /// A start that omits this sends `IsPassive="false"` on `ecp:Request`.
    /// An omitted value means passive to the enhanced client, so a normal
    /// login states false. The AuthnRequest attribute is written only when
    /// this is set.
    pub fn passive(mut self, passive: IsPassive) -> Self {
        self.passive = Some(passive);
        self
    }

    /// Set the human-readable service-provider `ProviderName` on
    /// `ecp:Request`. Omitted by default.
    ///
    /// The name must contain non-whitespace text and may contain any character XML 1.0 allows.
    /// [`IdentityProviderPeer::start_paos_login`] returns [`SamlError::Invalid`] for a name
    /// with a character XML 1.0 forbids, as
    /// [`crate::ServiceProvider::start_sso`] does for
    /// [`StartSso::provider_name`](crate::StartSso::provider_name).
    pub fn provider_name(mut self, provider_name: impl Into<String>) -> Self {
        self.provider_name = Some(provider_name.into());
        self
    }

    /// Set the assertion consumer the response is posted to, in place of the
    /// default one.
    ///
    /// [`IdentityProviderPeer::start_paos_login`] returns [`SamlError::Invalid`] for a URL
    /// the service provider metadata does not publish for PAOS.
    pub fn acs_url(mut self, url: EndpointUrl) -> Self {
        self.acs_url = Some(url);
        self
    }

    /// Allow an unsigned AuthnRequest when neither provider requests a signature.
    ///
    /// Either metadata signing flag keeps signing enabled.
    pub fn allow_unsigned_authn_request(mut self) -> Self {
        self.sign_authn_request = false;
        self
    }
}

/// Correlation state for a PAOS login the service provider has started.
///
/// Store its snapshot until the enhanced client returns the response, and
/// rebuild it with [`Self::from_snapshot`] for the finish operation.
///
/// The finish operation checks the response against the pending state you
/// pass it: the request ID, the identity-provider entity ID, the RelayState,
/// and the assertion consumer URL. It trusts that state, so the stored
/// snapshot must come back unchanged and stay tied to the session that started
/// the request. Keep it in server-side session storage. If the client carries
/// it, for example in a cookie, authenticate the value so that a changed
/// snapshot is refused. A snapshot holds no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPaosSso {
    request_id: MessageId,
    relay_state: Option<RelayState>,
    idp_entity_id: EntityId,
    acs_url: EndpointUrl,
}

impl PendingPaosSso {
    /// AuthnRequest ID the response must cite.
    pub fn request_id(&self) -> &MessageId {
        &self.request_id
    }

    /// RelayState the service provider asked the enhanced client to return.
    pub fn relay_state(&self) -> Option<&RelayState> {
        self.relay_state.as_ref()
    }

    /// Identity provider this login was addressed to.
    pub fn idp_entity_id(&self) -> &EntityId {
        &self.idp_entity_id
    }

    /// Assertion consumer the response must target.
    pub fn acs_url(&self) -> &EndpointUrl {
        &self.acs_url
    }

    /// Correlation fields for the caller to store.
    ///
    /// With the `serde` feature, the snapshot serializes to JSON for your session
    /// store.
    pub fn snapshot(&self) -> PendingPaosSsoSnapshot {
        PendingPaosSsoSnapshot {
            request_id: self.request_id.as_str().to_string(),
            relay_state: self
                .relay_state
                .as_ref()
                .map(|relay_state| relay_state.as_str().to_string()),
            idp_entity_id: self.idp_entity_id.as_str().to_string(),
            acs_url: self.acs_url.as_str().to_string(),
        }
    }

    /// Rebuild pending state from stored correlation fields.
    ///
    /// A deserialized snapshot gets the same checks as one built with
    /// [`PendingPaosSsoSnapshot::new`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when the request ID, RelayState,
    /// identity-provider entity ID, or assertion consumer URL is not usable.
    pub fn from_snapshot(snapshot: PendingPaosSsoSnapshot) -> Result<Self, SamlError> {
        Ok(Self {
            request_id: MessageId::try_new(snapshot.request_id)?,
            relay_state: snapshot.relay_state.map(RelayState::try_new).transpose()?,
            idp_entity_id: EntityId::try_new(snapshot.idp_entity_id)?,
            acs_url: EndpointUrl::try_new(snapshot.acs_url)?,
        })
    }
}

/// Stored correlation fields for [`PendingPaosSso`].
///
/// Build one with [`Self::new`], or take one from [`PendingPaosSso::snapshot`].
/// The optional fields are public: assign them directly. The struct is
/// non-exhaustive, so a later release can add an optional field without
/// breaking your code.
///
/// With the `serde` feature, the snapshot implements `Serialize` and
/// `Deserialize`. In JSON it reads:
///
/// ```json
/// {
///   "request_id": "_paos123",
///   "relay_state": null,
///   "idp_entity_id": "https://idp.example.com/metadata",
///   "acs_url": "https://sp.example.com/acs/paos"
/// }
/// ```
///
/// Reading JSON requires `request_id`, `idp_entity_id`, and `acs_url`. A
/// missing `relay_state` reads as `None`. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PendingPaosSsoSnapshot {
    /// AuthnRequest ID.
    pub request_id: String,
    /// `ecp:RelayState` the service provider sent. `None` when it sent none,
    /// and an empty string when it sent an empty one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub relay_state: Option<String>,
    /// Identity provider entity ID.
    pub idp_entity_id: String,
    /// Assertion consumer URL placed on the AuthnRequest.
    pub acs_url: String,
}

impl PendingPaosSsoSnapshot {
    /// Build a snapshot from the AuthnRequest ID, the identity-provider entity
    /// ID, and the assertion consumer URL.
    ///
    /// `relay_state` starts as `None`. Assign it to match the request. `new`
    /// does not check the values. [`PendingPaosSso::from_snapshot`] checks
    /// them.
    pub fn new(
        request_id: impl Into<String>,
        idp_entity_id: impl Into<String>,
        acs_url: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            relay_state: None,
            idp_entity_id: idp_entity_id.into(),
            acs_url: acs_url.into(),
        }
    }
}

/// PAOS login the service provider has handed to the enhanced client.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StartedPaosSso {
    /// State to store until the enhanced client returns the response.
    pub pending: PendingPaosSso,
    /// HTTP 200 response whose body is the SOAP AuthnRequest.
    pub http_response: PaosHttpResponse<AuthnRequest>,
}

const PAOS_REQUEST_HEADERS: &[HttpHeader] = &[
    HttpHeader::new("Content-Type", PAOS_MEDIA_TYPE),
    RESPONSE_CACHE_CONTROL,
    PRAGMA,
];

/// HTTP response carrying a SOAP envelope.
#[derive(Debug, Clone)]
pub struct PaosHttpResponse<Message> {
    headers: &'static [HttpHeader],
    soap_envelope: String,
    session_index: Option<SessionIndex>,
    _message: PhantomData<Message>,
}

impl<Message> PaosHttpResponse<Message> {
    /// HTTP status. A SAML error status is still HTTP 200. Use [`crate::SoapFault`] for
    /// HTTP 500.
    pub fn http_status(&self) -> u16 {
        200
    }

    /// HTTP headers to send with the envelope.
    pub fn headers(&self) -> &[HttpHeader] {
        self.headers
    }

    /// SOAP envelope body.
    pub fn envelope(&self) -> &str {
        &self.soap_envelope
    }

    fn from_parts(headers: &'static [HttpHeader], soap_envelope: String) -> Self {
        Self {
            headers,
            soap_envelope,
            session_index: None,
            _message: PhantomData,
        }
    }
}

impl PaosHttpResponse<SsoResponse> {
    /// `SessionIndex` this library wrote in the issued assertion's
    /// `AuthnStatement`.
    ///
    /// Record it with the user's session to match the `SessionIndex` of a
    /// later `LogoutRequest`. `None` when this library wrote no
    /// `SessionIndex`.
    pub fn session_index(&self) -> Option<&SessionIndex> {
        self.session_index.as_ref()
    }
}
impl IdentityProviderPeer<'_> {
    /// Start Enhanced Client/Proxy login for an enhanced client.
    ///
    /// Return [`StartedPaosSso::http_response`] as HTTP 200. Store
    /// [`StartedPaosSso::pending`] until that client posts the response.
    ///
    /// This method does not read HTTP headers. To decide whether the HTTP
    /// client that asked for a resource is an enhanced client, call
    /// [`check_paos_client_headers`] with its `Accept` and `PAOS` headers
    /// first.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the SOAP URL or [`StartPaosSso::provider_name`]
    /// contains a character XML 1.0 forbids, or when the
    /// [`StartPaosSso::acs_url`] is not published. Returns [`SamlError`] when
    /// the default assertion consumer is missing, relay state is invalid or
    /// contains a character XML 1.0 forbids, or the AuthnRequest cannot be
    /// signed.
    pub fn start_paos_login(self, options: StartPaosSso) -> Result<StartedPaosSso, SamlError> {
        let now = self.sp.now();
        let idp = self.idp;
        idp.ensure_valid_at(now)?;
        let engine = self.sp.engine();
        let setting = &engine.setting;
        if !options.soap_endpoint.as_str().chars().all(is_xml_char) {
            return Err(SamlError::Invalid(
                "SOAP endpoint must not contain a character XML 1.0 forbids".into(),
            ));
        }
        if let Some(relay_state) = &options.relay_state {
            relay_state.ensure_sendable()?;
            if !relay_state.as_str().chars().all(is_xml_char) {
                return Err(SamlError::Invalid(
                    "relay state must not contain a character XML 1.0 forbids".into(),
                ));
            }
        }
        let assertion_consumer = EndpointUrl::try_new(
            acs::select_paos_acs(&engine.metadata, options.acs_url.as_ref())?.location,
        )?;
        let preferences = crate::sp::AuthnRequestPreferences {
            provider_name: options.provider_name.as_deref(),
            is_passive: options.passive.map(IsPassive::as_bool),
            ..Default::default()
        };
        preferences.validate(setting.default_name_id_format())?;
        let (request_id, xml) = engine.login_request_xml(
            now,
            options.soap_endpoint.as_str(),
            Some(crate::metadata::PAOS_BINDING),
            Some(assertion_consumer.as_str()),
            &crate::sp::LoginRequestOptions {
                force_authn: options.force_authn.map(ForceAuthn::as_bool),
                ..Default::default()
            },
            &preferences,
        )?;
        let authn_request_xml = if options.sign_authn_request
            || engine.metadata.authn_requests_signed()
            || idp.metadata().want_authn_requests_signed()
        {
            crate::binding::sign_soap_message(setting, xml)?
        } else {
            xml
        };
        let prefixes = Prefixes::of(setting)?;
        let issuer = engine
            .metadata
            .as_metadata()
            .entity_id()
            .ok_or_else(|| SamlError::MissingMetadata("entityID".into()))?;
        let envelope = sp_to_ecp_envelope(&SpToEcp {
            prefixes,
            response_consumer_url: assertion_consumer.as_str(),
            provider_name: options.provider_name.as_deref(),
            is_passive: options.passive.map(IsPassive::as_bool),
            issuer,
            identity_provider_id: idp.entity_id().as_str(),
            identity_provider_loc: options.soap_endpoint.as_str(),
            relay_state: options.relay_state.as_ref().map(RelayState::as_str),
            authn_request_xml: &authn_request_xml,
        });
        Ok(StartedPaosSso {
            pending: PendingPaosSso {
                request_id: MessageId::try_new(request_id)?,
                relay_state: options.relay_state,
                idp_entity_id: idp.entity_id().clone(),
                acs_url: assertion_consumer,
            },
            http_response: PaosHttpResponse::from_parts(PAOS_REQUEST_HEADERS, envelope),
        })
    }
    /// Verify the ECP response against the stored request and the selected IdP.
    ///
    /// Treat relay state supplied only by the responder as untrusted. The
    /// SAML signature does not cover SOAP headers.
    ///
    /// Supply a replay cache and bind the pending state to the initiating session.
    /// At a shared handler set the actual receiving URL with
    /// [`SamlValidationContext::with_recipient_endpoint`].
    ///
    /// # Errors
    ///
    /// Returns the validation errors of [`Self::finish_paos_login_with_outstanding_logouts`].
    pub fn finish_paos_login(
        self,
        pending: &PendingPaosSso,
        envelope: &str,
        validation: SamlValidationContext<'_>,
    ) -> Result<SsoSession, SamlError> {
        self.finish_paos_login_with_outstanding_logouts(pending, envelope, validation, &[])
    }

    /// Finish PAOS login and reject assertions covered by outstanding logouts.
    ///
    /// # Errors
    ///
    /// Returns an error for a SOAP fault, a SAML failure, an invalid or
    /// untrusted response, failed correlation, replay or a matching logout.
    pub fn finish_paos_login_with_outstanding_logouts(
        self,
        pending: &PendingPaosSso,
        envelope: &str,
        mut validation: SamlValidationContext<'_>,
        outstanding_logouts: &[OutstandingLogout],
    ) -> Result<SsoSession, SamlError> {
        super::peer::ensure_entity_id(pending.idp_entity_id(), self.idp.entity_id())?;
        let idp = Peer::from_idp(self.idp, validation.now())?;
        let engine = self.sp.engine();
        let acs = acs::select_paos_acs(&engine.metadata, Some(pending.acs_url()))?;
        validation.resolve_recipient_endpoint([&acs.location])?;
        let (xml, relay) = protocol::read_paos_response(envelope, engine.setting.xml_limits)?;
        crate::schema::validate(envelope, engine.setting.schema_validator)?;
        let relay = relay.map(RelayState::received).transpose()?;
        let flow = engine.parse_login_response_with_request_id_at(
            idp,
            ReceivedMessage::soap(xml),
            pending.request_id().as_str(),
            LoginResponseParseOptions::at(validation.now(), validation.clock_skew())
                .expected_recipient(&acs.location),
        );
        let matches = pending.relay_state().is_none() || pending.relay_state() == relay.as_ref();
        let flow = flow.map_err(|error| {
            if matches {
                error
            } else {
                error.with_status_message(None)
            }
        })?;
        if !matches {
            return Err(SamlError::RelayStateMismatch {
                expected: pending.relay_state().cloned(),
                actual: relay,
            });
        }

        validation.check_sso_replay_policy(crate::SsoResponseBinding::Post, &flow)?;
        let parsed = super::sp::session_from_verified_flow(flow, relay)?;
        self.sp
            .finish_validated_session(parsed, &mut validation, outstanding_logouts, None)
    }
}
