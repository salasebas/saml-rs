use crate::api::idp::LoginRoute;
use crate::api::peer::{ensure_entity_id, sp_engine_at};
use crate::api::{ServiceProviderPeer, SsoOutcome};
use crate::flow::{MessageAuthentication, Peer, ReceivedMessage};
use crate::model::{
    AuthnRequest, AuthnRequestRefusalReason, EndpointUrl, ReadAuthnRequest, RefusedAuthnRequest,
    SamlValidationContext, SsoResponse,
};

use super::protocol::{idp_to_ecp_envelope, read_paos_request, IdpToEcp};
use super::{resolve_paos_acs, PaosHttpResponse, SamlError};

/// A login request received from an enhanced client over SOAP.
#[derive(Debug, Clone)]
pub struct PaosRequest {
    message: AuthnRequest,
    authentication: MessageAuthentication,
}

impl PaosRequest {
    /// The SP's request. Check [authentication](Self::authentication) before trusting its contents.
    pub fn message(&self) -> &AuthnRequest {
        &self.message
    }

    /// Whether the IdP verified the SP's signature on the request.
    pub fn authentication(&self) -> MessageAuthentication {
        self.authentication
    }
}

/// A request that [the IdP can answer](ServiceProviderPeer::respond_paos_login_refusal) with a SAML error.
#[derive(Debug, Clone)]
pub struct RefusedPaosRequest(RefusedAuthnRequest);

impl RefusedPaosRequest {
    /// Why the IdP refused the login.
    pub fn reason(&self) -> AuthnRequestRefusalReason {
        self.0.reason()
    }

    /// Local diagnostic, if any. Keep it out of the SOAP response.
    pub fn error(&self) -> Option<&SamlError> {
        self.0.error()
    }
}

impl ServiceProviderPeer<'_> {
    /// Validate an enhanced client's SOAP request for the selected SP.
    ///
    /// Supply the trusted local SOAP endpoint that received the envelope.
    /// The IdP checks any `Destination` against this endpoint. It checks
    /// the PAOS assertion consumer against SP metadata before it records
    /// an accepted, signed request in the replay cache.
    /// Set [a request age limit](SamlValidationContext::with_authn_request_age)
    /// and [replay retention](SamlValidationContext::with_replay_retention)
    /// longer than that limit plus both clock skew tolerances. A cache
    /// alone has no expiry for an `AuthnRequest`.
    ///
    /// Authenticate the principal before issuing an assertion. Honour
    /// `ForceAuthn`, `IsPassive`, and the requested authentication context.
    ///
    /// # Errors
    ///
    /// Answer [`SamlError::PaosRequestRefused`] with
    /// [`Self::respond_paos_login_refusal`]. Other errors include invalid
    /// SOAP, signature, issuer, endpoint, metadata, and replay failures.
    pub fn receive_paos_login(
        self,
        envelope: &str,
        soap_endpoint: &EndpointUrl,
        mut validation: SamlValidationContext<'_>,
    ) -> Result<PaosRequest, SamlError> {
        let setting = &self.idp.engine().setting;
        let xml = read_paos_request(envelope, setting.xml_limits)?;
        crate::schema::validate(envelope, setting.schema_validator)?;
        let peer = Peer::from_sp(self.sp, validation.now())?;
        let (ReadAuthnRequest { request, refusal }, authentication) = self.idp.read_login_request(
            self.sp,
            peer,
            ReceivedMessage::soap(xml),
            LoginRoute::Paos(soap_endpoint),
            &validation,
        )?;
        if let Some(refusal) = refusal {
            return Err(SamlError::PaosRequestRefused {
                refusal: Box::new(RefusedPaosRequest(RefusedAuthnRequest::new(
                    request, None, refusal,
                ))),
            });
        }
        let acs = resolve_paos_acs(self.sp.metadata(), Some(&request))?;
        setting.check_login_signing_role(acs.role)?;
        if authentication == MessageAuthentication::Authenticated {
            validation.check_and_store_authn_request(&request)?;
        }
        Ok(PaosRequest {
            message: request,
            authentication,
        })
    }

    /// Answer the enhanced client with a signed SAML response over SOAP.
    ///
    /// Use a failure outcome if you cannot authenticate the principal.
    /// Both success and failure use HTTP 200.
    ///
    /// # Errors
    ///
    /// Returns an error if the request names a different SP, metadata
    /// or the PAOS endpoint no longer applies, the outcome violates the
    /// request or issuance policy, or signing or encryption fails.
    pub fn respond_paos_login(
        self,
        request: &PaosRequest,
        outcome: impl Into<SsoOutcome>,
    ) -> Result<PaosHttpResponse<SsoResponse>, SamlError> {
        self.issue_paos_login(request.message(), outcome.into())
    }

    /// Return the SAML error status for a refused PAOS request over SOAP.
    ///
    /// # Errors
    ///
    /// Returns an error if the issuer, metadata, PAOS endpoint, or signing
    /// credentials cannot support the response.
    pub fn respond_paos_login_refusal(
        self,
        refusal: &RefusedPaosRequest,
    ) -> Result<PaosHttpResponse<SsoResponse>, SamlError> {
        self.issue_paos_login(
            &refusal.0.request,
            SsoOutcome::Failure(refusal.0.status.clone()),
        )
    }

    fn issue_paos_login(
        self,
        request: &AuthnRequest,
        mut outcome: SsoOutcome,
    ) -> Result<PaosHttpResponse<SsoResponse>, SamlError> {
        ensure_entity_id(request.issuer(), self.sp.entity_id())?;
        let now = self.idp.now();
        let sp = sp_engine_at(self.sp, now)?;
        let acs = resolve_paos_acs(&sp.metadata, Some(request))?;
        let engine = self.idp.engine();
        engine.setting.check_login_signing_role(acs.role)?;
        let (user, overrides) = self.idp.login_response_parts(
            outcome.take_parts()?,
            Some(request),
            acs.role,
            &acs.location,
        );
        let issued = engine.render_posted_sso_response(
            sp,
            now,
            &user,
            Some(request.id().as_str()),
            overrides,
        )?;
        let envelope = idp_to_ecp_envelope(&IdpToEcp {
            assertion_consumer_service_url: &acs.location,
            response_xml: &issued.xml,
        });
        let mut response = PaosHttpResponse::from_parts(crate::soap::RESPONSE_HEADERS, envelope);
        response.session_index = issued.session_index;
        Ok(response)
    }
}
