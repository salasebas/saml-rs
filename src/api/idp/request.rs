use super::super::requested_subject::decrypt_requested_subject;
use super::{IdentityProvider, SamlError};
use crate::browser::SsoRequestBinding;
use crate::config::SpDescriptor;
use crate::constants::Binding;
use crate::flow::{MessageAuthentication, Peer, ReceivedMessage};
use crate::model::{
    later_request_version, AuthnRequest, EndpointUrl, ReadAuthnRequest, Received, Refusal,
    RefusedAuthnRequest, RelayState, RequestAge, RequestVersionMismatch, SamlValidationContext,
};

pub(in crate::api) enum LoginRoute<'a> {
    Browser(SsoRequestBinding),
    Paos(&'a EndpointUrl),
}

impl IdentityProvider {
    pub(in crate::api) fn validate_sso_request(
        &self,
        sp: &SpDescriptor,
        peer_sp: Peer<'_>,
        decoded: ReceivedMessage,
        binding: SsoRequestBinding,
        relay_state: Option<RelayState>,
        mut validation: SamlValidationContext<'_>,
    ) -> Result<Received<AuthnRequest>, SamlError> {
        let (
            ReadAuthnRequest {
                request: authn,
                refusal,
            },
            authentication,
        ) = self.read_login_request(
            sp,
            peer_sp,
            decoded,
            LoginRoute::Browser(binding),
            &validation,
        )?;
        if let Some(refusal) = refusal {
            return Err(SamlError::AuthnRequestRefused {
                refusal: Box::new(RefusedAuthnRequest::new(authn, relay_state, refusal)),
            });
        }
        if authentication == MessageAuthentication::Authenticated {
            validation.check_and_store_authn_request(&authn)?;
        }
        Ok(Received::new(
            authn,
            binding.into(),
            relay_state,
            authentication,
        ))
    }

    pub(in crate::api) fn read_login_request(
        &self,
        sp: &SpDescriptor,
        peer_sp: Peer<'_>,
        decoded: ReceivedMessage,
        route: LoginRoute<'_>,
        validation: &SamlValidationContext<'_>,
    ) -> Result<(ReadAuthnRequest, MessageAuthentication), SamlError> {
        let received = self.engine().parse_login_request_at(
            peer_sp,
            decoded,
            validation.now(),
            validation.clock_skew(),
        )?;
        let authentication = received.authentication();
        let unsigned_refusal = authentication == MessageAuthentication::Unauthenticated
            && (sp.metadata().authn_requests_signed()
                || self.engine().metadata.want_authn_requests_signed());
        let authentication = if matches!(route, LoginRoute::Browser(SsoRequestBinding::Artifact)) {
            MessageAuthentication::Authenticated
        } else {
            authentication
        };
        let mut root = received.root.ok_or(SamlError::SignedReferenceMismatch)?;
        let mut xml = received.flow_result.saml_content;
        let later_version = later_request_version(&root)?;
        let ReadAuthnRequest {
            request: authn,
            refusal: content_refusal,
        } = match later_version {
            Some(_) => ReadAuthnRequest {
                request: AuthnRequest::without_content(&root)?,
                refusal: None,
            },
            None => {
                if !unsigned_refusal {
                    decrypt_requested_subject(
                        &mut xml,
                        &mut root,
                        &self.engine().setting,
                        authentication,
                    )?;
                }
                match route {
                    LoginRoute::Browser(_) => AuthnRequest::read(&root, &xml)?,
                    LoginRoute::Paos(_) => AuthnRequest::read_paos(&root, &xml)?,
                }
            }
        };
        match route {
            LoginRoute::Paos(endpoint) => {
                let expected = validation.resolve_recipient_endpoint([endpoint.as_str()])?;
                if let Some(actual) = authn.destination() {
                    if actual.as_str() != expected {
                        return Err(SamlError::destination_mismatch(
                            expected,
                            Some(actual.as_str()),
                        ));
                    }
                }
            }
            LoginRoute::Browser(binding)
                if authn.destination().is_some()
                    || authentication == MessageAuthentication::Authenticated =>
            {
                let mut locations = self
                    .engine()
                    .metadata
                    .single_sign_on_locations(Binding::from(binding))
                    .peekable();
                if locations.peek().is_none() {
                    return Err(SamlError::MissingMetadata("SingleSignOnService".into()));
                }
                let expected = validation.resolve_recipient_endpoint(locations)?;
                let actual = authn.destination().map(EndpointUrl::as_str);
                let required = binding != SsoRequestBinding::Artifact;
                if actual.map_or(required, |url| url != expected) {
                    return Err(SamlError::destination_mismatch(expected, actual));
                }
            }
            LoginRoute::Browser(_) => {}
        }
        let refusal = match (unsigned_refusal, later_version) {
            (true, Some(RequestVersionMismatch::NewerMajor)) => {
                return Err(SamlError::ProtocolProfile(
                    "AuthnRequest declares a later SAML major version and is not signed as required"
                        .into(),
                ));
            }
            (true, Some(RequestVersionMismatch::SameMajor) | None) => Some(Refusal::Unsigned),
            (false, Some(mismatch)) => Some(Refusal::Version(mismatch)),
            (false, None) => match content_refusal {
                Some(refusal) => Some(refusal),
                None => match validation.authn_request_issue_instant_age(authn.issue_instant())? {
                    RequestAge::WithinWindow => None,
                    RequestAge::OutsideWindow => Some(Refusal::OutsideAgeWindow),
                },
            },
        };

        Ok((
            ReadAuthnRequest {
                request: authn,
                refusal,
            },
            authentication,
        ))
    }
}
