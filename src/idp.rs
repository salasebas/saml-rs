use crate::constants::Binding;
use crate::entity::{
    format_idp_issuance_instant, format_saml_utc_date_time, generate_id, idp_issuance_window,
    BindingContext, EntitySetting, IdpIssuanceWindow, User,
};
use crate::error::SamlError;
use crate::flow::{
    AssertionSignatureRequirement, ExpectedMessage, FlowOptions, FlowResultWithSignatureEvidence,
    HttpRequest, MessageWithoutAssertion, Peer, ReceivedMessage, ResponseSignatureRequirement,
    SignatureCheck, SignedMessageDestination,
};
use crate::metadata::{generate_idp_metadata, AcsMetadataEndpoint, IdpMetadata, IdpMetadataInput};
use crate::model::{
    validate_issued_name_id, validate_name_id_format, Attribute, AuthnContextStrengths, ClockSkew,
    IssuedAuthnContext, NameIdPolicy, RequestedAuthnContext, RequestedSubject, SessionIndex,
    Status, TopLevelStatusCode,
};
use crate::sp;
use crate::validator::offset_datetime_from_system_time;
use crate::xml::write::Prefixes;
use crate::xml::OutboundNameIdQualifiers;

mod login_response;
mod posted_response;

use login_response::{
    render_default_login_response, render_error_login_response, ErrorLoginResponseXml,
    LoginResponseXml,
};
use std::net::IpAddr;
use std::time::SystemTime;

#[derive(Default)]
pub(crate) struct LoginResponseOptions<'a> {
    pub in_response_to: Option<&'a str>,
    pub relay_state: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LoginResponseOverrides<'a> {
    #[cfg(crypto)]
    pub(crate) encrypt_identifier: bool,
    #[cfg(crypto)]
    pub(crate) encrypt_assertion: bool,
    pub(crate) acs: Option<&'a AcsMetadataEndpoint>,
    pub(crate) name_id_format: Option<&'a str>,
    pub(crate) name_id_qualifiers: OutboundNameIdQualifiers<'a>,
    pub(crate) issuance_lifetime: Option<time::Duration>,
    pub(crate) status: Option<&'a Status>,
    pub(crate) status_message: Option<&'a str>,
    pub(crate) typed_attributes: &'a [Attribute],
    pub(crate) allow_null_attribute_values: bool,
    pub(crate) authn_context: Option<&'a IssuedAuthnContext>,
    pub(crate) authn_instant: Option<SystemTime>,
    pub(crate) session_not_on_or_after: Option<SystemTime>,
    pub(crate) bearer_address: Option<IpAddr>,
    pub(crate) requested_authn_context: Option<&'a RequestedAuthnContext>,
    pub(crate) authn_context_strengths: Option<&'a AuthnContextStrengths>,
    pub(crate) requested_name_id_policy: Option<&'a NameIdPolicy>,
    pub(crate) requested_subject: Option<&'a RequestedSubject>,
    pub(crate) transformation_algorithms: Option<&'a [String]>,
}

impl LoginResponseOverrides<'_> {
    fn requires_encrypted_id(&self) -> bool {
        self.requested_name_id_policy
            .is_some_and(NameIdPolicy::requires_encrypted_id)
    }

    fn transforms<'a>(&'a self, sp: &'a sp::Engine) -> &'a [String] {
        self.transformation_algorithms
            .unwrap_or(&sp.setting.transformation_algorithms)
    }
}

pub(crate) struct RenderedLoginResponse {
    pub(crate) id: String,
    pub(crate) xml: String,
    pub(crate) session_index: Option<SessionIndex>,
}

pub(crate) struct IssuedLoginResponse {
    pub(crate) context: BindingContext,
    pub(crate) session_index: Option<SessionIndex>,
}

#[derive(Clone, Copy)]
struct LoginResponseRendering<'a> {
    name_id_format: Option<&'a str>,
    name_id_qualifiers: OutboundNameIdQualifiers<'a>,
    issued_at: SystemTime,
    issuance_lifetime: time::Duration,
    status: Option<&'a Status>,
    status_message: Option<&'a str>,
    typed_attributes: &'a [Attribute],
    allow_null_attribute_values: bool,
    authn_context: Option<&'a IssuedAuthnContext>,
    authn_instant: Option<SystemTime>,
    session_not_on_or_after: Option<SystemTime>,
    bearer_address: Option<IpAddr>,
    requested_authn_context: Option<&'a RequestedAuthnContext>,
    authn_context_strengths: Option<&'a AuthnContextStrengths>,
    requested_name_id_policy: Option<&'a NameIdPolicy>,
    requested_subject: Option<&'a RequestedSubject>,
}

#[derive(Debug, Clone)]
pub(crate) struct Engine {
    pub setting: EntitySetting,
    pub metadata: IdpMetadata,
    allow_uppercase_scopes: bool,
}

impl Engine {
    pub(crate) fn from_metadata(xml: &str, setting: EntitySetting) -> Result<Self, SamlError> {
        Ok(Self::from_parsed_metadata(
            IdpMetadata::from_xml(xml)?,
            setting,
        ))
    }

    pub(crate) fn from_parsed_metadata(metadata: IdpMetadata, mut setting: EntitySetting) -> Self {
        let formats = metadata.as_metadata().name_id_formats();
        if !formats.is_empty() {
            setting.name_id_format = formats
                .iter()
                .map(|format| format.as_uri().to_string())
                .collect();
        }
        if setting.entity_id.is_none() {
            setting.entity_id = metadata.as_metadata().entity_id().map(str::to_string);
        }
        Self {
            setting,
            metadata,
            allow_uppercase_scopes: false,
        }
    }

    pub(crate) fn from_config(
        config: &IdpMetadataInput,
        setting: EntitySetting,
    ) -> Result<Self, SamlError> {
        let metadata_xml = generate_idp_metadata(config)?;
        let mut engine = Self::from_metadata(&metadata_xml, setting)?;
        engine.allow_uppercase_scopes = config.allow_uppercase_scopes;
        Ok(engine)
    }

    pub(crate) fn metadata_xml(&self) -> &str {
        self.metadata.as_metadata().metadata_xml()
    }

    pub(crate) fn entity_id(&self) -> String {
        self.setting
            .entity_id
            .clone()
            .or_else(|| self.metadata.as_metadata().entity_id().map(str::to_string))
            .unwrap_or_default()
    }

    fn render_login_response(
        &self,
        sp: &sp::Engine,
        in_response_to: Option<&str>,
        user: &User,
        acs: &str,
        rendering: LoginResponseRendering<'_>,
    ) -> Result<RenderedLoginResponse, SamlError> {
        let prefixes = Prefixes::of(&self.setting)?;
        let in_response_to = in_response_to.filter(|id| !id.is_empty());
        let fallback_status = Status::success();
        let status = rendering.status.unwrap_or(&fallback_status);
        if status.top_level() != TopLevelStatusCode::Success {
            return self.render_error_response(
                prefixes,
                acs,
                in_response_to,
                status,
                rendering.status_message,
                &idp_issuance_window(rendering.issued_at, rendering.issuance_lifetime)?,
            );
        }
        let qualifiers = rendering.name_id_qualifiers;
        let name_id_format = rendering
            .name_id_format
            .or_else(|| self.setting.default_name_id_format());
        validate_name_id_format(name_id_format)?;
        validate_issued_name_id(name_id_format, &user.name_id, qualifiers)?;
        let default_context;
        let authn_context = if let Some(context) = rendering.authn_context {
            context
        } else {
            default_context = IssuedAuthnContext::default();
            &default_context
        };
        let recipient_entity_id = sp.metadata.as_metadata().entity_id();
        self.ensure_request_met(
            &rendering,
            &user.name_id,
            name_id_format,
            authn_context,
            recipient_entity_id,
        )?;
        let window = idp_issuance_window(rendering.issued_at, rendering.issuance_lifetime)?;
        let authenticated = rendering.authn_instant.ok_or_else(|| {
            SamlError::Invalid("a success response needs the authentication instant".into())
        })?;
        let authn_instant = written_authn_instant(authenticated, &window)?;
        let session_not_on_or_after = rendering
            .session_not_on_or_after
            .map(written_session_not_on_or_after)
            .transpose()?;
        let bearer_address = rendering
            .bearer_address
            .map(|address| address.to_canonical().to_string());
        let id = generate_id();
        let assertion_id = generate_id();
        let audience = recipient_entity_id.unwrap_or_default();
        let issuer = self.entity_id();
        let supports_single_logout = !self
            .metadata
            .as_metadata()
            .single_logout_bindings()
            .is_empty();
        let session_index = supports_single_logout
            .then(|| SessionIndex::try_new(assertion_id.as_str()))
            .transpose()?;
        let response = LoginResponseXml {
            prefixes,
            response_id: &id,
            assertion_id: &assertion_id,
            issue_instant: &window.issue_instant,
            destination: acs,
            subject_recipient: acs,
            issuer: &issuer,
            status,
            subject_confirmation_not_on_or_after: &window.expiration,
            conditions_not_before: &window.issue_instant,
            conditions_not_on_or_after: &window.expiration,
            audience,
            name_id_format,
            name_id: &user.name_id,
            name_id_qualifiers: qualifiers,
            in_response_to,
            bearer_address: bearer_address.as_deref(),
            authn_statement: login_response::AuthnStatementXml {
                authn_instant: &authn_instant,
                session_not_on_or_after: session_not_on_or_after.as_deref(),
                session_index: session_index.as_ref().map(SessionIndex::as_str),
                authn_context,
            },
            typed_attributes: rendering.typed_attributes,
            allow_null_attribute_values: rendering.allow_null_attribute_values,
            allow_uppercase_scopes: self.allow_uppercase_scopes,
        };
        let xml = render_default_login_response(&response)?;
        Ok(RenderedLoginResponse {
            id,
            xml,
            session_index,
        })
    }

    fn render_error_response(
        &self,
        prefixes: Prefixes<'_>,
        acs: &str,
        in_response_to: Option<&str>,
        status: &Status,
        status_message: Option<&str>,
        window: &IdpIssuanceWindow,
    ) -> Result<RenderedLoginResponse, SamlError> {
        let id = generate_id();
        let issuer = self.entity_id();
        let xml = render_error_login_response(&ErrorLoginResponseXml {
            prefixes,
            response_id: &id,
            issue_instant: &window.issue_instant,
            destination: acs,
            issuer: &issuer,
            status,
            status_message,
            in_response_to,
        })?;
        Ok(RenderedLoginResponse {
            id,
            xml,
            session_index: None,
        })
    }

    fn ensure_request_met(
        &self,
        rendering: &LoginResponseRendering<'_>,
        name_id: &str,
        name_id_format: Option<&str>,
        authn_context: &IssuedAuthnContext,
        recipient_entity_id: Option<&str>,
    ) -> Result<(), SamlError> {
        let qualifiers = rendering.name_id_qualifiers;
        if let Some(requested) = rendering.requested_authn_context {
            requested.ensure_met_by(authn_context, rendering.authn_context_strengths)?;
        }
        if let Some(policy) = rendering.requested_name_id_policy {
            policy.ensure_met_by(
                name_id_format,
                qualifiers.sp_name_qualifier,
                recipient_entity_id,
            )?;
        }
        if let Some(requested) = rendering.requested_subject {
            requested.ensure_strongly_matched_by(
                name_id,
                name_id_format,
                qualifiers,
                rendering.requested_name_id_policy,
                self.setting.xml_limits,
            )?;
        }
        Ok(())
    }

    pub(crate) fn create_login_response_with_overrides(
        &self,
        sp: &sp::Engine,
        issued_at: SystemTime,
        binding: Binding,
        user: &User,
        options: &LoginResponseOptions<'_>,
        overrides: LoginResponseOverrides<'_>,
    ) -> Result<IssuedLoginResponse, SamlError> {
        if matches!(binding, Binding::Artifact | Binding::Soap) {
            return Err(SamlError::UnsupportedBinding { binding });
        }
        let acs = match overrides.acs {
            Some(acs) => acs.clone(),
            None => sp
                .metadata
                .assertion_consumer_service_endpoint(binding)
                .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()))?,
        };
        let rendered = self.render_login_response(
            sp,
            options.in_response_to,
            user,
            &acs.location,
            LoginResponseRendering {
                name_id_format: overrides.name_id_format,
                name_id_qualifiers: overrides.name_id_qualifiers,
                issued_at,
                issuance_lifetime: overrides
                    .issuance_lifetime
                    .unwrap_or(time::Duration::seconds(300)),
                status: overrides.status,
                status_message: overrides.status_message,
                typed_attributes: overrides.typed_attributes,
                allow_null_attribute_values: overrides.allow_null_attribute_values,
                authn_context: overrides.authn_context,
                authn_instant: overrides.authn_instant,
                session_not_on_or_after: overrides.session_not_on_or_after,
                bearer_address: overrides.bearer_address,
                requested_authn_context: overrides.requested_authn_context,
                authn_context_strengths: overrides.authn_context_strengths,
                requested_name_id_policy: overrides.requested_name_id_policy,
                requested_subject: overrides.requested_subject,
            },
        )?;
        let error_response = overrides
            .status
            .is_some_and(|status| status.top_level() != TopLevelStatusCode::Success);
        let signed = if error_response {
            self.finalize_error_response(binding, &rendered.xml, overrides.transforms(sp))?
        } else {
            self.finalize_login_response(sp, &acs, binding, &rendered.xml, &overrides)?
        };
        let relay = options.relay_state.map(str::to_string);
        let (context, signature, sig_alg) =
            self.bind_response(binding, &signed, &acs.location, relay.as_deref())?;
        Ok(IssuedLoginResponse {
            context: BindingContext {
                id: rendered.id,
                context,
                relay_state: relay,
                entity_endpoint: acs.location,
                binding,
                request_type: "SAMLResponse",
                signature,
                sig_alg,
            },
            session_index: rendered.session_index,
        })
    }

    #[cfg(crypto)]
    pub(crate) fn bind_response(
        &self,
        binding: Binding,
        xml: &str,
        acs: &str,
        relay_state: Option<&str>,
    ) -> Result<(String, Option<String>, Option<String>), SamlError> {
        use crate::binding::{encode_base64, sign_detached_message};
        use crate::constants::ParserType;
        use crate::crypto::SigningCredential;

        match binding {
            Binding::Post => Ok((encode_base64(xml.as_bytes()), None, None)),
            Binding::Redirect | Binding::SimpleSign => {
                let sig_alg = &self.setting.request_signature_algorithm;
                let credential = SigningCredential::from_setting(&self.setting)?;
                sign_detached_message(
                    &credential,
                    binding,
                    xml,
                    acs,
                    relay_state,
                    ParserType::SamlResponse,
                    sig_alg,
                )
            }
            Binding::Artifact | Binding::Soap => Err(SamlError::UnsupportedBinding { binding }),
        }
    }

    #[cfg(not(crypto))]
    pub(crate) fn bind_response(
        &self,
        _binding: Binding,
        _xml: &str,
        _acs: &str,
        _relay_state: Option<&str>,
    ) -> Result<(String, Option<String>, Option<String>), SamlError> {
        Err(SamlError::Unsupported(
            "createLoginResponse requires a crypto provider feature".into(),
        ))
    }

    #[cfg(crypto)]
    fn finalize_error_response(
        &self,
        binding: Binding,
        raw: &str,
        transforms: &[String],
    ) -> Result<String, SamlError> {
        let credential = crate::crypto::SigningCredential::from_setting(&self.setting)?;
        credential.require_certificate()?;
        if binding != Binding::Post {
            return Ok(raw.to_string());
        }
        credential.sign_xml(
            raw,
            true,
            &self.setting.request_signature_algorithm,
            transforms,
            &self.setting.signature_prefix,
        )
    }

    #[cfg(not(crypto))]
    fn finalize_error_response(
        &self,
        _binding: Binding,
        _raw: &str,
        _transforms: &[String],
    ) -> Result<String, SamlError> {
        Err(SamlError::Unsupported(
            "createLoginResponse requires a crypto provider feature".into(),
        ))
    }

    #[cfg(crypto)]
    pub(crate) fn finalize_login_response(
        &self,
        sp: &sp::Engine,
        acs: &AcsMetadataEndpoint,
        binding: Binding,
        raw: &str,
        overrides: &LoginResponseOverrides<'_>,
    ) -> Result<String, SamlError> {
        use crate::config::IdentifierEncryptionPolicy;
        use crate::crypto::{
            enc::{
                encrypt_assertion_elements, encrypt_assertion_with_key_transport,
                EncryptionRecipient,
            },
            SigningCredential,
        };

        let credential = SigningCredential::from_setting(&self.setting)?;
        credential.require_certificate()?;
        let sig_alg = &self.setting.request_signature_algorithm;

        let mut xml = raw.to_string();
        let transforms = overrides.transforms(sp);

        let recipient = EncryptionRecipient::from_setting(
            sp.metadata
                .as_metadata()
                .role_encryption_descriptors(acs.role),
            &self.setting,
        );
        let mut element_encryption = self.setting.assertion_element_encryption;
        let request_requires_encryption = element_encryption.identifiers
            == IdentifierEncryptionPolicy::PlaintextIdentifiers
            && overrides.requires_encrypted_id();
        if request_requires_encryption || overrides.encrypt_identifier {
            element_encryption.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers;
        }
        if element_encryption.is_selected() {
            xml = match encrypt_assertion_elements(&xml, &recipient, element_encryption) {
                Err(SamlError::MissingMetadata(_) | SamlError::Crypto { .. })
                    if request_requires_encryption =>
                {
                    return Err(SamlError::NameIdPolicyRequiresEncryptedId)
                }
                result => result?,
            };
        }
        if sp.metadata.want_assertions_signed() {
            xml = credential.sign_xml(
                &xml,
                false,
                sig_alg,
                transforms,
                &self.setting.signature_prefix,
            )?;
        }
        if self.setting.is_assertion_encrypted || overrides.encrypt_assertion {
            xml = encrypt_assertion_with_key_transport(
                &xml,
                &recipient,
                &self.setting.tag_prefix_assertion,
            )?;
        }
        if binding == Binding::Post {
            xml = credential.sign_xml(
                &xml,
                true,
                sig_alg,
                transforms,
                &self.setting.signature_prefix,
            )?;
        }
        Ok(xml)
    }

    #[cfg(not(crypto))]
    pub(crate) fn finalize_login_response(
        &self,
        _sp: &sp::Engine,
        _acs: &AcsMetadataEndpoint,
        _binding: Binding,
        _raw: &str,
        overrides: &LoginResponseOverrides<'_>,
    ) -> Result<String, SamlError> {
        if overrides.requires_encrypted_id() {
            return Err(SamlError::NameIdPolicyRequiresEncryptedId);
        }
        Err(SamlError::Unsupported(
            "createLoginResponse requires a crypto provider feature".into(),
        ))
    }

    pub(crate) fn decode_login_request(
        &self,
        binding: Binding,
        request: HttpRequest,
    ) -> Result<ReceivedMessage<'static>, SamlError> {
        ReceivedMessage::decode(
            binding,
            crate::constants::ParserType::SamlRequest,
            std::borrow::Cow::Owned(request),
            self.setting.redirect_inflate_max_bytes,
            self.setting.xml_limits,
        )
    }

    pub(crate) fn parse_login_request_at(
        &self,
        sp: Peer<'_>,
        received: ReceivedMessage<'_>,
        now: SystemTime,
        clock_skew: ClockSkew,
    ) -> Result<FlowResultWithSignatureEvidence, SamlError> {
        crate::flow::validate_received_message(
            &FlowOptions::for_message_without_assertion(
                MessageWithoutAssertion {
                    binding: received.binding(),
                    message: ExpectedMessage::AuthnRequest,
                    signature_check: SignatureCheck::VerifyIfPresent,
                    now,
                    clock_skew,
                },
                &self.setting,
                sp,
            ),
            received,
            None,
            AssertionSignatureRequirement::Compatible,
            ResponseSignatureRequirement::Optional,
            SignedMessageDestination::Required,
        )
    }
}

const AUTHN_INSTANT_LEAD_TOLERANCE_SECS: i64 = 180;

fn written_authn_instant(
    authenticated: SystemTime,
    window: &IdpIssuanceWindow,
) -> Result<String, SamlError> {
    let authenticated = offset_datetime_from_system_time(authenticated)
        .ok()
        .filter(|instant| instant.year() >= 1)
        .ok_or_else(|| {
            SamlError::Invalid("AuthnInstant is outside the supported SAML time range".into())
        })?;
    let written = format_saml_utc_date_time(authenticated);
    let lead_secs = authenticated.unix_timestamp() - window.issued_at.unix_timestamp();
    if lead_secs > AUTHN_INSTANT_LEAD_TOLERANCE_SECS {
        return Err(SamlError::Invalid(format!(
            "AuthnInstant {written} is more than {AUTHN_INSTANT_LEAD_TOLERANCE_SECS} seconds later than the response IssueInstant {}",
            window.issue_instant
        )));
    }
    Ok(written)
}

fn written_session_not_on_or_after(deadline: SystemTime) -> Result<String, SamlError> {
    let deadline = offset_datetime_from_system_time(deadline)
        .ok()
        .filter(|instant| (1..=9999).contains(&instant.year()))
        .ok_or_else(|| {
            SamlError::Invalid(
                "SessionNotOnOrAfter is outside the supported SAML time range".into(),
            )
        })?;
    Ok(format_idp_issuance_instant(deadline, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::Binding;
    use crate::metadata::{Endpoint, SpMetadataInput};
    use crate::sp::LoginRequestOptions;
    use crate::tests::engine::{IdpMessages, SpMessages};

    const IDPMETA: &str = include_str!("../tests/fixtures/misc/idpmeta.xml");

    fn unsigned_idp() -> Result<Engine, SamlError> {
        Engine::from_config(
            &IdpMetadataInput {
                entity_id: "https://idp.example.com/metadata".into(),
                single_sign_on_services: vec![Endpoint::new(Binding::Post, "https://idp/sso")],
                ..Default::default()
            },
            EntitySetting::default(),
        )
    }

    fn unsigned_sp(entity_id: &str) -> Result<sp::Engine, SamlError> {
        sp::Engine::from_config(
            &SpMetadataInput {
                entity_id: entity_id.into(),
                assertion_consumer_services: vec![Endpoint::new(Binding::Post, "https://sp/acs")],
                ..Default::default()
            },
            EntitySetting::default(),
        )
    }

    #[test]
    fn from_metadata_reads_redirect_sso_endpoint() -> Result<(), Box<dyn std::error::Error>> {
        let idp = Engine::from_metadata(IDPMETA, EntitySetting::default())?;
        assert_eq!(
            idp.metadata
                .single_sign_on_location(Binding::Redirect)
                .as_deref(),
            Some("https://idp.example.org/sso/SingleSignOnService")
        );
        Ok(())
    }

    #[test]
    fn idp_from_config_rejects_missing_sso() {
        let cfg = IdpMetadataInput {
            entity_id: "https://idp.example.com/metadata".into(),
            ..Default::default()
        };

        let result = Engine::from_config(&cfg, EntitySetting::default());

        assert!(matches!(
            result,
            Err(SamlError::MissingMetadata(name)) if name == "SingleSignOnService"
        ));
    }

    #[test]
    fn parse_login_request_accepts_matching_sp_issuer() -> Result<(), Box<dyn std::error::Error>> {
        let idp = unsigned_idp()?;
        let sp = unsigned_sp("https://sp.example.com/metadata")?;
        let ctx = sp.create_login_request(&idp, Binding::Post, &LoginRequestOptions::default())?;
        let request = HttpRequest::post(vec![("SAMLRequest".into(), ctx.context)]);

        let result = idp.parse_login_request(&sp, Binding::Post, &request)?;

        assert_eq!(
            result.extract.get_str("issuer"),
            Some("https://sp.example.com/metadata")
        );
        Ok(())
    }

    #[test]
    fn parse_login_request_rejects_unexpected_sp_issuer() -> Result<(), Box<dyn std::error::Error>>
    {
        let idp = unsigned_idp()?;
        let expected_sp = unsigned_sp("https://expected-sp.example.com/metadata")?;
        let attacker_sp = unsigned_sp("https://attacker-sp.example.com/metadata")?;
        let ctx = attacker_sp.create_login_request(
            &idp,
            Binding::Post,
            &LoginRequestOptions::default(),
        )?;
        let request = HttpRequest::post(vec![("SAMLRequest".into(), ctx.context)]);

        let result = idp.parse_login_request(&expected_sp, Binding::Post, &request);

        assert!(matches!(result, Err(SamlError::IssuerMismatch { .. })));
        Ok(())
    }
}

#[cfg(all(test, crypto))]
mod crypto_tests {
    use super::*;
    use crate::constants::signature_algorithm::RSA_SHA256;
    use crate::metadata::{Endpoint, SpMetadataInput};
    use crate::sp::LoginRequestOptions;
    use crate::tests::engine::{IdpMessages, SpMessages};

    const PRIVKEY: &str = include_str!("../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    const CERT: &str = include_str!("../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

    fn signing_setting() -> EntitySetting {
        EntitySetting {
            private_key: Some(PRIVKEY.into()),
            signing_cert: Some(CERT.into()),
            request_signature_algorithm: RSA_SHA256.into(),
            ..Default::default()
        }
    }

    fn idp_with_setting(setting: EntitySetting) -> Result<Engine, SamlError> {
        Engine::from_config(
            &IdpMetadataInput {
                entity_id: "https://idp.example.com/metadata".into(),
                signing_certs: vec![CERT.into()],
                want_authn_requests_signed: true,
                single_sign_on_services: vec![Endpoint::new(Binding::Post, "https://idp/sso")],
                ..Default::default()
            },
            setting,
        )
    }

    fn idp() -> Result<Engine, SamlError> {
        idp_with_setting(signing_setting())
    }

    fn signed_sp(entity_id: &str) -> Result<sp::Engine, SamlError> {
        sp::Engine::from_config(
            &SpMetadataInput {
                entity_id: entity_id.into(),
                authn_requests_signed: true,
                want_assertions_signed: true,
                signing_certs: vec![CERT.into()],
                assertion_consumer_services: vec![Endpoint::new(Binding::Post, "https://sp/acs")],
                ..Default::default()
            },
            signing_setting(),
        )
    }

    fn sp() -> Result<sp::Engine, SamlError> {
        signed_sp("https://sp.example.com/metadata")
    }

    #[test]
    fn idp_response_consumed_by_sp() -> Result<(), Box<dyn std::error::Error>> {
        let (idp, sp) = (idp()?, sp()?);
        let ctx = idp.create_login_response(
            &sp,
            Binding::Post,
            &User::new("user@example.com"),
            &LoginResponseOptions {
                in_response_to: Some("_req123"),
                ..Default::default()
            },
        )?;
        let request = HttpRequest::post(vec![("SAMLResponse".into(), ctx.context)]);
        let result =
            sp.parse_login_response_with_request_id(&idp, Binding::Post, &request, "_req123")?;
        assert_eq!(result.extract.get_str("nameID"), Some("user@example.com"));
        assert_eq!(
            result.extract.get_str("issuer"),
            Some("https://idp.example.com/metadata")
        );
        Ok(())
    }

    #[test]
    fn a_request_id_that_is_not_an_ncname_is_not_written_as_in_response_to(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (idp, sp) = (idp()?, sp()?);
        let failure = Status::responder();
        for status in [None, Some(&failure)] {
            let create = |request_id| {
                idp.create_login_response_with_overrides(
                    &sp,
                    SystemTime::now(),
                    Binding::Post,
                    &User::new("user@example.com"),
                    &LoginResponseOptions {
                        in_response_to: Some(request_id),
                        ..Default::default()
                    },
                    LoginResponseOverrides {
                        status,
                        authn_instant: Some(SystemTime::now()),
                        ..LoginResponseOverrides::default()
                    },
                )
            };
            create("_req123")?;
            assert!(matches!(
                create("1-not-an-ncname"),
                Err(SamlError::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn raw_login_response_defaults_to_a_five_minute_issuance_window(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::binding::decode_base64;
        use crate::xml::dom::parse_document;
        use time::{format_description::well_known::Rfc3339, OffsetDateTime};

        let idp = idp()?;
        let sp = sp()?;
        let ctx = idp.create_login_response(
            &sp,
            Binding::Post,
            &User::new("user@example.com"),
            &LoginResponseOptions {
                in_response_to: Some("_req123"),
                ..Default::default()
            },
        )?;
        let xml = String::from_utf8(decode_base64(&ctx.context)?)?;
        let document = parse_document(&xml, crate::XmlLimits::default())?;
        let response_issue_instant = document
            .root
            .attr("IssueInstant")
            .ok_or("missing Response IssueInstant")?;
        let assertion = document
            .root
            .children
            .iter()
            .find(|node| node.local_name == "Assertion")
            .ok_or("missing Assertion")?;
        let assertion_issue_instant = assertion
            .attr("IssueInstant")
            .ok_or("missing Assertion IssueInstant")?;
        let conditions = assertion
            .children
            .iter()
            .find(|node| node.local_name == "Conditions")
            .ok_or("missing Conditions")?;
        let conditions_not_before = conditions
            .attr("NotBefore")
            .ok_or("missing Conditions NotBefore")?;
        let conditions_expiration = conditions
            .attr("NotOnOrAfter")
            .ok_or("missing Conditions NotOnOrAfter")?;
        let bearer_expiration = assertion
            .children
            .iter()
            .find(|node| node.local_name == "Subject")
            .and_then(|node| {
                node.children
                    .iter()
                    .find(|node| node.local_name == "SubjectConfirmation")
            })
            .and_then(|node| {
                node.children
                    .iter()
                    .find(|node| node.local_name == "SubjectConfirmationData")
            })
            .and_then(|node| node.attr("NotOnOrAfter"))
            .ok_or("missing SubjectConfirmationData NotOnOrAfter")?;

        assert_eq!(response_issue_instant, assertion_issue_instant);
        assert_eq!(response_issue_instant, conditions_not_before);
        assert_eq!(conditions_expiration, bearer_expiration);
        assert_eq!(
            OffsetDateTime::parse(conditions_expiration, &Rfc3339)?
                - OffsetDateTime::parse(response_issue_instant, &Rfc3339)?,
            time::Duration::minutes(5)
        );
        Ok(())
    }

    #[test]
    fn parse_signed_login_request() -> Result<(), Box<dyn std::error::Error>> {
        use crate::binding::decode_base64;
        let (idp, sp) = (idp()?, sp()?);
        let ctx = sp.create_login_request(&idp, Binding::Post, &LoginRequestOptions::default())?;
        let request = HttpRequest::post(vec![("SAMLRequest".into(), ctx.context.clone())]);
        let result = idp.parse_login_request(&sp, Binding::Post, &request)?;
        let signed_xml = String::from_utf8(decode_base64(&ctx.context)?)?;
        assert!(signed_xml.contains("<ds:Signature"));
        assert_eq!(result.extract.get_str("request.id"), Some(ctx.id.as_str()));
        Ok(())
    }

    #[test]
    fn parse_signed_login_request_rejects_unexpected_sp_issuer(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let idp = idp()?;
        let expected_sp = sp()?;
        let attacker_sp = signed_sp("https://attacker-sp.example.com/metadata")?;
        let ctx = attacker_sp.create_login_request(
            &idp,
            Binding::Post,
            &LoginRequestOptions::default(),
        )?;
        let request = HttpRequest::post(vec![("SAMLRequest".into(), ctx.context)]);

        let result = idp.parse_login_request(&expected_sp, Binding::Post, &request);

        assert!(matches!(result, Err(SamlError::IssuerMismatch { .. })));
        Ok(())
    }
}
