use crate::binding::{build_redirect_url, encode_base64};
use crate::constants::{Binding, ParserType};
use crate::entity::{generate_id, issue_instant_at, BindingContext, EntitySetting};
use crate::error::SamlError;
use crate::flow::{
    validate_received_message, AssertionSignatureRequirement, ExpectedAudience, ExpectedMessage,
    FlowOptions, FlowResultWithSignatureEvidence, HttpRequest, LoginResponseCorrelation, Peer,
    ReceivedMessage, ResponseSignatureRequirement, SignatureCheck, SignedMessageDestination,
};
use crate::idp;
use crate::metadata::{generate_sp_metadata, SpMetadata, SpMetadataInput};
use crate::model::{
    choose_peer_endpoint, validate_name_id_format, ClockSkew, PeerEndpointTransport,
};
use std::time::SystemTime;

mod authn_request;

use crate::xml::write::Prefixes;
pub(crate) use authn_request::AuthnRequestPreferences;
use authn_request::{render_default_authn_request_xml, AuthnRequestXml};

#[derive(Debug, Clone)]
pub(crate) struct Engine {
    pub setting: EntitySetting,
    pub metadata: SpMetadata,
}

#[derive(Default)]
pub(crate) struct LoginRequestOptions<'a> {
    pub relay_state: Option<&'a str>,
    pub force_authn: Option<bool>,
    pub assertion_consumer_service_index: Option<u16>,
    pub assertion_consumer_service_url: Option<&'a str>,
    pub omit_acs_url: bool,
    pub response_binding: Option<Binding>,
    pub endpoint_transport: PeerEndpointTransport,
}

#[derive(Clone, Copy)]
pub(crate) struct LoginResponseParseOptions<'a> {
    expected_recipient: Option<&'a str>,
    now: SystemTime,
    clock_skew: ClockSkew,
    signed_destination: SignedMessageDestination,
}

impl<'a> LoginResponseParseOptions<'a> {
    pub(crate) fn at(now: SystemTime, clock_skew: ClockSkew) -> Self {
        Self {
            expected_recipient: None,
            now,
            clock_skew,
            signed_destination: SignedMessageDestination::Required,
        }
    }

    pub(crate) fn signed_destination(
        mut self,
        signed_destination: SignedMessageDestination,
    ) -> Self {
        self.signed_destination = signed_destination;
        self
    }

    pub(crate) fn expected_recipient(mut self, expected_recipient: &'a str) -> Self {
        self.expected_recipient = Some(expected_recipient);
        self
    }
}

impl Engine {
    pub(crate) fn from_metadata(xml: &str, setting: EntitySetting) -> Result<Self, SamlError> {
        Ok(Self::from_parsed_metadata(
            SpMetadata::from_xml(xml)?,
            setting,
        ))
    }

    pub(crate) fn from_parsed_metadata(metadata: SpMetadata, mut setting: EntitySetting) -> Self {
        setting.want_assertions_signed = metadata.want_assertions_signed();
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
        Self { setting, metadata }
    }

    pub(crate) fn from_config(
        config: &SpMetadataInput,
        setting: EntitySetting,
    ) -> Result<Self, SamlError> {
        Self::from_metadata(&generate_sp_metadata(config)?, setting)
    }

    pub(crate) fn metadata_xml(&self) -> &str {
        self.metadata.as_metadata().metadata_xml()
    }

    fn entity_id(&self) -> &str {
        self.setting
            .entity_id
            .as_deref()
            .or_else(|| self.metadata.as_metadata().entity_id())
            .unwrap_or_default()
    }

    pub(crate) fn create_typed_login_request(
        &self,
        idp: &idp::Engine,
        now: SystemTime,
        binding: Binding,
        options: &LoginRequestOptions<'_>,
        preferences: &AuthnRequestPreferences<'_>,
    ) -> Result<BindingContext, SamlError> {
        let name_id_format = self.setting.default_name_id_format();
        preferences.validate(name_id_format)?;
        let signs = self.metadata.authn_requests_signed()
            || (idp.metadata.want_authn_requests_signed()
                && self.setting.sign_authn_request_when_idp_wants);
        let endpoint = choose_peer_endpoint(
            idp.metadata.single_sign_on_services(binding).collect(),
            |endpoint| endpoint.location.as_str(),
            options.endpoint_transport,
            "Web Browser SSO",
            "SingleSignOnService",
        )?;
        self.setting.check_login_signing_role(endpoint.role)?;
        let destination = endpoint.location;
        let uses_acs_index = options.assertion_consumer_service_index.is_some();
        let response_binding = options.response_binding.unwrap_or(Binding::Post);
        let acs_url = if uses_acs_index || options.omit_acs_url {
            None
        } else {
            Some(
                options
                    .assertion_consumer_service_url
                    .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()))?,
            )
        };
        let (id, xml) = self.login_request_xml(
            now,
            &destination,
            (!uses_acs_index).then_some(response_binding.urn()),
            acs_url,
            options,
            preferences,
        )?;
        let relay_state = options.relay_state.map(str::to_owned);

        if signs {
            return self.signed_request_context(binding, xml, destination, relay_state, id);
        }

        let context = match binding {
            Binding::Redirect => build_redirect_url(
                &destination,
                ParserType::SamlRequest,
                &xml,
                relay_state.as_deref(),
            )?,
            Binding::Post | Binding::SimpleSign => encode_base64(xml.as_bytes()),
            Binding::Artifact => xml,
            Binding::Soap => {
                return Err(SamlError::UnsupportedBinding { binding });
            }
        };
        Ok(BindingContext {
            id,
            context,
            relay_state,
            entity_endpoint: destination,
            binding,
            request_type: "SAMLRequest",
            signature: None,
            sig_alg: None,
        })
    }

    pub(crate) fn login_request_xml(
        &self,
        now: SystemTime,
        destination: &str,
        protocol_binding: Option<&str>,
        acs_url: Option<&str>,
        options: &LoginRequestOptions<'_>,
        preferences: &AuthnRequestPreferences<'_>,
    ) -> Result<(String, String), SamlError> {
        let name_id_format = self.setting.default_name_id_format();
        validate_name_id_format(name_id_format)?;
        let id = generate_id();
        let issue_instant = issue_instant_at(now)?;
        let request = AuthnRequestXml {
            id: &id,
            issue_instant: &issue_instant,
            destination,
            force_authn: options.force_authn,
            protocol_binding,
            assertion_consumer_service_url: acs_url,
            assertion_consumer_service_index: options.assertion_consumer_service_index,
            attribute_consuming_service_index: preferences.attribute_consuming_service_index,
            is_passive: preferences.is_passive,
            provider_name: preferences.provider_name,
            requested_authn_context: preferences.requested_authn_context,
            scoping: preferences.scoping,
            extensions: preferences.extensions,
            issuer: self.entity_id(),
            spid_issuer: preferences.spid_issuer,
            required_subject: preferences.required_subject,
            omit_name_id_policy: preferences.omit_name_id_policy,
            name_id_format,
            sp_name_qualifier: preferences.sp_name_qualifier,
            allow_create: self.setting.allow_create,
        };
        let xml = render_default_authn_request_xml(Prefixes::of(&self.setting)?, &request);
        Ok((id, xml))
    }

    #[cfg(crypto)]
    fn signed_request_context(
        &self,
        binding: Binding,
        xml: String,
        destination: String,
        relay_state: Option<String>,
        id: String,
    ) -> Result<BindingContext, SamlError> {
        use crate::binding::sign_detached_message;
        use crate::crypto::SigningCredential;

        let credential = SigningCredential::from_setting(&self.setting)?;
        credential.require_certificate()?;
        let sig_alg = &self.setting.request_signature_algorithm;

        let (context, signature, sig_alg_out) = match binding {
            Binding::Redirect | Binding::SimpleSign => sign_detached_message(
                &credential,
                binding,
                &xml,
                &destination,
                relay_state.as_deref(),
                ParserType::SamlRequest,
                sig_alg,
            )?,
            Binding::Post => {
                let signed = credential.sign_xml(
                    xml,
                    true,
                    sig_alg,
                    &self.setting.transformation_algorithms,
                    &self.setting.signature_prefix,
                )?;
                (encode_base64(signed.as_bytes()), None, None)
            }
            Binding::Artifact => (
                crate::binding::sign_soap_message(&self.setting, xml)?,
                None,
                None,
            ),
            Binding::Soap => {
                return Err(SamlError::UnsupportedBinding { binding });
            }
        };
        Ok(BindingContext {
            id,
            context,
            relay_state,
            entity_endpoint: destination,
            binding,
            request_type: "SAMLRequest",
            signature,
            sig_alg: sig_alg_out,
        })
    }

    #[cfg(not(crypto))]
    fn signed_request_context(
        &self,
        _binding: Binding,
        _xml: String,
        _destination: String,
        _relay_state: Option<String>,
        _id: String,
    ) -> Result<BindingContext, SamlError> {
        Err(SamlError::Unsupported(
            "signing AuthnRequest requires a crypto provider feature".into(),
        ))
    }

    pub(crate) fn decode_login_response(
        &self,
        binding: Binding,
        request: HttpRequest,
    ) -> Result<ReceivedMessage, SamlError> {
        ReceivedMessage::decode(
            binding,
            ParserType::SamlResponse,
            request,
            self.setting.redirect_inflate_max_bytes,
            self.setting.xml_limits,
        )
    }

    pub(crate) fn parse_unsolicited_login_response_at(
        &self,
        idp: Peer<'_>,
        received: ReceivedMessage,
        options: LoginResponseParseOptions<'_>,
    ) -> Result<FlowResultWithSignatureEvidence, SamlError> {
        self.parse_login_response_inner_with_signature_evidence(
            idp,
            received,
            LoginResponseCorrelation::Unsolicited,
            options,
        )
    }

    pub(crate) fn parse_login_response_with_request_id_at(
        &self,
        idp: Peer<'_>,
        received: ReceivedMessage,
        request_id: &str,
        options: LoginResponseParseOptions<'_>,
    ) -> Result<FlowResultWithSignatureEvidence, SamlError> {
        if request_id.is_empty() {
            return Err(SamlError::InvalidInResponseTo);
        }
        self.parse_login_response_inner_with_signature_evidence(
            idp,
            received,
            LoginResponseCorrelation::MessageId(request_id),
            options,
        )
    }

    fn parse_login_response_inner_with_signature_evidence(
        &self,
        idp: Peer<'_>,
        received: ReceivedMessage,
        correlation: LoginResponseCorrelation<'_>,
        options: LoginResponseParseOptions<'_>,
    ) -> Result<FlowResultWithSignatureEvidence, SamlError> {
        let binding = received.binding();
        let audience = self.entity_id();
        let recipient = match options.expected_recipient {
            Some(recipient) => recipient.to_string(),
            None => self
                .metadata
                .assertion_consumer_location(binding)
                .ok_or_else(|| SamlError::MissingMetadata("AssertionConsumerService".into()))?,
        };
        validate_received_message(
            &FlowOptions {
                binding,
                message: ExpectedMessage::LoginResponse {
                    audience: ExpectedAudience {
                        entity_id: audience,
                        require_restriction: self.setting.require_audience_restriction,
                    },
                    in_response_to: correlation,
                },
                signature_check: SignatureCheck::Require,
                xml_signatures: self.setting.xml_signatures,
                from_issuer: idp.entity_id,
                signing_certs: idp.metadata.signing_key_certificates(),
                hmac_secret: idp.hmac_secret,
                decryption_keys: &self.setting.decryption_keys,
                require_encrypted_assertions: self.setting.is_assertion_encrypted,
                assertion_elements: self.setting.assertion_element_encryption,
                allow_rsa15_key_transport_decryption: self
                    .setting
                    .allow_rsa15_key_transport_decryption,
                allow_cbc_decryption: self.setting.allow_cbc_decryption,
                max_decryption_work: self.setting.max_decryption_work,
                clock_skew: options.clock_skew,
                now: options.now,
                redirect_inflate_max_bytes: self.setting.redirect_inflate_max_bytes,
                xml_limits: self.setting.xml_limits,
                schema_validator: self.setting.schema_validator,
            },
            received,
            Some(recipient.as_str()),
            if self.setting.want_assertions_signed {
                AssertionSignatureRequirement::Direct
            } else {
                AssertionSignatureRequirement::Compatible
            },
            if self.setting.want_message_signed {
                ResponseSignatureRequirement::Required
            } else if self.setting.want_encrypted_cbc_response_signed {
                ResponseSignatureRequirement::RequiredForEncryptedCbc
            } else {
                ResponseSignatureRequirement::Optional
            },
            options.signed_destination,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{decode_base64, deflate_raw_decode, MAX_DEFLATE_RAW_DECODE_BYTES};
    use crate::metadata::{Endpoint, IdpMetadataInput};
    use crate::tests::engine::SpMessages;
    use url::Url;

    fn unsigned_idp() -> Result<idp::Engine, SamlError> {
        idp::Engine::from_config(
            &IdpMetadataInput {
                entity_id: "https://idp.example.com/metadata".into(),
                single_sign_on_services: vec![
                    Endpoint::new(Binding::Redirect, "https://idp.example.com/sso"),
                    Endpoint::new(Binding::Post, "https://idp.example.com/sso"),
                ],
                ..Default::default()
            },
            EntitySetting::default(),
        )
    }

    fn unsigned_sp() -> Result<Engine, SamlError> {
        Engine::from_config(
            &SpMetadataInput {
                entity_id: "https://sp.example.com/metadata".into(),
                assertion_consumer_services: vec![Endpoint::new(
                    Binding::Post,
                    "https://sp.example.com/acs",
                )],
                ..Default::default()
            },
            EntitySetting::default(),
        )
    }

    #[test]
    fn create_unsigned_login_request_redirect_round_trips() -> Result<(), Box<dyn std::error::Error>>
    {
        let ctx = unsigned_sp()?.create_login_request(
            &unsigned_idp()?,
            Binding::Redirect,
            &LoginRequestOptions::default(),
        )?;
        let url = Url::parse(&ctx.context)?;
        let (_, value) = url
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .ok_or("missing SAMLRequest")?;
        let xml = String::from_utf8(deflate_raw_decode(
            &decode_base64(&value)?,
            MAX_DEFLATE_RAW_DECODE_BYTES,
        )?)?;
        assert!(xml.contains("AssertionConsumerServiceURL=\"https://sp.example.com/acs\""));
        assert!(url.query_pairs().all(|(k, _)| k != "Signature"));
        Ok(())
    }

    #[test]
    fn create_unsigned_login_request_post_is_base64() -> Result<(), Box<dyn std::error::Error>> {
        let ctx = unsigned_sp()?.create_login_request(
            &unsigned_idp()?,
            Binding::Post,
            &LoginRequestOptions::default(),
        )?;
        let xml = String::from_utf8(decode_base64(&ctx.context)?)?;
        assert!(xml.starts_with("<samlp:AuthnRequest"));
        Ok(())
    }
}

#[cfg(all(test, crypto))]
mod crypto_tests {
    use super::*;
    use crate::binding::decode_base64;
    use crate::constants::signature_algorithm::RSA_SHA256;
    use crate::crypto::verify_signature;
    use crate::entity::User;
    use crate::idp::LoginResponseOptions;
    use crate::metadata::{Endpoint, IdpMetadataInput};
    use crate::tests::engine::{IdpMessages, SpMessages};

    const IDP_CERT: &str = include_str!("../tests/fixtures/key/idp/cert.cer");
    const SP_PRIVKEY: &str = include_str!("../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    const SP_SIGNING_CERT: &str =
        include_str!("../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

    fn signing_idp() -> Result<idp::Engine, SamlError> {
        idp::Engine::from_config(
            &IdpMetadataInput {
                entity_id: "https://idp.example.com/metadata".into(),
                signing_certs: vec![IDP_CERT.into()],
                want_authn_requests_signed: true,
                single_sign_on_services: vec![
                    Endpoint::new(Binding::Redirect, "https://idp/sso"),
                    Endpoint::new(Binding::Post, "https://idp/sso"),
                ],
                ..Default::default()
            },
            EntitySetting::default(),
        )
    }

    #[test]
    fn parse_signed_response_extracts_name_id() -> Result<(), Box<dyn std::error::Error>> {
        let idp = idp::Engine::from_config(
            &IdpMetadataInput {
                entity_id: "https://idp.example.com/metadata".into(),
                signing_certs: vec![SP_SIGNING_CERT.into()],
                single_sign_on_services: vec![Endpoint::new(Binding::Post, "https://idp/sso")],
                ..Default::default()
            },
            EntitySetting {
                private_key: Some(SP_PRIVKEY.into()),
                signing_cert: Some(SP_SIGNING_CERT.into()),
                request_signature_algorithm: RSA_SHA256.into(),
                ..Default::default()
            },
        )?;
        let sp = Engine::from_config(
            &SpMetadataInput {
                entity_id: "https://sp.example.com/metadata".into(),
                assertion_consumer_services: vec![Endpoint::new(
                    Binding::Post,
                    "http://sp.example.com/demo1/index.php?acs",
                )],
                ..Default::default()
            },
            EntitySetting::default(),
        )?;
        let request_id = "_41e758fee373d51639552c4b040b1090e97f6685";
        let name_id = "_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7";
        let ctx = idp.create_login_response(
            &sp,
            Binding::Post,
            &User::new(name_id),
            &LoginResponseOptions {
                in_response_to: Some(request_id),
                ..Default::default()
            },
        )?;
        let request = HttpRequest::post(vec![("SAMLResponse".into(), ctx.context)]);
        let result =
            sp.parse_login_response_with_request_id(&idp, Binding::Post, &request, request_id)?;
        assert_eq!(result.extract.get_str("nameID"), Some(name_id));
        Ok(())
    }

    #[test]
    fn create_signed_post_request_verifies() -> Result<(), Box<dyn std::error::Error>> {
        let sp = Engine::from_config(
            &SpMetadataInput {
                entity_id: "https://sp.example.com/metadata".into(),
                authn_requests_signed: true,
                assertion_consumer_services: vec![Endpoint::new(Binding::Post, "https://sp/acs")],
                ..Default::default()
            },
            EntitySetting {
                private_key: Some(SP_PRIVKEY.into()),
                signing_cert: Some(SP_SIGNING_CERT.into()),
                request_signature_algorithm: RSA_SHA256.into(),
                ..Default::default()
            },
        )?;
        let ctx = sp.create_login_request(
            &signing_idp()?,
            Binding::Post,
            &LoginRequestOptions::default(),
        )?;
        let signed_xml = String::from_utf8(decode_base64(&ctx.context)?)?;
        let (verified, _) = verify_signature(&signed_xml, &[SP_SIGNING_CERT.to_string()])?;
        assert!(
            verified,
            "signed AuthnRequest should verify with the SP cert"
        );
        Ok(())
    }

    #[test]
    fn create_signed_redirect_request_has_signature() -> Result<(), Box<dyn std::error::Error>> {
        let sp = Engine::from_config(
            &SpMetadataInput {
                entity_id: "https://sp.example.com/metadata".into(),
                authn_requests_signed: true,
                assertion_consumer_services: vec![Endpoint::new(Binding::Post, "https://sp/acs")],
                ..Default::default()
            },
            EntitySetting {
                private_key: Some(SP_PRIVKEY.into()),
                signing_cert: Some(SP_SIGNING_CERT.into()),
                request_signature_algorithm: RSA_SHA256.into(),
                ..Default::default()
            },
        )?;
        let ctx = sp.create_login_request(
            &signing_idp()?,
            Binding::Redirect,
            &LoginRequestOptions::default(),
        )?;
        assert!(ctx.context.contains("&SigAlg="));
        assert!(ctx.context.contains("&Signature="));
        Ok(())
    }
}
