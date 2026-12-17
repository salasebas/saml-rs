#![cfg(crypto)]

mod asynchronous;
mod elliptic_curve;
mod request_age;
mod response_location;

#[path = "typed_slo/schema_validation.rs"]
mod schema_validation;

#[path = "typed_slo/reason.rs"]
mod reason;

#[path = "typed_slo/status_message.rs"]
mod status_message;

#[path = "typed_slo/name_id_strings.rs"]
mod name_id_strings;

#[path = "typed_slo/issue_instant.rs"]
mod issue_instant;

mod prefixes;
mod session_matching;
mod soap_response_destination;
mod soap_signature_context;
mod soap_trailers;

#[path = "typed_slo/version_refusals.rs"]
mod version_refusals;

#[path = "typed_slo/malformed_requests.rs"]
mod malformed_requests;

#[path = "typed_slo/signature_denied.rs"]
mod signature_denied;

#[path = "typed_slo/simplesign_xml_signature.rs"]
mod simplesign_xml_signature;

#[path = "typed_slo/expired_requests.rs"]
mod expired_requests;

use super::common;
use saml_rs::tests::engine::LogoutUser;

#[cfg(feature = "crypto-rustcrypto")]
#[path = "typed_slo/peer_hmac.rs"]
mod peer_hmac;

use super::replay_cache;
use super::sso_flow_document::set_authn_statements;

use replay_cache::RecordingReplayCache;

use common::signing_credentials;

use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use saml_rs::binding::{
    append_signature, build_redirect_octet, deflate_raw_decode, deflate_raw_encode,
    MAX_DEFLATE_RAW_DECODE_BYTES,
};
use saml_rs::constants::Binding;
use saml_rs::constants::{
    signature_algorithm::RSA_SHA256,
    transform_algorithm::{C14N, ENVELOPED_SIGNATURE, EXC_C14N},
    ParserType,
};
use saml_rs::crypto::{keys::read_private_key, sign_octet_string, sign_saml_xml};
use saml_rs::error::{SignatureVerificationReason, TimeWindowField};
use saml_rs::flow::FlowResult;
use saml_rs::model::ParsedSsoSession;
use saml_rs::util::Value;
use saml_rs::xml::dom::parse_document;
use saml_rs::xml::extract;
use saml_rs::xml::fields::login_response_fields;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, AudienceValidationPolicy, AuthnRequestSigningPolicy,
    AuthnRequestValidationPolicy, ClockSkew, Credentials, EndpointUrl, EntityId, FormField,
    IdentityProvider, IdpConfig, IdpDescriptor, IdpValidationPolicy, Inbound, LogoutBinding,
    LogoutCompleted, LogoutRequest, LogoutRequestRefusalReason, LogoutResponse, LogoutSubject,
    MessageConfidentiality, MessageIntegrity, MetadataTrustPolicy, NameId, NameIdFormat, Outbound,
    OutboundDelivery, PartyAuthentication, PendingLogoutRequest, PendingLogoutRequestSnapshot,
    Received, RelayState, ReplayCache, ReplayPolicy, RespondSlo, RespondSso, SamlError,
    SamlValidationContext, ServiceProvider, SessionIndex, SloEndpoint, SoapBodyElement,
    SoapChannel, SoapRequest, SoapResponse, SpConfig, SpDescriptor, SpValidationPolicy,
    SsoAssertion, SsoEndpoint, SsoSession, StartSlo, Status, StatusMessage, SubordinateStatusCode,
    MAX_RECEIVED_RELAY_STATE_BYTES,
};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use url::Url;

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const SP_ACS_POST: &str = "https://sp.example.com/acs/post";
const SP_SLO_POST: &str = "https://sp.example.com/slo/post";
const SP_SLO_REDIRECT: &str = "https://sp.example.com/slo/redirect";
const SP_SLO_SIMPLESIGN: &str = "https://sp.example.com/slo/simple-sign";
const IDP_SSO_POST: &str = "https://idp.example.com/sso/post";
const IDP_SLO_POST: &str = "https://idp.example.com/slo/post";
const IDP_SLO_REDIRECT: &str = "https://idp.example.com/slo/redirect";
const IDP_SLO_SIMPLESIGN: &str = "https://idp.example.com/slo/simple-sign";
const SP_SLO_SOAP: &str = "https://sp.example.com/slo/soap";
const IDP_SLO_SOAP: &str = "https://idp.example.com/slo/soap";

const ALL_LOGOUT_BINDINGS: [LogoutBinding; 3] = [
    LogoutBinding::Post,
    LogoutBinding::Redirect,
    LogoutBinding::SimpleSign,
];
const LOGOUT_BINDINGS_WITH_SOAP: [LogoutBinding; 4] = [
    LogoutBinding::Post,
    LogoutBinding::Redirect,
    LogoutBinding::SimpleSign,
    LogoutBinding::Soap,
];
const UNSIGNED_BINDINGS: [LogoutBinding; 2] = [LogoutBinding::Post, LogoutBinding::Redirect];

const PRIVKEY: &str = include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
const CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

#[derive(Debug, Clone, Copy)]
enum LocalSloRole {
    Sp,
    Idp,
}

const LOCAL_SLO_ROLES: [LocalSloRole; 2] = [LocalSloRole::Sp, LocalSloRole::Idp];

struct SloEndpointSet {
    post: &'static str,
    redirect: &'static str,
    simple_sign: &'static str,
    soap: &'static str,
}

impl SloEndpointSet {
    fn for_binding(&self, binding: LogoutBinding) -> &'static str {
        match binding {
            LogoutBinding::Post => self.post,
            LogoutBinding::Redirect => self.redirect,
            LogoutBinding::SimpleSign => self.simple_sign,
            LogoutBinding::Soap => self.soap,
        }
    }
}

impl LocalSloRole {
    fn endpoint(self, binding: LogoutBinding) -> &'static str {
        let endpoints = match self {
            Self::Sp => SloEndpointSet {
                post: SP_SLO_POST,
                redirect: SP_SLO_REDIRECT,
                simple_sign: SP_SLO_SIMPLESIGN,
                soap: SP_SLO_SOAP,
            },
            Self::Idp => SloEndpointSet {
                post: IDP_SLO_POST,
                redirect: IDP_SLO_REDIRECT,
                simple_sign: IDP_SLO_SIMPLESIGN,
                soap: IDP_SLO_SOAP,
            },
        };
        endpoints.for_binding(binding)
    }
}

fn signing_sp_validation() -> SpValidationPolicy {
    SpValidationPolicy {
        assertion_signatures: AssertionSignaturePolicy::RequireSigned,
        authn_request_signing: AuthnRequestSigningPolicy::Sign,
        audience: AudienceValidationPolicy::RequireRestriction,
        ..SpValidationPolicy::default()
    }
}

fn signed_authn_request_idp_validation() -> IdpValidationPolicy {
    IdpValidationPolicy {
        authn_request_signatures: AuthnRequestValidationPolicy::RequireSigned,
        ..IdpValidationPolicy::default()
    }
}

fn sp_config() -> Result<SpConfig, SamlError> {
    sp_config_with_validation(signing_sp_validation())
}

fn sp_config_with_validation(validation: SpValidationPolicy) -> Result<SpConfig, SamlError> {
    sp_config_builder(validation)?.build()
}

fn sp_config_builder(
    validation: SpValidationPolicy,
) -> Result<saml_rs::SpConfigBuilder, SamlError> {
    Ok(SpConfig::builder(
        EntityId::try_new(SP_ENTITY_ID)?,
        AcsEndpoint::post(SP_ACS_POST)?,
    )
    .slo_endpoint(SloEndpoint::post(SP_SLO_POST)?)
    .slo_endpoint(SloEndpoint::redirect(SP_SLO_REDIRECT)?)
    .slo_endpoint(SloEndpoint::simple_sign(SP_SLO_SIMPLESIGN)?)
    .slo_endpoint(SloEndpoint::soap(SP_SLO_SOAP)?)
    .credentials(signing_credentials())
    .validation(validation))
}

fn idp_config() -> Result<IdpConfig, SamlError> {
    idp_config_with_validation(signed_authn_request_idp_validation())
}

fn idp_config_with_validation(validation: IdpValidationPolicy) -> Result<IdpConfig, SamlError> {
    idp_config_builder(validation)?.build()
}

fn idp_config_builder(
    validation: IdpValidationPolicy,
) -> Result<saml_rs::IdpConfigBuilder, SamlError> {
    Ok(IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::post(IDP_SSO_POST)?,
    )
    .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?)
    .slo_endpoint(SloEndpoint::redirect(IDP_SLO_REDIRECT)?)
    .slo_endpoint(SloEndpoint::simple_sign(IDP_SLO_SIMPLESIGN)?)
    .slo_endpoint(SloEndpoint::soap(IDP_SLO_SOAP)?)
    .credentials(signing_credentials())
    .validation(validation))
}

fn idp_config_with_issuance(
    lifetime: Duration,
    credentials: Credentials,
    validation: IdpValidationPolicy,
) -> Result<IdpConfig, SamlError> {
    IdpConfig::builder(
        EntityId::try_new(IDP_ENTITY_ID)?,
        SsoEndpoint::post(IDP_SSO_POST)?,
    )
    .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?)
    .slo_endpoint(SloEndpoint::redirect(IDP_SLO_REDIRECT)?)
    .slo_endpoint(SloEndpoint::simple_sign(IDP_SLO_SIMPLESIGN)?)
    .slo_endpoint(SloEndpoint::soap(IDP_SLO_SOAP)?)
    .credentials(credentials)
    .issuance_lifetime(lifetime)
    .validation(validation)
    .build()
}

fn facades() -> Result<(saml_rs::ServiceProvider, saml_rs::IdentityProvider), SamlError> {
    Ok((
        ServiceProvider::new(sp_config()?),
        IdentityProvider::new(idp_config()?),
    ))
}

fn descriptors(
    sp: &saml_rs::ServiceProvider,
    idp: &saml_rs::IdentityProvider,
) -> Result<(SpDescriptor, IdpDescriptor), SamlError> {
    let sp_descriptor = SpDescriptor::from_metadata_xml(
        EntityId::try_new(SP_ENTITY_ID)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;
    Ok((sp_descriptor, idp_descriptor))
}

fn subject() -> Result<LogoutSubject, SamlError> {
    Ok(LogoutSubject::new(NameId::new("alice@example.com"))
        .with_session_index(SessionIndex::try_new("_session123")?))
}

fn validation() -> SamlValidationContext<'static> {
    SamlValidationContext::new(SystemTime::now(), saml_rs::ReplayPolicy::NoCache)
}

fn validation_with_cache(cache: &mut dyn ReplayCache) -> SamlValidationContext<'_> {
    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(cache))
        .with_replay_retention(Duration::from_secs(5 * 60))
}

fn post_fields<Message>(outbound: &Outbound<Message>) -> Result<Vec<FormField>, SamlError> {
    Ok(outbound.post_form()?.fields().to_vec())
}

fn logout_request_input(
    outbound: &Outbound<LogoutRequest>,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutRequest>, SamlError> {
    match binding {
        LogoutBinding::Redirect => {
            let url = outbound.redirect_url()?;
            let (_, query) = url
                .split_once('?')
                .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::Post => Ok(Inbound::post(post_fields(outbound)?)),
        LogoutBinding::SimpleSign => Ok(Inbound::simple_sign(post_fields(outbound)?)),
        LogoutBinding::Soap => Ok(Inbound::soap(
            outbound.soap_request()?.envelope(),
            SoapChannel::unattested(),
        )),
    }
}

fn logout_response_input(
    outbound: &Outbound<LogoutResponse>,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutResponse>, SamlError> {
    match binding {
        LogoutBinding::Redirect => {
            let url = outbound.redirect_url()?;
            let (_, query) = url
                .split_once('?')
                .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::Post => Ok(Inbound::post(post_fields(outbound)?)),
        LogoutBinding::SimpleSign => Ok(Inbound::simple_sign(post_fields(outbound)?)),
        LogoutBinding::Soap => Ok(Inbound::soap(
            outbound.soap_response()?.envelope(),
            SoapChannel::unattested(),
        )),
    }
}

fn respond_slo_for_binding(binding: LogoutBinding) -> RespondSlo {
    match binding {
        LogoutBinding::Redirect => RespondSlo::redirect(),
        LogoutBinding::Post => RespondSlo::post(),
        LogoutBinding::SimpleSign => RespondSlo::simple_sign(),
        LogoutBinding::Soap => RespondSlo::soap(),
    }
}

fn tampered_logout_request_expiration_input(
    outbound: &Outbound<LogoutRequest>,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutRequest>, Box<dyn std::error::Error>> {
    let xml = outbound_xml(outbound, "SAMLRequest")?;
    let expiration = parse_document(&xml, saml_rs::XmlLimits::default())?
        .root
        .attr("NotOnOrAfter")
        .ok_or("missing LogoutRequest NotOnOrAfter")?
        .to_string();
    let replacement = "2099-01-01T00:00:00Z";
    let tampered = xml.replacen(
        &format!("NotOnOrAfter=\"{expiration}\""),
        &format!("NotOnOrAfter=\"{replacement}\""),
        1,
    );
    if tampered == xml {
        return Err("failed to tamper LogoutRequest expiration".into());
    }

    match binding {
        LogoutBinding::Redirect => {
            let url = outbound.redirect_url()?;
            let (_, query) = url
                .split_once('?')
                .ok_or("redirect URL is missing a query")?;
            let encoded = STANDARD.encode(&deflate_raw_encode(tampered.as_bytes())?);
            let encoded_pair = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLRequest", &encoded)
                .finish();
            let replacement = encoded_pair
                .strip_prefix("SAMLRequest=")
                .ok_or("failed to encode SAMLRequest")?;
            let mut replaced = false;
            let query = query
                .split('&')
                .map(|part| {
                    if part.starts_with("SAMLRequest=") {
                        replaced = true;
                        format!("SAMLRequest={replacement}")
                    } else {
                        part.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("&");
            if !replaced {
                return Err("redirect URL is missing SAMLRequest".into());
            }
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::Post | LogoutBinding::SimpleSign => {
            let fields = post_fields(outbound)?
                .into_iter()
                .map(|field| {
                    if field.name() == "SAMLRequest" {
                        FormField::new("SAMLRequest", STANDARD.encode(tampered.as_bytes()))
                    } else {
                        field
                    }
                })
                .collect();
            match binding {
                LogoutBinding::Post => Ok(Inbound::post(fields)),
                LogoutBinding::SimpleSign => Ok(Inbound::simple_sign(fields)),
                _ => Err("unsupported binding".into()),
            }
        }
        LogoutBinding::Soap => Ok(Inbound::soap(
            SoapResponse::try_new(&tampered)?.envelope().to_string(),
            SoapChannel::unattested(),
        )),
    }
}

fn start_slo_for_binding(binding: LogoutBinding) -> StartSlo {
    match binding {
        LogoutBinding::Redirect => StartSlo::redirect(),
        LogoutBinding::Post => StartSlo::post(),
        LogoutBinding::SimpleSign => StartSlo::simple_sign(),
        LogoutBinding::Soap => StartSlo::soap(),
    }
}

#[derive(Debug, Clone, Copy)]
enum RequestProtection {
    Signed,
    Unsigned,
}

fn receive_signed_logout_request_with_expiration(
    binding: LogoutBinding,
    expiration: &str,
    validation: SamlValidationContext<'_>,
) -> Result<Received<LogoutRequest>, SamlError> {
    let xml = logout_request_with_expiration(LocalSloRole::Idp.endpoint(binding), expiration);
    receive_crafted_logout_request(
        &xml,
        binding,
        LocalSloRole::Idp,
        RequestProtection::Signed,
        validation,
    )
}

fn logout_request_with_expiration(destination: &str, expiration: &str) -> String {
    logout_request_xml("_fixture", SP_ENTITY_ID, Some(destination)).replace(
        r#"IssueInstant="2000-01-01T00:00:00Z""#,
        &format!(r#"IssueInstant="2000-01-01T00:00:00Z" NotOnOrAfter="{expiration}""#),
    )
}

fn sender_entity_id(receiver_role: LocalSloRole) -> &'static str {
    match receiver_role {
        LocalSloRole::Idp => SP_ENTITY_ID,
        LocalSloRole::Sp => IDP_ENTITY_ID,
    }
}

fn logout_request_xml(id: &str, issuer: &str, destination: Option<&str>) -> String {
    let destination = destination
        .map(|destination| format!(r#" Destination="{destination}""#))
        .unwrap_or_default();
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{id}" Version="2.0" IssueInstant="2000-01-01T00:00:00Z"{destination}>
    <saml:Issuer>{issuer}</saml:Issuer>
    <saml:NameID>alice@example.com</saml:NameID>
    <samlp:SessionIndex>_session123</samlp:SessionIndex>
</samlp:LogoutRequest>"#
    )
}

fn signed_logout_request_input(
    xml: &str,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutRequest>, SamlError> {
    let key = read_private_key(PRIVKEY, None)?;
    match binding {
        LogoutBinding::Post => {
            let signed = sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &[], None)?;
            Ok(Inbound::post(vec![FormField::new(
                "SAMLRequest",
                STANDARD.encode(signed.as_bytes()),
            )]))
        }
        LogoutBinding::Redirect => {
            let octet = build_redirect_octet(ParserType::LogoutRequest, xml, None, RSA_SHA256)?;
            let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
            let url = append_signature("https://receiver.example.com/slo", &octet, &signature)?;
            let (_, query) = url
                .split_once('?')
                .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::SimpleSign => {
            let octet = format!("SAMLRequest={xml}&SigAlg={RSA_SHA256}");
            let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
            Ok(Inbound::simple_sign(vec![
                FormField::new("SAMLRequest", STANDARD.encode(xml.as_bytes())),
                FormField::new("SigAlg", RSA_SHA256),
                FormField::new("Signature", signature),
            ]))
        }
        LogoutBinding::Soap => {
            let signed = sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &[], None)?;
            Ok(Inbound::soap(
                SoapResponse::try_new(&signed)?.envelope().to_string(),
                SoapChannel::unattested(),
            ))
        }
    }
}

fn unsigned_logout_request_input(
    xml: &str,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutRequest>, SamlError> {
    match binding {
        LogoutBinding::Post => Ok(Inbound::post(vec![FormField::new(
            "SAMLRequest",
            STANDARD.encode(xml.as_bytes()),
        )])),
        LogoutBinding::Redirect => {
            let url = saml_rs::binding::build_redirect_url(
                "https://receiver.example.com/slo",
                ParserType::LogoutRequest,
                xml,
                None,
            )?;
            let (_, query) = url
                .split_once('?')
                .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::SimpleSign => Ok(Inbound::simple_sign(vec![
            FormField::new("SAMLRequest", STANDARD.encode(xml.as_bytes())),
            FormField::new("SigAlg", RSA_SHA256),
        ])),
        LogoutBinding::Soap => Ok(Inbound::soap(
            SoapResponse::try_new(xml)?.envelope().to_string(),
            SoapChannel::unattested(),
        )),
    }
}

fn receive_crafted_logout_request(
    xml: &str,
    binding: LogoutBinding,
    receiver_role: LocalSloRole,
    protection: RequestProtection,
    validation: SamlValidationContext<'_>,
) -> Result<Received<LogoutRequest>, SamlError> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config()?);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let input = match protection {
        RequestProtection::Signed => signed_logout_request_input(xml, binding)?,
        RequestProtection::Unsigned => unsigned_logout_request_input(xml, binding)?,
    };
    match receiver_role {
        LocalSloRole::Idp => idp.receive_slo(&sp_descriptor, input, validation),
        LocalSloRole::Sp => sp.receive_slo(&idp_descriptor, input, validation),
    }
}

fn logout_response_xml(
    id: &str,
    issuer: &str,
    in_response_to: &str,
    destination: Option<&str>,
) -> String {
    let destination = destination
        .map(|destination| format!(r#" Destination="{destination}""#))
        .unwrap_or_default();
    format!(
        r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{id}" Version="2.0" IssueInstant="2000-01-01T00:00:00Z"
    InResponseTo="{in_response_to}"{destination}>
    <saml:Issuer>{issuer}</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
</samlp:LogoutResponse>"#
    )
}

fn signed_logout_response_input(
    xml: &str,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutResponse>, SamlError> {
    let key = read_private_key(PRIVKEY, None)?;
    match binding {
        LogoutBinding::Post => {
            let signed = sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &[], None)?;
            Ok(Inbound::post(vec![FormField::new(
                "SAMLResponse",
                STANDARD.encode(signed.as_bytes()),
            )]))
        }
        LogoutBinding::Redirect => {
            let octet = build_redirect_octet(ParserType::LogoutResponse, xml, None, RSA_SHA256)?;
            let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
            let url = append_signature("https://receiver.example.com/slo", &octet, &signature)?;
            let (_, query) = url
                .split_once('?')
                .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::SimpleSign => {
            let octet = format!("SAMLResponse={xml}&SigAlg={RSA_SHA256}");
            let signature = sign_octet_string(&octet, &key, RSA_SHA256)?;
            Ok(Inbound::simple_sign(vec![
                FormField::new("SAMLResponse", STANDARD.encode(xml.as_bytes())),
                FormField::new("SigAlg", RSA_SHA256),
                FormField::new("Signature", signature),
            ]))
        }
        LogoutBinding::Soap => {
            let signed = sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &[], None)?;
            Ok(Inbound::soap(
                SoapResponse::try_new(&signed)?.envelope().to_string(),
                SoapChannel::unattested(),
            ))
        }
    }
}

fn unsigned_logout_response_input(
    xml: &str,
    binding: LogoutBinding,
) -> Result<Inbound<LogoutResponse>, SamlError> {
    match binding {
        LogoutBinding::Post => Ok(Inbound::post(vec![FormField::new(
            "SAMLResponse",
            STANDARD.encode(xml.as_bytes()),
        )])),
        LogoutBinding::Redirect => {
            let url = saml_rs::binding::build_redirect_url(
                "https://receiver.example.com/slo",
                ParserType::LogoutResponse,
                xml,
                None,
            )?;
            let (_, query) = url
                .split_once('?')
                .ok_or_else(|| SamlError::Invalid("redirect URL is missing a query".into()))?;
            Ok(Inbound::redirect(query))
        }
        LogoutBinding::SimpleSign => Ok(Inbound::simple_sign(vec![
            FormField::new("SAMLResponse", STANDARD.encode(xml.as_bytes())),
            FormField::new("SigAlg", RSA_SHA256),
        ])),
        LogoutBinding::Soap => Ok(Inbound::soap(
            SoapResponse::try_new(xml)?.envelope().to_string(),
            SoapChannel::unattested(),
        )),
    }
}

#[derive(Debug, Clone, Copy)]
enum ResponseProtection {
    Signed,
    Unsigned,
}

fn finish_custom_logout_response(
    receiver_role: LocalSloRole,
    binding: LogoutBinding,
    destination: Option<&str>,
    protection: ResponseProtection,
    validation: SamlValidationContext<'_>,
) -> Result<LogoutCompleted, SamlError> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config()?);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let response_id = format!("_{receiver_role:?}_{binding:?}_{protection:?}_response");

    match receiver_role {
        LocalSloRole::Sp => {
            let started =
                sp.start_slo(&idp_descriptor, &subject()?, start_slo_for_binding(binding))?;
            let xml = logout_response_xml(
                &response_id,
                IDP_ENTITY_ID,
                started.pending.request_id().as_str(),
                destination,
            );
            let input = match protection {
                ResponseProtection::Signed => signed_logout_response_input(&xml, binding)?,
                ResponseProtection::Unsigned => unsigned_logout_response_input(&xml, binding)?,
            };
            sp.finish_slo(&idp_descriptor, &started.pending, input, validation)
        }
        LocalSloRole::Idp => {
            let started =
                idp.start_slo(&sp_descriptor, &subject()?, start_slo_for_binding(binding))?;
            let xml = logout_response_xml(
                &response_id,
                SP_ENTITY_ID,
                started.pending.request_id().as_str(),
                destination,
            );
            let input = match protection {
                ResponseProtection::Signed => signed_logout_response_input(&xml, binding)?,
                ResponseProtection::Unsigned => unsigned_logout_response_input(&xml, binding)?,
            };
            idp.finish_slo(&sp_descriptor, &started.pending, input, validation)
        }
    }
}

fn system_time(value: &str) -> Result<SystemTime, Box<dyn std::error::Error>> {
    Ok(SystemTime::from(OffsetDateTime::parse(value, &Rfc3339)?))
}

fn replace_response_issue_instant(
    fields: Vec<FormField>,
    replacement: Option<&str>,
) -> Result<Vec<FormField>, Box<dyn std::error::Error>> {
    fields
        .into_iter()
        .map(|field| {
            if field.name() != "SAMLResponse" {
                return Ok(field);
            }
            let xml = String::from_utf8(STANDARD.decode(field.value())?)?;
            let (before, after) = xml
                .split_once(" IssueInstant=\"")
                .ok_or("missing IssueInstant attribute")?;
            let (_, after) = after
                .split_once('"')
                .ok_or("unterminated IssueInstant attribute")?;
            let replacement = replacement
                .map(|value| format!(" IssueInstant=\"{value}\""))
                .unwrap_or_default();
            let xml = format!("{before}{replacement}{after}");
            Ok(FormField::new(
                "SAMLResponse",
                STANDARD.encode(xml.as_bytes()),
            ))
        })
        .collect()
}

fn outbound_xml<Message>(
    outbound: &Outbound<Message>,
    message_field: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match outbound.delivery() {
        OutboundDelivery::Redirect(url) => {
            let url = Url::parse(url)?;
            let (_, encoded) = url
                .query_pairs()
                .find(|(key, _)| key == message_field)
                .ok_or("missing SAML message")?;
            Ok(String::from_utf8(deflate_raw_decode(
                &STANDARD.decode(encoded.as_ref())?,
                MAX_DEFLATE_RAW_DECODE_BYTES,
            )?)?)
        }
        OutboundDelivery::PostForm(form) => Ok(String::from_utf8(
            STANDARD.decode(form.value(message_field).ok_or("missing SAML message")?)?,
        )?),
        OutboundDelivery::SoapRequest(request) => Ok(soap_body_xml(request.envelope())?),
        OutboundDelivery::SoapResponse(response) => Ok(soap_body_xml(response.envelope())?),
    }
}

struct SloExchange {
    sp: saml_rs::ServiceProvider,
    idp: saml_rs::IdentityProvider,
    sp_descriptor: SpDescriptor,
    idp_descriptor: IdpDescriptor,
    pending: PendingLogoutRequest,
    received: Received<LogoutRequest>,
    response_fields: Vec<FormField>,
}

fn sp_started_exchange() -> Result<SloExchange, SamlError> {
    sp_started_exchange_answered_with(&Status::success())
}

fn sp_started_exchange_answered_with(status: &Status) -> Result<SloExchange, SamlError> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let relay_state = RelayState::try_new("logout-state")?;
    let started = sp.start_slo(
        &idp_descriptor,
        &subject()?,
        StartSlo::post().relay_state(relay_state),
    )?;

    let request_input = Inbound::post(post_fields(&started.outbound)?);
    let received = idp.receive_slo(&sp_descriptor, request_input, validation())?;
    assert_eq!(received.message().issuer().as_str(), SP_ENTITY_ID);
    assert_eq!(
        received.message().name_id().map(NameId::value),
        Some("alice@example.com")
    );
    assert_eq!(received.message().session_indexes().len(), 1);
    assert!(!received.message().raw_flow().saml_content.is_empty());

    let response = idp.respond_slo(&sp_descriptor, &received, status, RespondSlo::post())?;
    let response_fields = post_fields(&response)?;

    Ok(SloExchange {
        sp,
        idp,
        sp_descriptor,
        idp_descriptor,
        pending: started.pending,
        received,
        response_fields,
    })
}

fn value_str(value: &str) -> Value {
    Value::Str(value.to_string())
}

fn value_object(entries: Vec<(&str, Value)>) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn sso_session() -> Result<SsoSession, SamlError> {
    let mut flow = FlowResult {
        saml_content: "<samlp:Response/>".to_string(),
        sig_alg: None,
        extract: value_object(vec![
            (
                "response",
                value_object(vec![
                    ("id", value_str("_response123")),
                    ("issueInstant", value_str("2024-01-01T00:00:00Z")),
                ]),
            ),
            (
                "assertion",
                value_object(vec![
                    ("id", value_str("_assertion123")),
                    ("issueInstant", value_str("2024-01-01T00:00:01Z")),
                ]),
            ),
            ("issuer", value_str(IDP_ENTITY_ID)),
            ("nameID", value_str("alice@example.com")),
        ]),
    };
    set_authn_statements(
        &mut flow,
        Value::Array(vec![
            value_object(vec![
                ("sessionIndex", value_str("_session123")),
                ("authnInstant", value_str("2026-07-04T12:00:00Z")),
            ]),
            value_object(vec![
                ("sessionIndex", value_str("_session456")),
                ("authnInstant", value_str("2026-07-04T12:00:00Z")),
            ]),
        ]),
    );
    ParsedSsoSession::from_flow(flow, Vec::new(), None).map(|parsed| parsed.session)
}

#[test]
fn typed_slo_logout_request_carries_the_subject_session_index(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;

    let with_session = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let with_session_xml = outbound_xml(&with_session.outbound, "SAMLRequest")?;
    assert!(with_session_xml.contains("<samlp:SessionIndex>_session123</samlp:SessionIndex>"));

    Ok(())
}

#[test]
fn typed_slo_start_and_response_bindings_use_peer_endpoints(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;

    let redirect = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect())?;
    assert!(redirect
        .outbound
        .redirect_url()?
        .starts_with(IDP_SLO_REDIRECT));
    assert_eq!(redirect.pending.request_binding(), LogoutBinding::Redirect);

    let post = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    assert_eq!(post.outbound.post_form()?.action().as_str(), IDP_SLO_POST);
    assert_eq!(post.pending.request_binding(), LogoutBinding::Post);

    let simple_sign = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::simple_sign())?;
    let simple_sign_form = simple_sign.outbound.post_form()?;
    assert_eq!(simple_sign_form.action().as_str(), IDP_SLO_SIMPLESIGN);
    assert!(simple_sign_form.value("SigAlg").is_some());
    assert!(simple_sign_form.value("Signature").is_some());
    assert_eq!(
        simple_sign.pending.request_binding(),
        LogoutBinding::SimpleSign
    );

    let exchange = sp_started_exchange()?;
    let redirect_response = exchange.idp.respond_slo(
        &sp_descriptor,
        &exchange.received,
        &Status::success(),
        RespondSlo::redirect(),
    )?;
    assert!(redirect_response
        .redirect_url()?
        .starts_with(SP_SLO_REDIRECT));

    let post_response = exchange.idp.respond_slo(
        &sp_descriptor,
        &exchange.received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    assert_eq!(post_response.post_form()?.action().as_str(), SP_SLO_POST);

    let simple_sign_response = exchange.idp.respond_slo(
        &sp_descriptor,
        &exchange.received,
        &Status::success(),
        RespondSlo::simple_sign(),
    )?;
    let simple_sign_response_form = simple_sign_response.post_form()?;
    assert_eq!(
        simple_sign_response_form.action().as_str(),
        SP_SLO_SIMPLESIGN
    );
    assert!(simple_sign_response_form.value("SigAlg").is_some());
    assert!(simple_sign_response_form.value("Signature").is_some());
    Ok(())
}

#[test]
fn typed_slo_signs_front_channel_responses() -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config_with_validation(IdpValidationPolicy::default())?);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let request_input = Inbound::post(post_fields(&started.outbound)?);
    let received = idp.receive_slo(&sp_descriptor, request_input, validation())?;

    let post = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    assert!(outbound_xml(&post, "SAMLResponse")?.contains("<ds:Signature"));

    let redirect = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::redirect(),
    )?;
    let redirect_url = Url::parse(redirect.redirect_url()?)?;
    assert!(redirect_url
        .query_pairs()
        .any(|(name, value)| name == "Signature" && !value.is_empty()));
    Ok(())
}

#[test]
fn typed_slo_redirect_messages_carry_no_xml_signature() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let from_sp = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect())?;
    let at_idp = idp.receive_slo(
        &sp_descriptor,
        logout_request_input(&from_sp.outbound, LogoutBinding::Redirect)?,
        validation(),
    )?;
    let idp_answer = idp.respond_slo(
        &sp_descriptor,
        &at_idp,
        &Status::success(),
        RespondSlo::redirect(),
    )?;
    let from_idp = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::redirect())?;
    let at_sp = sp.receive_slo(
        &idp_descriptor,
        logout_request_input(&from_idp.outbound, LogoutBinding::Redirect)?,
        validation(),
    )?;
    let sp_answer = sp.respond_slo(
        &idp_descriptor,
        &at_sp,
        &Status::success(),
        RespondSlo::redirect(),
    )?;
    for (outbound_url, xml) in [
        (
            from_sp.outbound.redirect_url()?,
            outbound_xml(&from_sp.outbound, "SAMLRequest")?,
        ),
        (
            idp_answer.redirect_url()?,
            outbound_xml(&idp_answer, "SAMLResponse")?,
        ),
        (
            from_idp.outbound.redirect_url()?,
            outbound_xml(&from_idp.outbound, "SAMLRequest")?,
        ),
        (
            sp_answer.redirect_url()?,
            outbound_xml(&sp_answer, "SAMLResponse")?,
        ),
    ] {
        assert!(Url::parse(outbound_url)?
            .query_pairs()
            .any(|(name, _)| name == "Signature"));
        assert!(!roxmltree::Document::parse(&xml)?
            .descendants()
            .any(|node| node.has_tag_name((saml_rs::constants::namespace::DSIG, "Signature"))));
    }
    Ok(())
}

#[test]
fn typed_slo_rejects_peer_without_requested_logout_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?)
        .credentials(signing_credentials())
        .validation(signed_authn_request_idp_validation())
        .build()?,
    );
    let idp_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP_ENTITY_ID)?,
        idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;

    match sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect()) {
        Err(SamlError::MissingMetadata(field)) => {
            assert_eq!(field, "SingleLogoutService");
            Ok(())
        }
        other => Err(format!("expected MissingMetadata, got {other:?}").into()),
    }
}

#[test]
fn typed_slo_subject_can_come_from_sso_session() -> Result<(), Box<dyn std::error::Error>> {
    let session = sso_session()?;
    let subject = session.logout_subject().ok_or("missing logout subject")?;

    assert_eq!(subject.name_id().value(), "alice@example.com");
    assert_eq!(
        subject
            .session_indexes()
            .iter()
            .map(SessionIndex::as_str)
            .collect::<Vec<_>>(),
        vec!["_session123", "_session456"]
    );
    Ok(())
}

#[test]
fn typed_facade_starts_slo_redirect() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect())?;

    let redirect_url = started.outbound.redirect_url()?;
    assert!(redirect_url.starts_with(IDP_SLO_REDIRECT));
    assert_eq!(started.pending.request_id(), started.outbound.id());
    assert_eq!(started.pending.request_binding(), LogoutBinding::Redirect);
    assert_eq!(started.pending.peer_entity_id().as_str(), IDP_ENTITY_ID);
    Ok(())
}

#[test]
fn typed_facade_runs_sp_initiated_slo() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;

    assert_eq!(
        exchange.received.relay_state(),
        Some(&RelayState::try_new("logout-state")?)
    );

    let completed = exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation(),
    )?;

    assert_eq!(completed.peer_entity_id().as_str(), IDP_ENTITY_ID);
    assert_eq!(completed.relay_state(), exchange.pending.relay_state());
    assert_eq!(
        completed.response().status().top_level().as_uri(),
        saml_rs::constants::status_code::SUCCESS
    );
    let response = completed.response();
    assert_eq!(response.status(), &Status::success());
    assert_eq!(
        response.in_response_to(),
        Some(exchange.pending.request_id())
    );
    assert_eq!(
        response.issue_instant().as_str(),
        response.issue_instant().as_str().trim()
    );
    assert!(response.issue_instant().as_str().ends_with('Z'));
    assert_eq!(
        exchange.received.message().id(),
        exchange.pending.request_id()
    );
    assert_eq!(exchange.sp_descriptor.entity_id().as_str(), SP_ENTITY_ID);
    assert_eq!(
        exchange.idp.engine().metadata.as_metadata().entity_id(),
        Some(IDP_ENTITY_ID)
    );
    Ok(())
}

#[test]
fn typed_facade_finish_slo_rejects_a_signed_response_from_a_foreign_issuer(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let foreign_issuer = "https://foreign.example.com/metadata";
    let xml = logout_response_xml(
        "_foreign_issuer_response",
        foreign_issuer,
        started.pending.request_id().as_str(),
        Some(SP_SLO_POST),
    );
    let input = signed_logout_response_input(&xml, LogoutBinding::Post)?;

    match sp.finish_slo(&idp_descriptor, &started.pending, input, validation()) {
        Err(SamlError::IssuerMismatch { expected, actual }) => {
            assert_eq!(expected, IDP_ENTITY_ID);
            assert_eq!(actual.as_deref(), Some(foreign_issuer));
            Ok(())
        }
        Err(error) => {
            Err(format!("expected foreign response issuer rejection, got {error}").into())
        }
        Ok(_) => Err("accepted a signed logout response from a foreign issuer".into()),
    }
}

#[test]
fn typed_facade_rejects_missing_logout_response_issue_instant_in_real_flow(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let response_fields = replace_response_issue_instant(exchange.response_fields, None)?;

    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(response_fields),
        validation(),
    ) {
        Err(SamlError::ProtocolProfile(message))
            if message.contains(
                "LogoutResponse is missing required unqualified attribute IssueInstant",
            ) =>
        {
            Ok(())
        }
        other => Err(format!("expected LogoutResponse IssueInstant error, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_receive_slo_checks_logout_request_replay() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let request_fields = post_fields(&started.outbound)?;
    let mut cache = RecordingReplayCache::default();

    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::post(request_fields.clone()),
        validation_with_cache(&mut cache),
    )?;
    let replay_key = format!("logout_request_id:{}", received.message().id().as_str());
    assert!(cache.seen.contains_key(&replay_key));

    match idp.receive_slo(
        &sp_descriptor,
        Inbound::post(request_fields),
        validation_with_cache(&mut cache),
    ) {
        Err(SamlError::ReplayDetected { key }) => {
            assert_eq!(key.cache_key(), replay_key);
            Ok(())
        }
        other => Err(format!("expected LogoutRequest ReplayDetected, got {other:?}").into()),
    }
}

#[test]
fn an_expired_logout_request_is_answered_with_request_denied_before_replay_on_every_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let expiration = "2026-07-15T12:00:00Z";
    for binding in ALL_LOGOUT_BINDINGS {
        let mut cache = RecordingReplayCache::default();
        let validation = SamlValidationContext::new(
            system_time("2026-07-15T12:00:00Z")?,
            ReplayPolicy::RequireCache(&mut cache),
        )
        .with_clock_skew(ClockSkew::strict());
        match receive_signed_logout_request_with_expiration(binding, expiration, validation) {
            Err(SamlError::LogoutRequestRefused { refusal }) => {
                assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
                assert!(cache.seen.is_empty());
                let sp = ServiceProvider::new(sp_config()?);
                let idp = IdentityProvider::new(idp_config()?);
                let (sp_descriptor, _) = descriptors(&sp, &idp)?;
                let response = idp.respond_slo_refusal(
                    &sp_descriptor,
                    &refusal,
                    respond_slo_for_binding(binding),
                )?;
                let answer = outbound_xml(&response, "SAMLResponse")?;
                let document = roxmltree::Document::parse(&answer)?;
                let root = document.root_element();
                assert_eq!(root.attribute("InResponseTo"), Some("_fixture"));
                let codes: Vec<_> = root
                    .descendants()
                    .filter(|node| node.has_tag_name("StatusCode"))
                    .filter_map(|node| node.attribute("Value"))
                    .collect();
                assert_eq!(
                    codes,
                    [
                        saml_rs::constants::status_code::REQUESTER,
                        saml_rs::constants::status_code::REQUEST_DENIED
                    ],
                    "{binding:?}"
                );
            }
            other => {
                return Err(format!(
                    "expected expired signed LogoutRequest for {binding:?}, got {other:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}

#[test]
fn new_validation_context_allows_five_minutes_on_logout_request_not_on_or_after(
) -> Result<(), Box<dyn std::error::Error>> {
    let within = "2026-07-15T11:55:01Z";
    let boundary = "2026-07-15T11:55:00Z";
    let now = system_time("2026-07-15T12:00:00Z")?;

    receive_signed_logout_request_with_expiration(
        LogoutBinding::Post,
        within,
        SamlValidationContext::new(now, ReplayPolicy::NoCache),
    )?;

    match receive_signed_logout_request_with_expiration(
        LogoutBinding::Post,
        boundary,
        SamlValidationContext::new(now, ReplayPolicy::NoCache),
    ) {
        Err(SamlError::LogoutRequestRefused { refusal }) => {
            assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
            Ok(())
        }
        other => Err(format!(
            "expected LogoutRequest NotOnOrAfter exactly five minutes ago, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn clock_skew_strict_allows_no_logout_request_skew() -> Result<(), Box<dyn std::error::Error>> {
    let expiration = "2026-07-15T11:59:00Z";

    match receive_signed_logout_request_with_expiration(
        LogoutBinding::Post,
        expiration,
        SamlValidationContext::new(system_time("2026-07-15T12:00:00Z")?, ReplayPolicy::NoCache)
            .with_clock_skew(ClockSkew::strict()),
    ) {
        Err(SamlError::LogoutRequestRefused { refusal }) => {
            assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
            Ok(())
        }
        other => Err(format!("expected strict LogoutRequest rejection, got {other:?}").into()),
    }
}

#[test]
fn an_unrepresentable_logout_request_not_on_or_after_stays_a_time_window_error(
) -> Result<(), Box<dyn std::error::Error>> {
    for expiration in [
        "2025-01-01T00:00:60Z",
        "2025-01-01T24:00:00Z",
        "12345-01-01T00:00:00Z",
    ] {
        match receive_signed_logout_request_with_expiration(
            LogoutBinding::Post,
            expiration,
            SamlValidationContext::new(system_time("2025-01-01T00:00:00Z")?, ReplayPolicy::NoCache)
                .with_clock_skew(ClockSkew::strict()),
        ) {
            Err(SamlError::TimeWindowInvalid { field }) => {
                assert_eq!(field, TimeWindowField::LogoutRequestNotOnOrAfter);
            }
            other => {
                return Err(format!(
                    "expected a time-window error for {expiration}, got {other:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}

#[test]
fn explicit_clock_skew_replaces_logout_request_five_minute_default(
) -> Result<(), Box<dyn std::error::Error>> {
    let within = "2026-07-15T11:59:01Z";
    let beyond = "2026-07-15T11:59:00Z";
    let now = system_time("2026-07-15T12:00:00Z")?;
    let skew = ClockSkew::from_millis(0, 60_000);

    receive_signed_logout_request_with_expiration(
        LogoutBinding::Post,
        within,
        SamlValidationContext::new(now, ReplayPolicy::NoCache).with_clock_skew(skew),
    )?;

    match receive_signed_logout_request_with_expiration(
        LogoutBinding::Post,
        beyond,
        SamlValidationContext::new(now, ReplayPolicy::NoCache).with_clock_skew(skew),
    ) {
        Err(SamlError::LogoutRequestRefused { refusal }) => {
            assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
            Ok(())
        }
        other => Err(format!(
            "expected one-minute LogoutRequest NotOnOrAfter limit, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn typed_facade_rejects_signed_logout_request_without_destination_before_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    for binding in ALL_LOGOUT_BINDINGS {
        for receiver_role in LOCAL_SLO_ROLES {
            let xml = logout_request_xml(
                &format!("_missing_{receiver_role:?}_{binding:?}"),
                sender_entity_id(receiver_role),
                None,
            );
            let mut cache = RecordingReplayCache::default();
            match receive_crafted_logout_request(
                &xml,
                binding,
                receiver_role,
                RequestProtection::Signed,
                validation_with_cache(&mut cache),
            ) {
                Err(SamlError::DestinationMismatch { expected, actual }) => {
                    assert_eq!(expected, receiver_role.endpoint(binding));
                    assert_eq!(actual, None);
                    assert!(cache.seen.is_empty());
                }
                other => {
                    return Err(format!(
                        "expected {receiver_role:?} missing Destination rejection for {binding:?}, got {other:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn typed_facades_use_binding_specific_destination_for_both_roles(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        for receiver_role in LOCAL_SLO_ROLES {
            let received = match receiver_role {
                LocalSloRole::Idp => {
                    let started =
                        sp.start_slo(&idp_descriptor, &subject()?, start_slo_for_binding(binding))?;
                    idp.receive_slo(
                        &sp_descriptor,
                        logout_request_input(&started.outbound, binding)?,
                        validation(),
                    )?
                }
                LocalSloRole::Sp => {
                    let started =
                        idp.start_slo(&sp_descriptor, &subject()?, start_slo_for_binding(binding))?;
                    sp.receive_slo(
                        &idp_descriptor,
                        logout_request_input(&started.outbound, binding)?,
                        validation(),
                    )?
                }
            };
            assert_eq!(
                received
                    .message()
                    .destination()
                    .map(saml_rs::EndpointUrl::as_str),
                Some(receiver_role.endpoint(binding))
            );
        }
    }
    Ok(())
}

#[test]
fn typed_facades_reject_mismatched_logout_request_destination_before_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        for receiver_role in LOCAL_SLO_ROLES {
            let xml = logout_request_xml(
                &format!("_mismatch_{receiver_role:?}_{binding:?}"),
                sender_entity_id(receiver_role),
                Some("https://wrong.example/slo"),
            );
            let mut cache = RecordingReplayCache::default();
            match receive_crafted_logout_request(
                &xml,
                binding,
                receiver_role,
                RequestProtection::Signed,
                validation_with_cache(&mut cache),
            ) {
                Err(SamlError::DestinationMismatch { expected, actual }) => {
                    assert_eq!(expected, receiver_role.endpoint(binding));
                    assert_eq!(actual.as_deref(), Some("https://wrong.example/slo"));
                    assert!(cache.seen.is_empty());
                }
                other => {
                    return Err(format!(
                        "expected {receiver_role:?} DestinationMismatch for {binding:?}, got {other:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn typed_facades_reject_unsigned_browser_logout_requests() {
    for binding in ALL_LOGOUT_BINDINGS {
        for receiver_role in LOCAL_SLO_ROLES {
            let xml = logout_request_xml(
                &format!("_unsigned_missing_{receiver_role:?}_{binding:?}"),
                sender_entity_id(receiver_role),
                Some(receiver_role.endpoint(binding)),
            );
            let result = receive_crafted_logout_request(
                &xml,
                binding,
                receiver_role,
                RequestProtection::Unsigned,
                validation(),
            );
            assert!(
                matches!(result, Err(SamlError::SignatureMissing)),
                "{receiver_role:?} {binding:?}"
            );
        }
    }
}

#[test]
fn typed_facade_rejects_qualified_logout_request_destination(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = logout_request_xml("_qualified_destination", SP_ENTITY_ID, Some(IDP_SLO_POST))
        .replace(" Destination=", " samlp:Destination=");

    match receive_crafted_logout_request(
        &xml,
        LogoutBinding::Post,
        LocalSloRole::Idp,
        RequestProtection::Signed,
        validation(),
    ) {
        Err(SamlError::ProtocolProfile(message))
            if message.contains("attribute Destination on LogoutRequest must be unqualified") =>
        {
            Ok(())
        }
        other => Err(format!(
            "expected qualified Destination protocol-profile rejection, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn typed_facade_receive_slo_uses_not_on_or_after_deadline_without_generic_retention(
) -> Result<(), Box<dyn std::error::Error>> {
    let expiration = "2026-07-15T12:01:00Z";
    let mut cache = RecordingReplayCache::default();
    let validation = SamlValidationContext::new(
        system_time("2026-07-15T12:00:00Z")?,
        ReplayPolicy::RequireCache(&mut cache),
    )
    .with_clock_skew(ClockSkew::from_millis(0, 30_000))
    .with_logout_request_fallback_max_age(Duration::from_secs(60));

    let received =
        receive_signed_logout_request_with_expiration(LogoutBinding::Post, expiration, validation)?;
    let replay_key = format!("logout_request_id:{}", received.message().id().as_str());
    assert_eq!(
        cache.seen.get(&replay_key),
        Some(&system_time("2026-07-15T12:01:30Z")?)
    );
    assert_eq!(
        received.message().issue_instant().as_str(),
        "2000-01-01T00:00:00Z"
    );
    assert_eq!(
        received
            .message()
            .not_on_or_after()
            .map(saml_rs::SamlInstant::as_str),
        Some("2026-07-15T12:01:00Z")
    );
    Ok(())
}

#[test]
fn typed_facade_replay_deadline_includes_not_on_or_after_skew(
) -> Result<(), Box<dyn std::error::Error>> {
    let expiration = "2026-07-15T12:01:00Z";
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let xml = logout_request_with_expiration(IDP_SLO_POST, expiration);
    let input = signed_logout_request_input(&xml, LogoutBinding::Post)?;
    let first_now = system_time("2026-07-15T12:00:00Z")?;
    let clock = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
        first_now.duration_since(SystemTime::UNIX_EPOCH)?.as_secs(),
    ));
    let cache_clock = std::sync::Arc::clone(&clock);
    let mut cache =
        RecordingReplayCache::new(saml_rs::InMemoryReplayCache::with_clock(move || {
            SystemTime::UNIX_EPOCH
                + Duration::from_secs(cache_clock.load(std::sync::atomic::Ordering::SeqCst))
        }));
    let skew = ClockSkew::from_millis(0, 30_000);

    let received = idp.receive_slo(
        &sp_descriptor,
        input.clone(),
        SamlValidationContext::new(first_now, ReplayPolicy::RequireCache(&mut cache))
            .with_clock_skew(skew),
    )?;
    let replay_key = format!("logout_request_id:{}", received.message().id().as_str());
    assert_eq!(
        cache.seen.get(&replay_key),
        Some(&system_time("2026-07-15T12:01:30Z")?)
    );

    let now = system_time("2026-07-15T12:01:01Z")?;
    clock.store(
        now.duration_since(SystemTime::UNIX_EPOCH)?.as_secs(),
        std::sync::atomic::Ordering::SeqCst,
    );
    match idp.receive_slo(
        &sp_descriptor,
        input.clone(),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache))
            .with_clock_skew(skew),
    ) {
        Err(SamlError::ReplayDetected { key }) => assert_eq!(key.cache_key(), replay_key),
        other => return Err(format!("expected skew-retained replay, got {other:?}").into()),
    }

    let now = system_time("2026-07-15T12:01:30Z")?;
    clock.store(
        now.duration_since(SystemTime::UNIX_EPOCH)?.as_secs(),
        std::sync::atomic::Ordering::SeqCst,
    );
    match idp.receive_slo(
        &sp_descriptor,
        input,
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache))
            .with_clock_skew(skew),
    ) {
        Err(SamlError::LogoutRequestRefused { refusal }) => {
            assert_eq!(refusal.reason(), LogoutRequestRefusalReason::Expired);
            Ok(())
        }
        other => Err(format!("expected exact effective deadline rejection, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_receive_slo_requires_replay_retention_for_logout_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let mut cache = RecordingReplayCache::default();
    let validation =
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache));

    match idp.receive_slo(
        &sp_descriptor,
        Inbound::post(post_fields(&started.outbound)?),
        validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field }) => {
            assert_eq!(field, TimeWindowField::ReplayExpiration);
            Ok(())
        }
        other => Err(format!("expected ReplayExpiration error, got {other:?}").into()),
    }
}

#[test]
fn recommended_slo_does_not_store_replay_without_a_caller_cache(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config_with_validation(SpValidationPolicy::default())?);
    let idp = IdentityProvider::new(idp_config_with_validation(IdpValidationPolicy::default())?);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    assert!(!sp_descriptor.signed_metadata_xml().is_some());
    assert!(!idp_descriptor.signed_metadata_xml().is_some());

    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let request_fields = post_fields(&started.outbound)?;
    idp.receive_slo(
        &sp_descriptor,
        Inbound::post(request_fields.clone()),
        validation(),
    )?;
    idp.receive_slo(
        &sp_descriptor,
        Inbound::post(request_fields.clone()),
        validation(),
    )?;

    let mut request_cache = RecordingReplayCache::default();
    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::post(request_fields.clone()),
        validation_with_cache(&mut request_cache),
    )?;
    let request_key = format!("logout_request_id:{}", received.message().id().as_str());
    assert!(request_cache.seen.contains_key(&request_key));
    match idp.receive_slo(
        &sp_descriptor,
        Inbound::post(request_fields),
        validation_with_cache(&mut request_cache),
    ) {
        Err(SamlError::ReplayDetected { key }) => assert_eq!(key.cache_key(), request_key),
        other => {
            return Err(format!(
                "expected LogoutRequest ReplayDetected from the caller cache, got {other:?}"
            )
            .into());
        }
    }

    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    let response_fields = post_fields(&response)?;
    sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response_fields.clone()),
        validation(),
    )?;
    sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response_fields.clone()),
        validation(),
    )?;

    let mut response_cache = RecordingReplayCache::default();
    let completed = sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response_fields.clone()),
        validation_with_cache(&mut response_cache),
    )?;
    let response_id = completed.response().id().as_str();
    let response_key = format!("logout_response_id:{response_id}");
    assert!(response_cache.seen.contains_key(&response_key));
    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response_fields),
        validation_with_cache(&mut response_cache),
    ) {
        Err(SamlError::ReplayDetected { key }) => {
            assert_eq!(key.cache_key(), response_key);
            Ok(())
        }
        other => Err(format!(
            "expected LogoutResponse ReplayDetected from the caller cache, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn typed_facade_finish_slo_checks_logout_response_replay() -> Result<(), Box<dyn std::error::Error>>
{
    let exchange = sp_started_exchange()?;
    let mut cache = RecordingReplayCache::default();

    let completed = exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields.clone()),
        validation_with_cache(&mut cache),
    )?;
    let response = completed.response();
    let replay_key = format!("logout_response_id:{}", response.id().as_str());
    assert!(cache.seen.contains_key(&replay_key));

    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation_with_cache(&mut cache),
    ) {
        Err(SamlError::ReplayDetected { key }) => {
            assert_eq!(key.cache_key(), replay_key);
            Ok(())
        }
        other => Err(format!("expected LogoutResponse ReplayDetected, got {other:?}").into()),
    }
}

#[test]
fn typed_facades_accept_matching_logout_response_destination_for_all_bindings(
) -> Result<(), Box<dyn std::error::Error>> {
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        for receiver_role in LOCAL_SLO_ROLES {
            let endpoint = receiver_role.endpoint(binding);
            let completed = finish_custom_logout_response(
                receiver_role,
                binding,
                Some(endpoint),
                ResponseProtection::Signed,
                validation(),
            )?;
            assert_eq!(
                completed
                    .response()
                    .destination()
                    .map(saml_rs::EndpointUrl::as_str),
                Some(endpoint)
            );
        }
    }
    Ok(())
}

#[test]
fn typed_facade_rejects_qualified_logout_response_destination(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let xml = logout_response_xml(
        "_qualified_response_destination",
        IDP_ENTITY_ID,
        started.pending.request_id().as_str(),
        Some(SP_SLO_POST),
    )
    .replace(" Destination=", " samlp:Destination=");

    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        signed_logout_response_input(&xml, LogoutBinding::Post)?,
        validation(),
    ) {
        Err(SamlError::ProtocolProfile(message))
            if message.contains("attribute Destination on LogoutResponse must be unqualified") =>
        {
            Ok(())
        }
        other => Err(format!(
            "expected qualified LogoutResponse Destination rejection, got {other:?}"
        )
        .into()),
    }
}

#[test]
fn typed_facades_reject_signed_logout_response_without_destination_before_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    for binding in ALL_LOGOUT_BINDINGS {
        for receiver_role in LOCAL_SLO_ROLES {
            let mut cache = RecordingReplayCache::default();
            match finish_custom_logout_response(
                receiver_role,
                binding,
                None,
                ResponseProtection::Signed,
                validation_with_cache(&mut cache),
            ) {
                Err(SamlError::DestinationMismatch { expected, actual }) => {
                    assert_eq!(expected, receiver_role.endpoint(binding));
                    assert_eq!(actual, None);
                    assert!(cache.seen.is_empty());
                }
                other => {
                    return Err(format!(
                        "expected {receiver_role:?} missing response Destination rejection for {binding:?}, got {other:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn typed_facades_reject_a_mismatched_browser_logout_response_destination_before_replay_and_accept_a_soap_one(
) -> Result<(), Box<dyn std::error::Error>> {
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        for receiver_role in LOCAL_SLO_ROLES {
            let mut cache = RecordingReplayCache::default();
            let validation = match binding {
                LogoutBinding::Soap => validation_with_cache(&mut cache).with_recipient_endpoint(
                    EndpointUrl::try_new("https://unpublished.example/slo")?,
                ),
                LogoutBinding::Post | LogoutBinding::Redirect | LogoutBinding::SimpleSign => {
                    validation_with_cache(&mut cache)
                }
            };
            match (
                binding,
                finish_custom_logout_response(
                    receiver_role,
                    binding,
                    Some("https://wrong.example/slo"),
                    ResponseProtection::Signed,
                    validation,
                ),
            ) {
                (LogoutBinding::Soap, Ok(completed)) => {
                    assert_eq!(
                        completed.response().destination().map(EndpointUrl::as_str),
                        Some("https://wrong.example/slo")
                    );
                }
                (
                    LogoutBinding::Post | LogoutBinding::Redirect | LogoutBinding::SimpleSign,
                    Err(SamlError::DestinationMismatch { expected, actual }),
                ) => {
                    assert_eq!(expected, receiver_role.endpoint(binding));
                    assert_eq!(actual.as_deref(), Some("https://wrong.example/slo"));
                    assert!(cache.seen.is_empty());
                }
                other => {
                    return Err(format!(
                        "unexpected {receiver_role:?} logout response result for {binding:?}: {other:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn typed_facades_reject_unsigned_browser_logout_responses() {
    for binding in ALL_LOGOUT_BINDINGS {
        for receiver_role in LOCAL_SLO_ROLES {
            let result = finish_custom_logout_response(
                receiver_role,
                binding,
                Some(receiver_role.endpoint(binding)),
                ResponseProtection::Unsigned,
                validation(),
            );
            assert!(
                matches!(result, Err(SamlError::SignatureMissing)),
                "{receiver_role:?} {binding:?}"
            );
        }
    }
}

#[test]
fn typed_facade_finish_slo_requires_replay_retention_for_logout_response(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let mut cache = RecordingReplayCache::default();
    let validation =
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut cache));

    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation,
    ) {
        Err(SamlError::TimeWindowInvalid { field }) => {
            assert_eq!(field, TimeWindowField::ReplayExpiration);
            Ok(())
        }
        other => Err(format!("expected ReplayExpiration error, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_runs_idp_initiated_slo() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let relay_state = RelayState::try_new("idp-logout")?;
    let started = idp.start_slo(
        &sp_descriptor,
        &subject()?,
        StartSlo::post().relay_state(relay_state),
    )?;

    let request_input = Inbound::post(post_fields(&started.outbound)?);
    let received = sp.receive_slo(&idp_descriptor, request_input, validation())?;
    assert_eq!(received.message().issuer().as_str(), IDP_ENTITY_ID);

    let response = sp.respond_slo(
        &idp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    let completed = idp.finish_slo(
        &sp_descriptor,
        &started.pending,
        Inbound::post(post_fields(&response)?),
        validation(),
    )?;

    assert_eq!(completed.peer_entity_id().as_str(), SP_ENTITY_ID);
    assert_eq!(
        completed.response().in_response_to(),
        Some(started.pending.request_id())
    );
    assert_eq!(completed.response().status(), &Status::success());
    Ok(())
}

#[test]
fn typed_session_authority_slo_uses_configured_expiration_for_every_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let lifetime = Duration::from_secs(13 * 60);
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let sp = ServiceProvider::new(sp_config()?);
        let idp = IdentityProvider::new(idp_config_with_issuance(
            lifetime,
            signing_credentials(),
            signed_authn_request_idp_validation(),
        )?);
        let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
        let started = idp.start_slo(&sp_descriptor, &subject()?, start_slo_for_binding(binding))?;
        let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
        let document = parse_document(&xml, saml_rs::XmlLimits::default())?;
        let issue_instant = document
            .root
            .attr("IssueInstant")
            .ok_or("missing LogoutRequest IssueInstant")?;
        let expiration = document
            .root
            .attr("NotOnOrAfter")
            .ok_or("missing LogoutRequest NotOnOrAfter")?;
        let issue_time = OffsetDateTime::parse(issue_instant, &Rfc3339)?;
        let expiration_time = OffsetDateTime::parse(expiration, &Rfc3339)?;
        assert_eq!(expiration_time - issue_time, time::Duration::minutes(13));
        assert_eq!(
            started
                .pending
                .not_on_or_after()
                .map(saml_rs::SamlInstant::as_str),
            Some(expiration)
        );

        let received = sp.receive_slo(
            &idp_descriptor,
            logout_request_input(&started.outbound, binding)?,
            validation(),
        )?;
        assert_eq!(
            received
                .message()
                .not_on_or_after()
                .map(saml_rs::SamlInstant::as_str),
            Some(expiration)
        );
    }
    Ok(())
}

#[test]
fn typed_session_authority_slo_signatures_cover_expiration_for_every_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let sp = ServiceProvider::new(sp_config()?);
        let idp = IdentityProvider::new(idp_config_with_issuance(
            Duration::from_secs(13 * 60),
            signing_credentials(),
            signed_authn_request_idp_validation(),
        )?);
        let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
        let started = idp.start_slo(&sp_descriptor, &subject()?, start_slo_for_binding(binding))?;
        let expected_reason = match binding {
            LogoutBinding::Post | LogoutBinding::Soap => {
                SignatureVerificationReason::ReferenceDigest
            }
            LogoutBinding::Redirect | LogoutBinding::SimpleSign => {
                SignatureVerificationReason::BindingSignature
            }
        };

        match sp.receive_slo(
            &idp_descriptor,
            tampered_logout_request_expiration_input(&started.outbound, binding)?,
            validation(),
        ) {
            Err(SamlError::SignatureVerification { reason }) if reason == expected_reason => {}
            other => {
                return Err(format!(
                    "expected {expected_reason:?} after tampering {binding:?} expiration, got {other:?}"
                )
                .into())
            }
        }
    }
    Ok(())
}

#[test]
fn one_typed_idp_issuance_lifetime_drives_sso_and_slo_expiration(
) -> Result<(), Box<dyn std::error::Error>> {
    let lifetime = Duration::from_secs(17 * 60);
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config_with_issuance(
        lifetime,
        signing_credentials(),
        signed_authn_request_idp_validation(),
    )?);
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;

    let sso = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(NameId::new("alice@example.com"), SystemTime::now()),
        RespondSso::post(),
    )?;
    let sso_xml = outbound_xml(&sso, "SAMLResponse")?;
    let sso_document = parse_document(&sso_xml, saml_rs::XmlLimits::default())?;
    let sso_issue_instant = sso_document
        .root
        .attr("IssueInstant")
        .ok_or("missing Response IssueInstant")?;
    let assertion = sso_document
        .root
        .children
        .iter()
        .find(|node| node.local_name == "Assertion")
        .ok_or("missing Assertion")?;
    let conditions_expiration = assertion
        .children
        .iter()
        .find(|node| node.local_name == "Conditions")
        .and_then(|node| node.attr("NotOnOrAfter"))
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
    assert_eq!(conditions_expiration, bearer_expiration);
    assert_eq!(
        OffsetDateTime::parse(conditions_expiration, &Rfc3339)?
            - OffsetDateTime::parse(sso_issue_instant, &Rfc3339)?,
        time::Duration::minutes(17)
    );

    let slo = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let slo_xml = outbound_xml(&slo.outbound, "SAMLRequest")?;
    let slo_document = parse_document(&slo_xml, saml_rs::XmlLimits::default())?;
    let slo_issue_instant = slo_document
        .root
        .attr("IssueInstant")
        .ok_or("missing LogoutRequest IssueInstant")?;
    let slo_expiration = slo_document
        .root
        .attr("NotOnOrAfter")
        .ok_or("missing LogoutRequest NotOnOrAfter")?;
    assert_eq!(
        OffsetDateTime::parse(slo_expiration, &Rfc3339)?
            - OffsetDateTime::parse(slo_issue_instant, &Rfc3339)?,
        time::Duration::minutes(17)
    );
    Ok(())
}

#[test]
fn typed_session_authority_slo_preserves_configured_subsecond_expiration(
) -> Result<(), Box<dyn std::error::Error>> {
    let lifetime = Duration::new(13, 123_456_789);
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config_with_issuance(
        lifetime,
        signing_credentials(),
        signed_authn_request_idp_validation(),
    )?);
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
    let document = parse_document(&xml, saml_rs::XmlLimits::default())?;
    let issue_instant = document
        .root
        .attr("IssueInstant")
        .ok_or("missing LogoutRequest IssueInstant")?;
    let expiration = document
        .root
        .attr("NotOnOrAfter")
        .ok_or("missing LogoutRequest NotOnOrAfter")?;
    let issue_time = OffsetDateTime::parse(issue_instant, &Rfc3339)?;
    let expiration_time = OffsetDateTime::parse(expiration, &Rfc3339)?;

    assert_eq!(
        expiration_time - issue_time,
        time::Duration::new(13, 123_456_789)
    );
    assert_eq!(
        started
            .pending
            .not_on_or_after()
            .map(saml_rs::SamlInstant::as_str),
        Some(expiration)
    );
    Ok(())
}

#[test]
fn typed_session_authority_slo_defaults_to_five_minutes() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
    let document = parse_document(&xml, saml_rs::XmlLimits::default())?;
    let issue_instant = OffsetDateTime::parse(
        document
            .root
            .attr("IssueInstant")
            .ok_or("missing LogoutRequest IssueInstant")?,
        &Rfc3339,
    )?;
    let expiration = OffsetDateTime::parse(
        document
            .root
            .attr("NotOnOrAfter")
            .ok_or("missing LogoutRequest NotOnOrAfter")?,
        &Rfc3339,
    )?;

    assert_eq!(expiration - issue_instant, time::Duration::minutes(5));
    Ok(())
}

#[test]
fn typed_session_authority_pending_snapshot_round_trips_issuance_window(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let restored = PendingLogoutRequest::from_snapshot(started.pending.snapshot())?;
    assert!(started.pending.not_on_or_after().is_some());
    assert_eq!(restored, started.pending);

    let received = sp.receive_slo(
        &idp_descriptor,
        logout_request_input(&started.outbound, LogoutBinding::Post)?,
        validation(),
    )?;
    let response = sp.respond_slo(
        &idp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    let completed = idp.finish_slo(
        &sp_descriptor,
        &restored,
        Inbound::post(post_fields(&response)?),
        validation(),
    )?;
    assert_eq!(completed.peer_entity_id().as_str(), SP_ENTITY_ID);
    Ok(())
}

#[test]
fn typed_session_participant_slo_keeps_generated_expiration_unset_for_every_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let started = sp.start_slo(&idp_descriptor, &subject()?, start_slo_for_binding(binding))?;
        let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
        assert!(!xml.contains("NotOnOrAfter="));
        assert!(started.pending.not_on_or_after().is_none());
    }
    Ok(())
}

#[test]
fn typed_session_authority_slo_rejects_issuance_expiration_overflow(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config_with_issuance(
        Duration::from_secs(i64::MAX as u64),
        Credentials::default(),
        IdpValidationPolicy::default(),
    )?);
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;

    match idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post()) {
        Err(SamlError::TimeWindowInvalid { field }) => {
            assert_eq!(field, TimeWindowField::IdpIssuanceExpiration);
            Ok(())
        }
        other => Err(format!("expected IdpIssuanceExpiration error, got {other:?}").into()),
    }
}

#[test]
fn typed_session_authority_logout_request_round_trips_escaped_subject_values(
) -> Result<(), Box<dyn std::error::Error>> {
    let name_id = "alice<&\"'@example.com";
    let session_index = "session<&\"'index";
    let subject = LogoutSubject::new(NameId::new(name_id))
        .with_session_index(SessionIndex::try_new(session_index)?);
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;

    let started = idp.start_slo(&sp_descriptor, &subject, StartSlo::post())?;
    let received = sp.receive_slo(
        &idp_descriptor,
        logout_request_input(&started.outbound, LogoutBinding::Post)?,
        validation(),
    )?;
    assert_eq!(
        received.message().name_id().map(NameId::value),
        Some(name_id)
    );
    assert_eq!(
        received
            .message()
            .session_indexes()
            .iter()
            .map(SessionIndex::as_str)
            .collect::<Vec<_>>(),
        vec![session_index]
    );
    assert_eq!(
        received
            .message()
            .not_on_or_after()
            .map(saml_rs::SamlInstant::as_str),
        started
            .pending
            .not_on_or_after()
            .map(saml_rs::SamlInstant::as_str)
    );
    Ok(())
}

#[test]
fn typed_receive_slo_rejects_a_signed_request_with_two_issuers(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = logout_request_xml("_two_issuers", IDP_ENTITY_ID, Some(SP_SLO_POST)).replacen(
        "</saml:Issuer>",
        &format!("</saml:Issuer><saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>"),
        1,
    );

    match receive_crafted_logout_request(
        &xml,
        LogoutBinding::Post,
        LocalSloRole::Sp,
        RequestProtection::Signed,
        validation(),
    ) {
        Err(SamlError::ProtocolProfile(message)) => {
            assert_eq!(message, "LogoutRequest allows at most one Issuer");
            Ok(())
        }
        other => Err(format!("expected ProtocolProfile, got {other:?}").into()),
    }
}

#[test]
fn typed_receive_slo_accepts_a_signed_request_with_extensions(
) -> Result<(), Box<dyn std::error::Error>> {
    let xml = logout_request_xml("_extended", IDP_ENTITY_ID, Some(SP_SLO_POST)).replace(
        "</saml:Issuer>",
        r#"</saml:Issuer><samlp:Extensions><ext:Audit xmlns:ext="urn:example:logout">preserve-me</ext:Audit></samlp:Extensions>"#,
    );
    let received = receive_crafted_logout_request(
        &xml,
        LogoutBinding::Post,
        LocalSloRole::Sp,
        RequestProtection::Signed,
        validation(),
    )?;
    assert_eq!(
        received.message().name_id().map(NameId::value),
        Some("alice@example.com")
    );
    Ok(())
}

#[test]
fn typed_facade_rejects_slo_pending_peer_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let other_idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new("https://other-idp.example.com/metadata")?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?)
        .credentials(signing_credentials())
        .validation(signed_authn_request_idp_validation())
        .build()?,
    );
    let other_descriptor = IdpDescriptor::from_metadata_xml(
        EntityId::try_new("https://other-idp.example.com/metadata")?,
        other_idp.metadata_xml(),
        MetadataTrustPolicy::Unverified,
    )?;

    match exchange.sp.finish_slo(
        &other_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation(),
    ) {
        Err(SamlError::IssuerMismatch { expected, actual }) => {
            assert_eq!(expected, IDP_ENTITY_ID);
            assert_eq!(
                actual.as_deref(),
                Some("https://other-idp.example.com/metadata")
            );
            Ok(())
        }
        other => Err(format!("expected IssuerMismatch, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_finish_slo_accepts_another_front_channel_response_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let relay_state = RelayState::try_new("logout-state")?;
    for request_binding in ALL_LOGOUT_BINDINGS {
        for response_binding in ALL_LOGOUT_BINDINGS {
            if request_binding == response_binding {
                continue;
            }
            let started = sp.start_slo(
                &idp_descriptor,
                &subject()?,
                start_slo_for_binding(request_binding).relay_state(relay_state.clone()),
            )?;
            let received = idp.receive_slo(
                &sp_descriptor,
                logout_request_input(&started.outbound, request_binding)?,
                validation(),
            )?;
            let response = idp.respond_slo(
                &sp_descriptor,
                &received,
                &Status::success(),
                respond_slo_for_binding(response_binding),
            )?;
            let completed = sp
                .finish_slo(
                    &idp_descriptor,
                    &started.pending,
                    logout_response_input(&response, response_binding)?,
                    validation(),
                )
                .map_err(|error| {
                    format!(
                        "{request_binding:?} request answered over {response_binding:?}: {error:?}"
                    )
                })?;
            assert_eq!(
                completed
                    .response()
                    .destination()
                    .map(saml_rs::EndpointUrl::as_str),
                Some(LocalSloRole::Sp.endpoint(response_binding))
            );
        }
    }
    Ok(())
}

#[test]
fn typed_facade_checks_destination_for_the_binding_the_response_arrived_on(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect())?;
    let response = signed_logout_response_input(
        &logout_response_xml(
            "_post_response_for_redirect",
            IDP_ENTITY_ID,
            started.pending.request_id().as_str(),
            Some(SP_SLO_REDIRECT),
        ),
        LogoutBinding::Post,
    )?;
    match sp.finish_slo(&idp_descriptor, &started.pending, response, validation()) {
        Err(SamlError::DestinationMismatch { expected, actual }) => {
            assert_eq!(expected, SP_SLO_POST);
            assert_eq!(actual.as_deref(), Some(SP_SLO_REDIRECT));
            Ok(())
        }
        other => Err(format!("expected DestinationMismatch, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_rejects_a_response_binding_the_local_metadata_does_not_publish(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS_POST)?,
        )
        .slo_endpoint(SloEndpoint::redirect(SP_SLO_REDIRECT)?)
        .credentials(signing_credentials())
        .validation(signing_sp_validation())
        .build()?,
    );
    let idp = IdentityProvider::new(idp_config()?);
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect())?;
    let response = signed_logout_response_input(
        &logout_response_xml(
            "_post_response_without_post_endpoint",
            IDP_ENTITY_ID,
            started.pending.request_id().as_str(),
            Some(SP_SLO_POST),
        ),
        LogoutBinding::Post,
    )?;
    match sp.finish_slo(&idp_descriptor, &started.pending, response, validation()) {
        Err(SamlError::MissingMetadata(field)) => {
            assert_eq!(field, "SingleLogoutService");
            Ok(())
        }
        other => Err(format!("expected MissingMetadata, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_rejects_slo_response_crossing_the_soap_exchange(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let soap_pending = PendingLogoutRequest::new(
        exchange.pending.request_id().clone(),
        None,
        exchange.pending.peer_entity_id().clone(),
        LogoutBinding::Soap,
        None,
    );
    let post_response: Vec<FormField> = exchange
        .response_fields
        .iter()
        .filter(|field| field.name() != "RelayState")
        .cloned()
        .collect();
    let soap_response = signed_logout_response_input(
        &logout_response_xml(
            "_soap_response",
            IDP_ENTITY_ID,
            exchange.pending.request_id().as_str(),
            None,
        ),
        LogoutBinding::Soap,
    )?;
    let cases = [
        (soap_pending, Inbound::post(post_response), Binding::Post),
        (exchange.pending.clone(), soap_response, Binding::Soap),
    ];
    for (pending, input, expected) in cases {
        match exchange
            .sp
            .finish_slo(&exchange.idp_descriptor, &pending, input, validation())
        {
            Err(SamlError::UnsupportedBinding { binding }) => assert_eq!(binding, expected),
            other => return Err(format!("expected UnsupportedBinding, got {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn typed_facade_rejects_slo_relay_state_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    let mut exchange = sp_started_exchange()?;
    for field in &mut exchange.response_fields {
        if field.name() == "RelayState" {
            *field = FormField::new("RelayState", "other-logout");
        }
    }

    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation(),
    ) {
        Err(SamlError::RelayStateMismatch { expected, actual }) => {
            assert_eq!(expected, Some(RelayState::try_new("logout-state")?));
            assert_eq!(actual, Some(RelayState::try_new("other-logout")?));
            Ok(())
        }
        other => Err(format!("expected RelayStateMismatch, got {other:?}").into()),
    }
}

#[test]
fn finish_slo_reads_the_unqualified_in_response_to_after_whitespace_collapse(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let request_id = exchange.pending.request_id().as_str();
    let fields = exchange
        .response_fields
        .into_iter()
        .map(|field| {
            if field.name() != "SAMLResponse" {
                return Ok(field);
            }
            let xml = String::from_utf8(STANDARD.decode(field.value())?)?;
            let written = format!(" InResponseTo=\"{request_id}\"");
            if xml.matches(&written).count() != 1 {
                return Err(format!("expected one {written:?}").into());
            }
            let altered = xml.replacen(
                &written,
                &format!(
                    " xmlns:InResponseTo=\"urn:example:prefix\" InResponseTo=\"&#10; {request_id}&#9;\""
                ),
                1,
            );
            let start = altered.find("<ds:Signature").ok_or("missing signature")?;
            let end = altered
                .find("</ds:Signature>")
                .ok_or("unterminated signature")?
                + "</ds:Signature>".len();
            let mut unsigned = altered;
            unsigned.replace_range(start..end, "");
            let key = read_private_key(PRIVKEY, None)?;
            let signed = sign_saml_xml(&unsigned, true, &key, CERT, RSA_SHA256, &[], None)?;
            Ok(FormField::new(
                "SAMLResponse",
                STANDARD.encode(signed.as_bytes()),
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;

    let completed = exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(fields),
        validation(),
    )?;

    assert_eq!(
        completed
            .response()
            .in_response_to()
            .map(saml_rs::MessageId::as_str),
        Some(request_id)
    );
    Ok(())
}

#[test]
fn typed_facade_rejects_slo_wrong_pending_request_id() -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let mut snapshot: PendingLogoutRequestSnapshot = exchange.pending.snapshot();
    snapshot.request_id = "_different_logout".to_string();
    let wrong_pending = PendingLogoutRequest::from_snapshot(snapshot)?;

    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &wrong_pending,
        Inbound::post(exchange.response_fields),
        validation(),
    ) {
        Err(SamlError::InResponseToMismatch { expected, actual }) => {
            assert_eq!(expected.as_deref(), Some("_different_logout"));
            assert_eq!(
                actual.as_deref(),
                Some(exchange.pending.request_id().as_str())
            );
            Ok(())
        }
        other => Err(format!("expected InResponseToMismatch, got {other:?}").into()),
    }
}

fn refused_logout_status() -> Status {
    Status::responder().with_subordinate(SubordinateStatusCode::partial_logout())
}

#[test]
fn typed_facade_finish_slo_returns_partial_logout_under_success(
) -> Result<(), Box<dyn std::error::Error>> {
    let partial_logout =
        Status::success().with_subordinate(SubordinateStatusCode::partial_logout());
    let exchange = sp_started_exchange_answered_with(&partial_logout)?;

    let completed = exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation(),
    )?;

    assert_eq!(
        completed.response().status().top_level().as_uri(),
        saml_rs::constants::status_code::SUCCESS
    );
    assert_eq!(completed.status(), &partial_logout);
    Ok(())
}

#[test]
fn typed_facade_finish_slo_returns_the_any_uri_value_of_a_subordinate_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let success = saml_rs::constants::status_code::SUCCESS;
    let partial_logout = saml_rs::constants::status_code::PARTIAL_LOGOUT;
    let xml = logout_response_xml(
        "_padded_subordinate_status",
        IDP_ENTITY_ID,
        started.pending.request_id().as_str(),
        Some(SP_SLO_POST),
    )
    .replace(
        &format!(r#"<samlp:StatusCode Value="{success}"/>"#),
        &format!(
            r#"<samlp:StatusCode Value="{success}"><samlp:StatusCode xmlns:Value="urn:example:diagnostic" Value=" {partial_logout}&#9;"/></samlp:StatusCode>"#
        ),
    );
    let completed = sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        signed_logout_response_input(&xml, LogoutBinding::Post)?,
        validation(),
    )?;

    assert_eq!(
        completed.response().status(),
        &Status::success().with_subordinate(SubordinateStatusCode::partial_logout())
    );
    Ok(())
}

#[test]
fn typed_facade_finish_slo_reports_signed_correlated_error_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange_answered_with(&refused_logout_status())?;

    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(exchange.response_fields),
        validation(),
    ) {
        Err(SamlError::StatusNotSuccess {
            status,
            status_message,
        }) => {
            assert!(status_message.is_none());
            assert_eq!(
                status.top_level().as_uri(),
                saml_rs::constants::status_code::RESPONDER
            );
            assert_eq!(
                status
                    .subordinate()
                    .map(saml_rs::SubordinateStatusCode::as_uri),
                Some(saml_rs::constants::status_code::PARTIAL_LOGOUT)
            );
            Ok(())
        }
        other => Err(format!("expected StatusNotSuccess, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_finish_slo_checks_in_response_to_before_error_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange_answered_with(&refused_logout_status())?;
    let response = exchange.idp.respond_slo(
        &exchange.sp_descriptor,
        &exchange.received,
        &refused_logout_status(),
        RespondSlo::post().status_message("Local session store unavailable"),
    )?;
    let mut snapshot: PendingLogoutRequestSnapshot = exchange.pending.snapshot();
    snapshot.request_id = "_different_logout".to_string();
    let wrong_pending = PendingLogoutRequest::from_snapshot(snapshot)?;

    match &exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &wrong_pending,
        Inbound::post(post_fields(&response)?),
        validation(),
    ) {
        Err(error @ SamlError::InResponseToMismatch { expected, actual }) => {
            assert_eq!(error.status(), None);
            assert_eq!(expected.as_deref(), Some("_different_logout"));
            assert_eq!(
                actual.as_deref(),
                Some(exchange.pending.request_id().as_str())
            );
            Ok(())
        }
        other => Err(format!("expected InResponseToMismatch, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_finish_slo_requires_signature_before_error_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    for binding in UNSIGNED_BINDINGS {
        let started = sp.start_slo(&idp_descriptor, &subject()?, start_slo_for_binding(binding))?;
        let xml = logout_response_xml(
            &format!("_unsigned_refusal_{binding:?}"),
            IDP_ENTITY_ID,
            started.pending.request_id().as_str(),
            None,
        )
        .replace(
            saml_rs::constants::status_code::SUCCESS,
            saml_rs::constants::status_code::REQUESTER,
        )
        .replace(
            "</samlp:Status>",
            "<samlp:StatusMessage>Local session store unavailable</samlp:StatusMessage></samlp:Status>",
        );
        match sp.finish_slo(
            &idp_descriptor,
            &started.pending,
            unsigned_logout_response_input(&xml, binding)?,
            validation(),
        ) {
            Err(SamlError::SignatureMissing) => {}
            other => {
                return Err(
                    format!("expected SignatureMissing over {binding:?}, got {other:?}").into(),
                );
            }
        }
    }
    Ok(())
}

#[test]
fn typed_facade_rejects_a_slo_response_that_dropped_the_relay_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let exchange = sp_started_exchange()?;
    let without_relay_state: Vec<FormField> = exchange
        .response_fields
        .iter()
        .filter(|field| field.name() != "RelayState")
        .cloned()
        .collect();
    match exchange.sp.finish_slo(
        &exchange.idp_descriptor,
        &exchange.pending,
        Inbound::post(without_relay_state),
        validation(),
    ) {
        Err(SamlError::RelayStateMismatch { expected, actual }) => {
            assert_eq!(expected, Some(RelayState::try_new("logout-state")?));
            assert_eq!(actual, None);
            Ok(())
        }
        other => Err(format!("expected RelayStateMismatch, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_accepts_slo_relay_state_the_responder_adds_to_a_request_without_one(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for (added, expected) in [
        ("added", RelayState::try_new("added")?),
        ("", RelayState::try_new("")?),
    ] {
        let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
        let request_input = Inbound::post(post_fields(&started.outbound)?);
        let received = idp.receive_slo(&sp_descriptor, request_input, validation())?;
        let response = idp.respond_slo(
            &sp_descriptor,
            &received,
            &Status::success(),
            RespondSlo::post(),
        )?;
        let mut response_fields = post_fields(&response)?;
        response_fields.push(FormField::new("RelayState", added));

        let completed = sp.finish_slo(
            &idp_descriptor,
            &started.pending,
            Inbound::post(response_fields),
            validation(),
        )?;

        assert_eq!(completed.relay_state(), Some(&expected));
    }
    Ok(())
}

#[test]
fn typed_facade_respond_slo_echoes_the_received_relay_state_exactly(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for relay_state in [
        None,
        Some(RelayState::try_new("")?),
        Some(RelayState::try_new("logout-state")?),
    ] {
        let options = match relay_state.clone() {
            Some(relay_state) => StartSlo::post().relay_state(relay_state),
            None => StartSlo::post(),
        };
        let started = sp.start_slo(&idp_descriptor, &subject()?, options)?;
        let request_input = Inbound::post(post_fields(&started.outbound)?);
        let received = idp.receive_slo(&sp_descriptor, request_input, validation())?;
        let response = idp.respond_slo(
            &sp_descriptor,
            &received,
            &Status::success(),
            RespondSlo::post(),
        )?;
        let echoed = response.post_form()?.value("RelayState");
        assert_eq!(echoed, relay_state.as_ref().map(RelayState::as_str));
    }
    Ok(())
}

#[test]
fn typed_facade_slo_accepts_and_echoes_received_relay_state_up_to_the_receive_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let long = "s".repeat(200);
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let mut request_fields = post_fields(&started.outbound)?;
    request_fields.push(FormField::new("RelayState", long.as_str()));

    let received = idp.receive_slo(&sp_descriptor, Inbound::post(request_fields), validation())?;
    assert_eq!(
        received.relay_state().map(RelayState::as_str),
        Some(long.as_str())
    );

    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    assert_eq!(
        response.post_form()?.value("RelayState"),
        Some(long.as_str())
    );

    let completed = sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::post(post_fields(&response)?),
        validation(),
    )?;
    assert_eq!(
        completed.relay_state().map(RelayState::as_str),
        Some(long.as_str())
    );
    Ok(())
}

#[test]
fn typed_facade_slo_rejects_received_relay_state_above_the_receive_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let too_long = "t".repeat(MAX_RECEIVED_RELAY_STATE_BYTES + 1);
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let mut request_fields = post_fields(&started.outbound)?;
    request_fields.push(FormField::new("RelayState", too_long.as_str()));
    match idp.receive_slo(&sp_descriptor, Inbound::post(request_fields), validation()) {
        Err(SamlError::LimitExceeded {
            limit: saml_rs::ResourceLimit::RelayStateBytes,
            ..
        }) => {}
        other => {
            return Err(format!("expected the RelayState receive limit, got {other:?}").into())
        }
    }

    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::post(post_fields(&started.outbound)?),
        validation(),
    )?;
    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    )?;
    let mut response_fields = post_fields(&response)?;
    response_fields.push(FormField::new("RelayState", too_long));
    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::post(response_fields),
        validation(),
    ) {
        Err(SamlError::LimitExceeded {
            limit: saml_rs::ResourceLimit::RelayStateBytes,
            ..
        }) => Ok(()),
        other => Err(format!("expected the RelayState receive limit, got {other:?}").into()),
    }
}

#[test]
fn typed_facade_slo_rejects_a_repeated_relay_state_on_redirect(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config_with_validation(IdpValidationPolicy::default())?);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::redirect())?;
    let request_url = started.outbound.redirect_url()?;
    let request_query = request_url.split_once('?').ok_or("missing query")?.1;
    let response_url = saml_rs::binding::build_redirect_url(
        SP_SLO_REDIRECT,
        ParserType::LogoutResponse,
        &logout_response_xml(
            "_repeated_relay_state",
            IDP_ENTITY_ID,
            started.pending.request_id().as_str(),
            None,
        ),
        None,
    )?;
    let response_query = response_url.split_once('?').ok_or("missing query")?.1;

    for repeated in ["RelayState=a&RelayState=b", "RelayState=a&Rel%61yState=b"] {
        match idp.receive_slo(
            &sp_descriptor,
            Inbound::redirect(format!("{request_query}&{repeated}")),
            validation(),
        ) {
            Err(SamlError::DuplicateBindingParameter { name: "RelayState" }) => {}
            other => {
                return Err(
                    format!("expected receive_slo to refuse {repeated}, got {other:?}").into(),
                )
            }
        }
        match sp.finish_slo(
            &idp_descriptor,
            &started.pending,
            Inbound::redirect(format!("{response_query}&{repeated}")),
            validation(),
        ) {
            Err(SamlError::DuplicateBindingParameter { name: "RelayState" }) => {}
            other => {
                return Err(
                    format!("expected finish_slo to refuse {repeated}, got {other:?}").into(),
                )
            }
        }
    }
    Ok(())
}

#[test]
fn typed_facade_slo_reports_an_unsupported_saml_encoding_before_the_relay_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(idp_config_with_validation(IdpValidationPolicy::default())?);
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(
        &idp_descriptor,
        &subject()?,
        StartSlo::redirect().relay_state(RelayState::try_new("logout-state")?),
    )?;
    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::redirect("SAMLEncoding=urn%3Aexample%3Acustom&payload=abc"),
        validation(),
    ) {
        Err(SamlError::Unsupported(message)) if message.contains("SAMLEncoding") => Ok(()),
        other => Err(format!("expected an unsupported SAMLEncoding, got {other:?}").into()),
    }
}

fn status_element(xml: &str) -> Result<&str, Box<dyn std::error::Error>> {
    let start = xml.find("<samlp:Status>").ok_or("missing Status")?;
    let rest = &xml[start..];
    let end = rest.find("</samlp:Status>").ok_or("missing Status end")?;
    Ok(&rest[..end + "</samlp:Status>".len()])
}

#[test]
fn typed_session_participant_logout_response_carries_caller_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let received = sp.receive_slo(
        &idp_descriptor,
        logout_request_input(&started.outbound, LogoutBinding::Post)?,
        validation(),
    )?;
    let response = sp.respond_slo(
        &idp_descriptor,
        &received,
        &Status::responder().with_subordinate(SubordinateStatusCode::try_new(
            saml_rs::constants::status_code::REQUEST_DENIED,
        )?),
        RespondSlo::post(),
    )?;

    let response_xml = outbound_xml(&response, "SAMLResponse")?;
    let status = status_element(&response_xml)?;
    assert_eq!(
        status,
        concat!(
            "<samlp:Status>",
            "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Responder\">",
            "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:RequestDenied\"/>",
            "</samlp:StatusCode>",
            "</samlp:Status>"
        )
    );
    Ok(())
}

#[test]
fn typed_session_authority_logout_response_carries_caller_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let received = idp.receive_slo(
        &sp_descriptor,
        logout_request_input(&started.outbound, LogoutBinding::Post)?,
        validation(),
    )?;

    let own_session_failed = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::responder(),
        RespondSlo::post(),
    )?;
    assert_eq!(
        status_element(&outbound_xml(&own_session_failed, "SAMLResponse")?)?,
        concat!(
            "<samlp:Status>",
            "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Responder\"/>",
            "</samlp:Status>"
        )
    );

    let partial = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success().with_subordinate(SubordinateStatusCode::partial_logout()),
        RespondSlo::post(),
    )?;
    assert_eq!(
        status_element(&outbound_xml(&partial, "SAMLResponse")?)?,
        concat!(
            "<samlp:Status>",
            "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\">",
            "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:PartialLogout\"/>",
            "</samlp:StatusCode>",
            "</samlp:Status>"
        )
    );
    Ok(())
}

#[test]
fn typed_logout_response_targets_a_peer_slo_location_the_url_parser_accepts(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    for location in [
        "https://idp.example.com/slo/[t]/post",
        "https://idp.example.com/slo/post?next=100%",
    ] {
        let sp_descriptor = SpDescriptor::from_metadata_xml(
            EntityId::try_new(SP_ENTITY_ID)?,
            sp.metadata_xml(),
            MetadataTrustPolicy::Unverified,
        )?;
        let idp_descriptor = IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            &idp.metadata_xml().replace(
                &format!(r#"Location="{IDP_SLO_POST}""#),
                &format!(r#"Location="{location}""#),
            ),
            MetadataTrustPolicy::Unverified,
        )?;
        let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
        let received = sp.receive_slo(
            &idp_descriptor,
            logout_request_input(&started.outbound, LogoutBinding::Post)?,
            validation(),
        )?;
        let response = sp.respond_slo(
            &idp_descriptor,
            &received,
            &Status::success(),
            RespondSlo::post(),
        )?;

        assert_eq!(response.post_form()?.action().as_str(), location);
    }
    Ok(())
}

#[test]
fn typed_logout_response_carries_caller_defined_subordinate_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for subordinate in [
        "urn:example:logout:local-failure",
        "https://idp.example:70000/logout/local-failure",
        "https://idp.example/status?a=1&reason=can't-logout",
        "urn:example:has space",
        r#"urn:example:"quoted"<angled>"#,
        "urn:example:no\u{a0}break",
    ] {
        let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
        let received = sp.receive_slo(
            &idp_descriptor,
            logout_request_input(&started.outbound, LogoutBinding::Post)?,
            validation(),
        )?;
        let response = sp.respond_slo(
            &idp_descriptor,
            &received,
            &Status::requester().with_subordinate(SubordinateStatusCode::try_new(subordinate)?),
            RespondSlo::post(),
        )?;

        match idp.finish_slo(
            &sp_descriptor,
            &started.pending,
            Inbound::post(post_fields(&response)?),
            validation(),
        ) {
            Err(SamlError::StatusNotSuccess { status, .. }) => {
                assert_eq!(
                    status.top_level().as_uri(),
                    saml_rs::constants::status_code::REQUESTER
                );
                assert_eq!(
                    status.subordinate().map(SubordinateStatusCode::as_uri),
                    Some(subordinate)
                );
            }
            other => return Err(format!("expected StatusNotSuccess, got {other:?}").into()),
        }
    }
    assert_eq!(
        SubordinateStatusCode::try_new(" urn:example:a \t\n b ")?.as_uri(),
        "urn:example:a b"
    );
    Ok(())
}

#[test]
fn typed_logout_response_rejects_invalid_subordinate_status_uris(
) -> Result<(), Box<dyn std::error::Error>> {
    for uri in [
        "",
        "relative",
        " ",
        "urn:",
        "urn:example:%zz",
        "urn:example:a#b#c",
        "urn:example:\u{1}",
    ] {
        match SubordinateStatusCode::try_new(uri) {
            Err(SamlError::Invalid(_)) => {}
            other => {
                return Err(format!(
                    "expected invalid subordinate status for {uri}, got {other:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}

#[test]
fn typed_receive_slo_returns_principal_and_every_session_index(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let name_id = NameId::new("alice@example.com")
        .with_format(NameIdFormat::EmailAddress)
        .with_name_qualifier(IDP_ENTITY_ID)
        .with_sp_name_qualifier(SP_ENTITY_ID)
        .with_sp_provided_id("alice-at-sp");
    let subject = LogoutSubject::new(name_id.clone())
        .with_session_index(SessionIndex::try_new("_session-one")?)
        .with_session_indexes(vec![
            SessionIndex::try_new("_session-two")?,
            SessionIndex::try_new("_session-three")?,
        ]);

    let from_participant = sp.start_slo(&idp_descriptor, &subject, StartSlo::post())?;
    let received_by_authority = idp.receive_slo(
        &sp_descriptor,
        logout_request_input(&from_participant.outbound, LogoutBinding::Post)?,
        validation(),
    )?;
    assert_eq!(received_by_authority.message().name_id(), Some(&name_id));
    assert_eq!(
        received_by_authority
            .message()
            .session_indexes()
            .iter()
            .map(SessionIndex::as_str)
            .collect::<Vec<_>>(),
        vec!["_session-one", "_session-two", "_session-three"]
    );

    let from_authority = idp.start_slo(&sp_descriptor, &subject, StartSlo::post())?;
    let received_by_participant = sp.receive_slo(
        &idp_descriptor,
        logout_request_input(&from_authority.outbound, LogoutBinding::Post)?,
        validation(),
    )?;
    assert_eq!(received_by_participant.message().name_id(), Some(&name_id));
    assert_eq!(
        received_by_participant
            .message()
            .session_indexes()
            .iter()
            .map(SessionIndex::as_str)
            .collect::<Vec<_>>(),
        vec!["_session-one", "_session-two", "_session-three"]
    );
    Ok(())
}

const QUALIFIED_NAME_ID: &str = "pseudonym-7f3a";
const QUALIFIED_NAME_QUALIFIER: &str = "https://idp.example.com/metadata";
const QUALIFIED_SP_NAME_QUALIFIER: &str = "https://sp.example.com/metadata";
const QUALIFIED_SP_PROVIDED_ID: &str = "sp-alias-42";

fn qualified_subject() -> Result<LogoutSubject, SamlError> {
    Ok(LogoutSubject::new(
        NameId::new(QUALIFIED_NAME_ID)
            .with_format(NameIdFormat::Persistent)
            .with_name_qualifier(QUALIFIED_NAME_QUALIFIER)
            .with_sp_name_qualifier(QUALIFIED_SP_NAME_QUALIFIER)
            .with_sp_provided_id(QUALIFIED_SP_PROVIDED_ID),
    )
    .with_session_index(SessionIndex::try_new("_session123")?))
}

fn qualified_name_id_attrs() -> Vec<(String, String)> {
    let mut attrs = vec![
        (
            "Format".to_string(),
            NameIdFormat::Persistent.as_uri().to_string(),
        ),
        (
            "NameQualifier".to_string(),
            QUALIFIED_NAME_QUALIFIER.to_string(),
        ),
        (
            "SPNameQualifier".to_string(),
            QUALIFIED_SP_NAME_QUALIFIER.to_string(),
        ),
        (
            "SPProvidedID".to_string(),
            QUALIFIED_SP_PROVIDED_ID.to_string(),
        ),
    ];
    attrs.sort();
    attrs
}

type NameIdView = (String, Vec<(String, String)>);

fn logout_request_name_id(xml: &str) -> Result<NameIdView, Box<dyn std::error::Error>> {
    let document = parse_document(xml, saml_rs::XmlLimits::default())?;
    let name_id = document
        .root
        .children
        .iter()
        .find(|child| child.local_name == "NameID")
        .ok_or("missing LogoutRequest NameID")?;
    let mut attrs: Vec<_> = name_id
        .attrs
        .iter()
        .map(|attribute| (attribute.name.clone(), attribute.value.clone()))
        .collect();
    attrs.sort();
    Ok((name_id.text.clone(), attrs))
}

#[test]
fn typed_slo_logout_request_keeps_name_id_format_and_qualifiers(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;

    for binding in LOGOUT_BINDINGS_WITH_SOAP {
        let started = sp.start_slo(
            &idp_descriptor,
            &qualified_subject()?,
            start_slo_for_binding(binding),
        )?;
        let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
        assert_eq!(
            logout_request_name_id(&xml)?,
            (QUALIFIED_NAME_ID.to_string(), qualified_name_id_attrs()),
        );
    }

    let started = idp.start_slo(&sp_descriptor, &qualified_subject()?, StartSlo::post())?;
    let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
    assert_eq!(
        logout_request_name_id(&xml)?,
        (QUALIFIED_NAME_ID.to_string(), qualified_name_id_attrs()),
    );
    Ok(())
}

#[test]
fn typed_slo_logout_request_without_subject_format_omits_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;

    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::post())?;
    let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
    assert_eq!(
        logout_request_name_id(&xml)?,
        ("alice@example.com".to_string(), Vec::new())
    );
    Ok(())
}

#[test]
fn typed_session_authority_logout_request_without_subject_format_sends_configured_format(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?)
        .name_id_format(NameIdFormat::EmailAddress)
        .credentials(signing_credentials())
        .validation(IdpValidationPolicy::default())
        .build()?,
    );
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;

    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
    assert_eq!(
        logout_request_name_id(&xml)?,
        (
            "alice@example.com".to_string(),
            vec![(
                "Format".to_string(),
                NameIdFormat::EmailAddress.as_uri().to_string()
            )],
        ),
    );
    Ok(())
}

fn custom_format_subject(format: &str) -> Result<LogoutSubject, SamlError> {
    Ok(LogoutSubject::new(
        NameId::new("alice@example.com").with_format(NameIdFormat::Custom(format.to_string())),
    )
    .with_session_index(SessionIndex::try_new("_session123")?))
}

#[test]
fn typed_logout_request_does_not_write_a_name_id_format_that_is_not_an_absolute_uri(
) -> Result<(), Box<dyn std::error::Error>> {
    // SAML Core §1.3.2 binds the writer of the LogoutRequest, in either role.
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for format in ["", "   ", "local-format", "urn:", "urn:%zz"] {
        for result in [
            idp.start_slo(
                &sp_descriptor,
                &custom_format_subject(format)?,
                StartSlo::post(),
            ),
            sp.start_slo(
                &idp_descriptor,
                &custom_format_subject(format)?,
                StartSlo::post(),
            ),
        ] {
            match result {
                Err(SamlError::Invalid(message)) if message.contains("absolute URI reference") => {}
                other => return Err(format!("{format:?}: unexpected {other:?}").into()),
            }
        }
    }

    let mut raw_idp = idp.engine().clone();
    raw_idp.setting.name_id_format = vec!["local-format".into()];
    let raw_sp = sp.engine();
    let result = saml_rs::tests::engine::create_logout_request(
        &raw_idp.setting,
        raw_idp.metadata.as_metadata(),
        raw_sp.metadata.as_metadata(),
        Binding::Post,
        &LogoutUser::new("alice@example.com"),
        None,
        false,
    );
    match result {
        Err(SamlError::Invalid(message)) if message.contains("absolute URI reference") => Ok(()),
        other => Err(format!("unexpected {other:?}").into()),
    }
}

const PARTNER: &str = "https://partner.example.org/metadata";

fn subject_for(name_id: NameId) -> Result<LogoutSubject, SamlError> {
    Ok(LogoutSubject::new(name_id).with_session_index(SessionIndex::try_new("_session123")?))
}

fn entity(value: &str) -> NameId {
    NameId::new(value).with_format(NameIdFormat::Entity)
}

#[test]
fn identity_provider_logout_request_writes_only_a_name_id_that_core_8_3_allows(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(
        IdpConfig::builder(
            EntityId::try_new(IDP_ENTITY_ID)?,
            SsoEndpoint::post(IDP_SSO_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(IDP_SLO_POST)?)
        .name_id_format(NameIdFormat::Persistent)
        .credentials(signing_credentials())
        .validation(IdpValidationPolicy::default())
        .build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let at_limit = "a".repeat(256);
    let over_limit = "a".repeat(257);

    for allowed in [
        NameId::new(at_limit.clone()).with_format(NameIdFormat::Persistent),
        NameId::new(at_limit).with_format(NameIdFormat::Transient),
        entity(PARTNER),
        NameId::new("\u{a0}"),
    ] {
        idp.start_slo(&sp_descriptor, &subject_for(allowed)?, StartSlo::post())?;
    }

    let padded_entity = format!(" {} ", NameIdFormat::Entity.as_uri());
    for refused in [
        NameId::new(over_limit.clone()).with_format(NameIdFormat::Persistent),
        NameId::new(over_limit.clone()).with_format(NameIdFormat::Transient),
        NameId::new(over_limit.clone()),
        entity("partner.example.org"),
        entity(PARTNER).with_name_qualifier(IDP_ENTITY_ID),
        entity(PARTNER).with_sp_name_qualifier(SP_ENTITY_ID),
        entity(PARTNER).with_sp_provided_id("partner-7"),
        NameId::new(PARTNER)
            .with_format(NameIdFormat::Custom(padded_entity))
            .with_name_qualifier(IDP_ENTITY_ID),
        NameId::new(""),
        NameId::new(" \t"),
        NameId::new("alice").with_sp_name_qualifier(" "),
    ] {
        let started = idp.start_slo(
            &sp_descriptor,
            &subject_for(refused.clone())?,
            StartSlo::post(),
        );
        assert!(
            matches!(started, Err(SamlError::Invalid(_))),
            "{refused:?}: {started:?}"
        );
    }

    for received in [
        NameId::new(over_limit).with_format(NameIdFormat::Persistent),
        entity(PARTNER).with_name_qualifier(IDP_ENTITY_ID),
    ] {
        sp.start_slo(&idp_descriptor, &subject_for(received)?, StartSlo::post())?;
    }
    Ok(())
}

#[test]
fn typed_logout_request_keeps_whitespace_in_a_name_id_format(
) -> Result<(), Box<dyn std::error::Error>> {
    // `xs:anyURI` collapses XML whitespace, and XLink escaping maps an inner
    // space to %20, so these are absolute URI references.
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for format in [
        "urn:example:a\tb",
        "urn:example:a\nb",
        "urn:example:a\r\nb",
        " urn:example:c ",
    ] {
        for started in [
            idp.start_slo(
                &sp_descriptor,
                &custom_format_subject(format)?,
                StartSlo::post(),
            )?,
            sp.start_slo(
                &idp_descriptor,
                &custom_format_subject(format)?,
                StartSlo::post(),
            )?,
        ] {
            let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
            let (_, attrs) = logout_request_name_id(&xml)?;
            let written = attrs
                .iter()
                .find(|(name, _)| name == "Format")
                .map(|(_, value)| value.split_whitespace().collect::<Vec<_>>())
                .ok_or("missing Format")?;
            assert_eq!(written, format.split_whitespace().collect::<Vec<_>>());
        }
    }
    Ok(())
}

fn assertion_name_id(xml: &str) -> Result<NameIdView, Box<dyn std::error::Error>> {
    let document = parse_document(xml, saml_rs::XmlLimits::default())?;
    let name_id = document
        .root
        .children
        .iter()
        .find(|node| node.local_name == "Assertion")
        .and_then(|assertion| {
            assertion
                .children
                .iter()
                .find(|node| node.local_name == "Subject")
        })
        .and_then(|subject| {
            subject
                .children
                .iter()
                .find(|node| node.local_name == "NameID")
        })
        .ok_or("missing assertion NameID")?;
    let mut attrs: Vec<_> = name_id
        .attrs
        .iter()
        .map(|attribute| (attribute.name.clone(), attribute.value.clone()))
        .collect();
    attrs.sort();
    Ok((name_id.text.clone(), attrs))
}

#[test]
fn typed_session_authority_logout_request_without_any_format_omits_format_like_the_assertion(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let without_format = ("alice@example.com".to_string(), Vec::new());

    let sso = idp.initiate_sso(
        &sp_descriptor,
        SsoAssertion::new(NameId::new("alice@example.com"), SystemTime::now()),
        RespondSso::post(),
    )?;
    assert_eq!(
        assertion_name_id(&outbound_xml(&sso, "SAMLResponse")?)?,
        without_format
    );

    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::post())?;
    let xml = outbound_xml(&started.outbound, "SAMLRequest")?;
    assert_eq!(logout_request_name_id(&xml)?, without_format);

    Ok(())
}

#[test]
fn typed_slo_subject_from_sso_session_keeps_name_id_qualifiers(
) -> Result<(), Box<dyn std::error::Error>> {
    let assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion123" Version="2.0" IssueInstant="2024-01-01T00:00:01Z"><saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer><saml:Subject><saml:NameID NameQualifier="{QUALIFIED_NAME_QUALIFIER}" SPNameQualifier="{QUALIFIED_SP_NAME_QUALIFIER}" Format="{format}" SPProvidedID="{QUALIFIED_SP_PROVIDED_ID}">{QUALIFIED_NAME_ID}</saml:NameID></saml:Subject><saml:AuthnStatement AuthnInstant="2024-01-01T00:00:00Z" SessionIndex="_session123"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>"#,
        format = NameIdFormat::Persistent.as_uri(),
    );
    let response = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response123" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">{assertion}</samlp:Response>"#,
    );
    let session = ParsedSsoSession::from_flow(
        FlowResult {
            extract: extract(&response, &login_response_fields(&assertion))?,
            saml_content: response,
            sig_alg: None,
        },
        Vec::new(),
        None,
    )?
    .session;
    let subject = session.logout_subject().ok_or("missing logout subject")?;

    assert_eq!(subject.name_id(), qualified_subject()?.name_id());
    Ok(())
}

fn soap_body_xml(envelope: &str) -> Result<String, SamlError> {
    Ok(SoapBodyElement::from_envelope(envelope)?.xml().to_string())
}

fn root_has_signature(xml: &str) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(parse_document(xml, saml_rs::XmlLimits::default())?
        .root
        .children
        .iter()
        .any(|child| child.local_name == "Signature"))
}

#[test]
fn soap_slo_round_trips_when_the_service_provider_starts_it(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;

    let request = started.outbound.soap_request()?;
    assert_eq!(request.endpoint().as_str(), IDP_SLO_SOAP);
    assert_eq!(started.outbound.headers(), request.headers());
    assert_eq!(started.outbound.relay_state(), None);
    assert!(matches!(
        started.outbound.redirect_url(),
        Err(SamlError::OutboundDeliveryMismatch {
            actual: saml_rs::constants::Binding::Soap
        })
    ));
    let request_xml = soap_body_xml(request.envelope())?;
    assert!(root_has_signature(&request_xml)?);
    assert_eq!(
        parse_document(&request_xml, saml_rs::XmlLimits::default())?
            .root
            .attr("Destination"),
        Some(IDP_SLO_SOAP)
    );

    let snapshot = started.pending.snapshot();
    let pending = PendingLogoutRequest::from_snapshot(snapshot)?;
    assert_eq!(pending.request_binding(), LogoutBinding::Soap);

    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(request.envelope(), SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(received.relay_state(), None);
    let post_response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    );
    assert!(
        matches!(
            post_response,
            Err(SamlError::UnsupportedBinding {
                binding: Binding::Post
            })
        ),
        "POST response error: {:?}",
        post_response.err()
    );
    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::soap(),
    )?;
    assert_eq!(response.headers(), response.soap_response()?.headers());
    let response_envelope = response.soap_response()?.envelope();
    let response_xml = soap_body_xml(response_envelope)?;
    assert!(root_has_signature(&response_xml)?);
    assert_eq!(
        parse_document(&response_xml, saml_rs::XmlLimits::default())?
            .root
            .attr("Destination"),
        None
    );

    let completed = sp.finish_slo(
        &idp_descriptor,
        &pending,
        Inbound::soap(response_envelope, SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(
        completed.response().status().top_level().as_uri(),
        saml_rs::constants::status_code::SUCCESS
    );
    let response = completed.response();
    assert_eq!(response.in_response_to(), Some(pending.request_id()));
    Ok(())
}

#[test]
fn soap_slo_round_trips_when_the_session_authority_starts_it(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = idp.start_slo(&sp_descriptor, &subject()?, StartSlo::soap())?;

    let request = started.outbound.soap_request()?;
    assert_eq!(request.endpoint().as_str(), SP_SLO_SOAP);
    let request_xml = soap_body_xml(request.envelope())?;
    assert!(root_has_signature(&request_xml)?);
    assert!(parse_document(&request_xml, saml_rs::XmlLimits::default())?
        .root
        .attr("NotOnOrAfter")
        .is_some());

    let received = sp.receive_slo(
        &idp_descriptor,
        Inbound::soap(request.envelope(), SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(received.message().issuer().as_str(), IDP_ENTITY_ID);
    let post_response = sp.respond_slo(
        &idp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::post(),
    );
    assert!(
        matches!(
            post_response,
            Err(SamlError::UnsupportedBinding {
                binding: Binding::Post
            })
        ),
        "POST response error: {:?}",
        post_response.err()
    );
    let response = sp.respond_slo(
        &idp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::soap(),
    )?;
    let response_xml = soap_body_xml(response.soap_response()?.envelope())?;
    assert!(root_has_signature(&response_xml)?);
    assert_eq!(
        parse_document(&response_xml, saml_rs::XmlLimits::default())?
            .root
            .attr("Destination"),
        None
    );

    let completed = idp.finish_slo(
        &sp_descriptor,
        &started.pending,
        Inbound::soap(
            response.soap_response()?.envelope(),
            SoapChannel::unattested(),
        ),
        validation(),
    )?;
    assert_eq!(completed.peer_entity_id().as_str(), SP_ENTITY_ID);
    assert_eq!(
        completed.response().status().top_level().as_uri(),
        saml_rs::constants::status_code::SUCCESS
    );
    Ok(())
}

#[test]
fn unattested_soap_logout_requires_signatures() -> Result<(), Box<dyn std::error::Error>> {
    for receiver_role in LOCAL_SLO_ROLES {
        let xml = logout_request_xml(
            &format!("_soap_unsigned_{receiver_role:?}"),
            sender_entity_id(receiver_role),
            Some(receiver_role.endpoint(LogoutBinding::Soap)),
        );
        match receive_crafted_logout_request(
            &xml,
            LogoutBinding::Soap,
            receiver_role,
            RequestProtection::Unsigned,
            validation(),
        ) {
            Err(SamlError::SignatureMissing) => {}
            other => {
                return Err(format!(
                    "expected SignatureMissing for an unsigned SOAP LogoutRequest to {receiver_role:?}, got {other:?}"
                )
                .into())
            }
        }
        match finish_custom_logout_response(
            receiver_role,
            LogoutBinding::Soap,
            None,
            ResponseProtection::Unsigned,
            validation(),
        ) {
            Err(SamlError::SignatureMissing) => {}
            other => {
                return Err(format!(
                    "expected SignatureMissing for an unsigned SOAP LogoutResponse to {receiver_role:?}, got {other:?}"
                )
                .into())
            }
        }
    }
    Ok(())
}

#[test]
fn soap_logout_accepts_signed_messages_without_destination(
) -> Result<(), Box<dyn std::error::Error>> {
    for receiver_role in LOCAL_SLO_ROLES {
        let xml = logout_request_xml(
            &format!("_soap_no_destination_{receiver_role:?}"),
            sender_entity_id(receiver_role),
            None,
        );
        let received = receive_crafted_logout_request(
            &xml,
            LogoutBinding::Soap,
            receiver_role,
            RequestProtection::Signed,
            validation(),
        )?;
        assert_eq!(received.message().destination(), None);
        finish_custom_logout_response(
            receiver_role,
            LogoutBinding::Soap,
            None,
            ResponseProtection::Signed,
            validation(),
        )?;
    }
    Ok(())
}

#[test]
fn a_soap_logout_request_without_destination_needs_no_receiving_url(
) -> Result<(), Box<dyn std::error::Error>> {
    const SECOND_SOAP: &str = "https://idp.example.com/slo/soap-second";
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(
        idp_config_builder(signed_authn_request_idp_validation())?
            .slo_endpoint(SloEndpoint::soap(SECOND_SOAP)?)
            .build()?,
    );
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let receive = |destination: Option<&str>, validation| {
        let xml = logout_request_xml("_soap_two_endpoints", SP_ENTITY_ID, destination);
        idp.receive_slo(
            &sp_descriptor,
            signed_logout_request_input(&xml, LogoutBinding::Soap)?,
            validation,
        )
    };

    assert_eq!(receive(None, validation())?.message().destination(), None);
    assert!(matches!(
        receive(Some(SECOND_SOAP), validation()),
        Err(SamlError::RecipientEndpointAmbiguous)
    ));
    let unpublished = EndpointUrl::try_new("https://idp.example.com/slo/unpublished")?;
    for destination in [None, Some(SECOND_SOAP)] {
        assert!(matches!(
            receive(
                destination,
                validation().with_recipient_endpoint(unpublished.clone())
            ),
            Err(SamlError::RecipientEndpointNotPublished)
        ));
    }
    let received = receive(
        Some(SECOND_SOAP),
        validation().with_recipient_endpoint(EndpointUrl::try_new(SECOND_SOAP)?),
    )?;
    assert_eq!(
        received.message().destination().map(EndpointUrl::as_str),
        Some(SECOND_SOAP)
    );
    Ok(())
}

#[test]
fn a_soap_requester_without_a_soap_endpoint_reads_an_addressed_reply(
) -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(
        SpConfig::builder(
            EntityId::try_new(SP_ENTITY_ID)?,
            AcsEndpoint::post(SP_ACS_POST)?,
        )
        .slo_endpoint(SloEndpoint::post(SP_SLO_POST)?)
        .credentials(signing_credentials())
        .validation(signing_sp_validation())
        .build()?,
    );
    let idp = IdentityProvider::new(idp_config()?);
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;

    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(
            started.outbound.soap_request()?.envelope(),
            SoapChannel::unattested(),
        ),
        validation(),
    )?;
    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::soap(),
    )?;
    let response_envelope = response.soap_response()?.envelope().replacen(
        "<soap:Envelope",
        r#"<soap:Envelope xmlns:xml="&#x68;ttp://www.w3.org/XML/1998/namespace""#,
        1,
    );
    let completed = sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(response_envelope, SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(completed.response().destination(), None);

    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let xml = logout_response_xml(
        "_addressed_soap_reply",
        IDP_ENTITY_ID,
        started.pending.request_id().as_str(),
        Some(SP_SLO_SOAP),
    );
    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        unsigned_logout_response_input(&xml, LogoutBinding::Soap)?,
        validation(),
    ) {
        Err(SamlError::SignatureMissing) => {}
        other => return Err(format!("expected SignatureMissing, got {other:?}").into()),
    }
    let responder_error = xml.replace(
        r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>"#,
        r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/>
        <samlp:StatusMessage>logout failed</samlp:StatusMessage>"#,
    );
    assert_ne!(responder_error, xml);
    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        signed_logout_response_input(&responder_error, LogoutBinding::Soap)?,
        validation(),
    ) {
        Err(SamlError::StatusNotSuccess {
            status,
            status_message,
        }) => {
            assert_eq!(
                status.top_level().as_uri(),
                saml_rs::constants::status_code::RESPONDER
            );
            assert_eq!(
                status_message.as_ref().map(StatusMessage::as_str),
                Some("logout failed")
            );
            Ok(())
        }
        other => Err(format!("expected StatusNotSuccess, got {other:?}").into()),
    }
}

const SOAP_NAMESPACE_DECLARATION: &str =
    r#" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/""#;

fn inclusive_c14n_signed(xml: &str) -> Result<String, SamlError> {
    let key = read_private_key(PRIVKEY, None)?;
    let transforms = [ENVELOPED_SIGNATURE.to_string(), C14N.to_string()];
    sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &transforms, None)
}

#[test]
fn soap_logout_rejects_an_inclusive_c14n_signature_made_outside_the_envelope(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let xml = logout_request_xml("_soap_c14n_signed_alone", SP_ENTITY_ID, None);
    let envelope = SoapResponse::try_new(&inclusive_c14n_signed(&xml)?)?
        .envelope()
        .to_string();
    match idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(envelope.as_str(), SoapChannel::unattested()),
        validation(),
    ) {
        Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::ReferenceDigest,
        }) => Ok(()),
        other => Err(format!("expected ReferenceDigest failure, got {other:?}").into()),
    }
}

#[test]
fn soap_logout_accepts_an_inclusive_c14n_signature_made_inside_the_envelope(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let xml = logout_request_xml("_soap_c14n_signed_in_place", SP_ENTITY_ID, None).replacen(
        "<samlp:LogoutRequest",
        &format!("<samlp:LogoutRequest{SOAP_NAMESPACE_DECLARATION}"),
        1,
    );
    let signed_in_scope = inclusive_c14n_signed(&xml)?;
    let signed = signed_in_scope.replacen(SOAP_NAMESPACE_DECLARATION, "", 1);
    if signed == signed_in_scope {
        return Err("failed to move the soap namespace to the envelope".into());
    }
    let envelope = SoapResponse::try_new(&signed)?.envelope().to_string();
    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(envelope.as_str(), SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(
        received.message().id().as_str(),
        "_soap_c14n_signed_in_place"
    );
    Ok(())
}

#[test]
fn soap_start_slo_always_applies_the_generation_rules() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let relay_state = RelayState::try_new("state")?;
    let without_session_index = LogoutSubject::new(NameId::new("alice@example.com"));
    let cases = [
        (subject()?, StartSlo::soap().relay_state(relay_state)),
        (without_session_index, StartSlo::soap()),
    ];
    for (subject, options) in cases {
        match sp.start_slo(&idp_descriptor, &subject, options) {
            Err(SamlError::ProtocolProfile(_)) => {}
            other => return Err(format!("expected ProtocolProfile, got {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn a_post_logout_request_cannot_be_answered_over_soap() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    for options in [
        StartSlo::post(),
        StartSlo::post().relay_state(RelayState::try_new("state")?),
    ] {
        let started = sp.start_slo(&idp_descriptor, &subject()?, options)?;
        let received = idp.receive_slo(
            &sp_descriptor,
            Inbound::post(post_fields(&started.outbound)?),
            validation(),
        )?;
        let response = idp.respond_slo(
            &sp_descriptor,
            &received,
            &Status::success(),
            RespondSlo::soap(),
        );
        assert!(
            matches!(
                response,
                Err(SamlError::UnsupportedBinding {
                    binding: Binding::Soap
                })
            ),
            "SOAP response error: {:?}",
            response.err()
        );
    }
    Ok(())
}

fn mutual_tls() -> SoapChannel {
    SoapChannel::new(
        PartyAuthentication::Mutual,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    )
}

#[test]
fn soap_logout_accepts_unsigned_messages_only_over_an_attested_mutual_channel(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let server_only = SoapChannel::new(
        PartyAuthentication::Unattested,
        MessageIntegrity::Protected,
        MessageConfidentiality::Protected,
    );

    let request_xml = logout_request_xml("_soap_mutual_tls", SP_ENTITY_ID, Some(IDP_SLO_SOAP));
    let request_envelope = SoapRequest::try_new(EndpointUrl::try_new(IDP_SLO_SOAP)?, &request_xml)?
        .envelope()
        .to_string();
    match idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(&request_envelope, server_only),
        validation(),
    ) {
        Err(SamlError::SignatureMissing) => {}
        other => return Err(format!("expected SignatureMissing, got {other:?}").into()),
    }
    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(&request_envelope, mutual_tls()),
        validation(),
    )?;
    assert_eq!(received.message().issuer().as_str(), SP_ENTITY_ID);

    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let response_xml = logout_response_xml(
        "_soap_mutual_tls_response",
        IDP_ENTITY_ID,
        started.pending.request_id().as_str(),
        None,
    );
    let response_envelope = SoapResponse::try_new(&response_xml)?.envelope().to_string();
    match sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(&response_envelope, SoapChannel::unattested()),
        validation(),
    ) {
        Err(SamlError::SignatureMissing) => {}
        other => return Err(format!("expected SignatureMissing, got {other:?}").into()),
    }
    sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(&response_envelope, mutual_tls()),
        validation(),
    )?;
    Ok(())
}

#[test]
fn soap_slo_envelopes_are_read_under_the_configured_xml_limits(
) -> Result<(), Box<dyn std::error::Error>> {
    let limits = saml_rs::XmlLimits {
        max_depth: 12,
        ..saml_rs::XmlLimits::default()
    };
    let xml = saml_rs::XmlPolicy {
        limits,
        ..saml_rs::XmlPolicy::default()
    };
    let sp = ServiceProvider::new(
        sp_config_builder(signing_sp_validation())?
            .xml(xml)
            .build()?,
    );
    let idp = IdentityProvider::new(
        idp_config_builder(signed_authn_request_idp_validation())?
            .xml(xml)
            .build()?,
    );
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let deep_header = "<soap:Header><a><b><c><d><e><f><g><h><i><j><k>note</k></j></i></h></g></f></e></d></c></b></a></soap:Header><soap:Body>";
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let request = started.outbound.soap_request()?.envelope();

    let refused = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(
            request.replacen("<soap:Body>", deep_header, 1),
            SoapChannel::unattested(),
        ),
        validation(),
    );
    assert!(
        matches!(
            &refused,
            Err(SamlError::SoapEnvelope {
                fault: saml_rs::SoapFaultCode::Client,
                source,
                ..
            }) if matches!(
                source.downcast_ref::<SamlError>(),
                Some(SamlError::LimitExceeded {
                    limit: saml_rs::ResourceLimit::XmlDepth,
                    ..
                })
            )
        ),
        "{refused:?}"
    );

    let received = idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(request, SoapChannel::unattested()),
        validation(),
    )?;
    let response = idp.respond_slo(
        &sp_descriptor,
        &received,
        &Status::success(),
        RespondSlo::soap(),
    )?;
    let response_envelope = response.soap_response()?.envelope();
    let refused = sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(
            response_envelope.replacen("<soap:Body>", deep_header, 1),
            SoapChannel::unattested(),
        ),
        validation(),
    );
    assert!(
        matches!(
            &refused,
            Err(SamlError::SoapEnvelope {
                fault: saml_rs::SoapFaultCode::Client,
                source,
                ..
            }) if matches!(
                source.downcast_ref::<SamlError>(),
                Some(SamlError::LimitExceeded {
                    limit: saml_rs::ResourceLimit::XmlDepth,
                    ..
                })
            )
        ),
        "{refused:?}"
    );
    sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(response_envelope, SoapChannel::unattested()),
        validation(),
    )?;
    Ok(())
}
