use crate::binding::{decode_base64_with_limit, deflate_raw_decode, single_parameter};
use crate::config::{AssertionElementEncryption, XmlSignatureProfile};
use crate::config::{EntityId, HmacSecret};
use crate::constants::{Binding, ParserType};
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::metadata::Metadata;
use crate::model::{ClockSkew, StatusMessage};
use crate::util::Value;
use crate::validator::check_status;
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::dom::{self, QualifiedElement};
use crate::xml::protocol_element::read_status_message;
use crate::xml::signature_placement::saml_signature_candidates;
use crate::xml::{extract_with_limits, fields, validate_protocol_profile, XmlLimits};
use std::time::SystemTime;
use time::OffsetDateTime;

#[cfg(crypto)]
mod detached;
#[cfg(crypto)]
mod embedded;
mod error_response;
mod response_issuer;

pub(crate) use response_issuer::{issuer_for_idp_resolution, issuer_for_sp_resolution};

#[cfg(crypto)]
use detached::verify_detached;
#[cfg(crypto)]
use embedded::{prepare_after_detached_signature, verify_and_prepare, verify_present_signatures};

#[derive(Debug, Default, Clone)]
pub(crate) struct HttpRequest {
    pub query: Vec<(String, String)>,
    pub body: Vec<(String, String)>,
    pub octet_string: Option<String>,
}

impl HttpRequest {
    pub(crate) fn post(body: Vec<(String, String)>) -> Self {
        Self {
            body,
            ..Default::default()
        }
    }

    fn query_get(&self, key: &'static str) -> Result<Option<&str>, SamlError> {
        single_param(&self.query, key)
    }

    fn body_get(&self, key: &'static str) -> Result<Option<&str>, SamlError> {
        single_param(&self.body, key)
    }
}

fn single_param<'a>(
    params: &'a [(String, String)],
    key: &'static str,
) -> Result<Option<&'a str>, SamlError> {
    single_parameter(
        params
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        key,
    )
}

fn missing_binding_parameter(name: &'static str) -> SamlError {
    SamlError::MissingBindingParameter { name }
}

fn unsupported_binding(binding: Binding) -> SamlError {
    SamlError::UnsupportedBinding { binding }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureCheck {
    Skip,
    VerifyIfPresent,
    Require,
}

#[derive(Clone, Copy)]
pub(crate) struct Peer<'a> {
    pub(crate) entity_id: &'a EntityId,
    pub(crate) metadata: &'a Metadata,
    pub(crate) hmac_secret: Option<&'a HmacSecret>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpectedAudience<'a> {
    pub(crate) entity_id: &'a str,
    pub(crate) require_restriction: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginResponseCorrelation<'a> {
    Unsolicited,
    MessageId(&'a str),
}

impl<'a> LoginResponseCorrelation<'a> {
    fn request_id(self) -> Option<&'a str> {
        match self {
            Self::MessageId(request_id) => Some(request_id),
            Self::Unsolicited => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedMessage<'a> {
    AuthnRequest,
    LoginResponse {
        audience: ExpectedAudience<'a>,
        in_response_to: LoginResponseCorrelation<'a>,
    },
    LogoutRequest,
    LogoutResponse {
        in_response_to: &'a str,
    },
    ManageNameIdRequest,
    ManageNameIdResponse {
        in_response_to: &'a str,
    },
}

impl<'a> ExpectedMessage<'a> {
    pub(crate) fn parser_type(self) -> ParserType {
        match self {
            Self::AuthnRequest => ParserType::SamlRequest,
            Self::LoginResponse { .. } => ParserType::SamlResponse,
            Self::LogoutRequest => ParserType::LogoutRequest,
            Self::LogoutResponse { .. } => ParserType::LogoutResponse,
            Self::ManageNameIdRequest => ParserType::ManageNameIdRequest,
            Self::ManageNameIdResponse { .. } => ParserType::ManageNameIdResponse,
        }
    }

    pub(crate) fn request_id(self) -> Option<&'a str> {
        match self {
            Self::LoginResponse { in_response_to, .. } => in_response_to.request_id(),
            Self::LogoutResponse { in_response_to }
            | Self::ManageNameIdResponse { in_response_to } => Some(in_response_to),
            Self::AuthnRequest | Self::LogoutRequest | Self::ManageNameIdRequest => None,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone)]
#[cfg_attr(not(crypto), allow(dead_code))]
pub(crate) struct FlowOptions<'a> {
    pub binding: Binding,
    pub(crate) message: ExpectedMessage<'a>,
    pub redirect_inflate_max_bytes: usize,
    pub xml_limits: XmlLimits,
    pub schema_validator: Option<crate::SchemaValidator>,
    pub signature_check: SignatureCheck,
    pub xml_signatures: XmlSignatureProfile,
    pub(crate) from_issuer: &'a EntityId,
    pub signing_certs: &'a [crate::CertificatePem],
    pub hmac_secret: Option<&'a HmacSecret>,
    pub decryption_keys: &'a [crate::entity::PrivateKey],
    pub(crate) require_encrypted_assertions: bool,
    pub(crate) assertion_elements: AssertionElementEncryption,
    pub allow_rsa15_key_transport_decryption: bool,
    pub allow_cbc_decryption: bool,
    pub max_decryption_work: usize,
    pub clock_skew: ClockSkew,
    pub now: SystemTime,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MessageWithoutAssertion<'a> {
    pub(crate) binding: Binding,
    pub(crate) message: ExpectedMessage<'a>,
    pub(crate) signature_check: SignatureCheck,
    pub(crate) now: SystemTime,
    pub(crate) clock_skew: ClockSkew,
}

impl<'a> FlowOptions<'a> {
    pub(crate) fn for_message_without_assertion(
        message: MessageWithoutAssertion<'a>,
        setting: &EntitySetting,
        peer: Peer<'a>,
    ) -> Self {
        Self {
            binding: message.binding,
            message: message.message,
            redirect_inflate_max_bytes: setting.redirect_inflate_max_bytes,
            xml_limits: setting.xml_limits,
            schema_validator: setting.schema_validator,
            signature_check: message.signature_check,
            xml_signatures: setting.xml_signatures,
            from_issuer: peer.entity_id,
            signing_certs: peer.metadata.signing_key_certificates(),
            hmac_secret: peer.hmac_secret,
            decryption_keys: &[],
            require_encrypted_assertions: false,
            assertion_elements: AssertionElementEncryption::default(),
            allow_rsa15_key_transport_decryption: false,
            allow_cbc_decryption: true,
            max_decryption_work: crate::constants::DEFAULT_MAX_DECRYPTION_WORK,
            clock_skew: message.clock_skew,
            now: message.now,
        }
    }

    pub(crate) fn validation_now(&self) -> Result<OffsetDateTime, SamlError> {
        crate::validator::offset_datetime_from_system_time(self.now)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AssertionSignatureRequirement {
    Compatible,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseSignatureRequirement {
    Optional,
    RequiredForEncryptedCbc,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignedMessageDestination {
    Required,
    Optional,
}

/// Whether a received request was authenticated.
///
/// [`Received::authentication`](crate::Received::authentication) reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a received request is authenticated or not, and a new state must not reach a caller's wildcard arm"
)]
pub enum MessageAuthentication {
    /// A verified signature covers the whole request, or the caller attested
    /// that the SOAP channel authenticated the peer.
    Authenticated,
    /// No verified signature covers the request.
    ///
    /// Anyone can send such a request in the name of the service provider.
    /// Treat its content as advice: decide from your own policy how to
    /// authenticate the user and what to issue.
    Unauthenticated,
}

#[derive(Debug)]
struct PreparedMessage {
    root: Option<QualifiedElement>,
    saml_content: String,
    assertion: Option<std::ops::Range<usize>>,
    encrypted_elements: Option<bool>,
    decryption_work: usize,
    authentication: MessageAuthentication,
    verified_xml_signatures: Vec<VerifiedXmlSignatureEvidence>,
}

impl PreparedMessage {
    fn response_root(&self) -> Result<&QualifiedElement, SamlError> {
        self.root.as_ref().ok_or(SamlError::AssertionMissing)
    }

    fn assertion_xml(&self) -> Option<&str> {
        self.assertion
            .clone()
            .map(|range| &self.saml_content[range])
    }

    fn received(xml: String, root: QualifiedElement, parser_type: ParserType) -> Self {
        let assertion = if parser_type == ParserType::SamlResponse {
            crate::assertion_acceptance::selected_assertion_range(&root)
        } else {
            None
        };
        Self {
            root: Some(root),
            saml_content: xml,
            assertion,
            encrypted_elements: None,
            decryption_work: 0,
            authentication: MessageAuthentication::Unauthenticated,
            verified_xml_signatures: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedXmlSignatureEvidence {
    algorithm_uri: String,
    assertion_directly_covered: bool,
    response_covered: bool,
}

impl VerifiedXmlSignatureEvidence {
    pub(crate) fn algorithm_uri(&self) -> &str {
        &self.algorithm_uri
    }

    pub(crate) fn assertion_directly_covered(&self) -> bool {
        self.assertion_directly_covered
    }

    pub(crate) fn response_covered(&self) -> bool {
        self.response_covered
    }
}

#[derive(Debug, Clone)]
pub(crate) struct FlowResult {
    pub saml_content: String,
    pub extract: Value,
    pub sig_alg: Option<String>,
}

#[derive(Debug)]
pub(crate) struct FlowResultWithSignatureEvidence {
    pub(crate) root: Option<QualifiedElement>,
    pub(crate) flow_result: FlowResult,
    pub(crate) assertion_digest: Option<Vec<u8>>,
    pub(crate) verified_xml_signatures: Vec<VerifiedXmlSignatureEvidence>,
    authentication: MessageAuthentication,
}

impl FlowResultWithSignatureEvidence {
    pub(crate) fn authentication(&self) -> MessageAuthentication {
        self.authentication
    }

    pub(crate) fn binding_signature_algorithm(&self) -> Option<&str> {
        self.flow_result.sig_alg.as_deref()
    }

    pub(crate) fn into_flow_result(self) -> FlowResult {
        self.flow_result
    }
}

pub(crate) struct ReceivedMessage {
    request: HttpRequest,
    binding: Binding,
    xml: String,
    parsed: Option<(XmlLimits, QualifiedElement)>,
}

impl ReceivedMessage {
    pub(crate) fn decode(
        binding: Binding,
        parser_type: ParserType,
        mut request: HttpRequest,
        redirect_inflate_max_bytes: usize,
        xml_limits: XmlLimits,
    ) -> Result<Self, SamlError> {
        let direction = parser_type.query_param();
        let bytes = match binding {
            Binding::Redirect => {
                let content = request
                    .query_get(direction)?
                    .ok_or_else(|| missing_binding_parameter(direction))?;
                let redirect_max_bytes = redirect_inflate_max_bytes.min(xml_limits.max_bytes);
                let compressed = decode_base64_with_limit(content, redirect_max_bytes)?;
                deflate_raw_decode(&compressed, redirect_max_bytes)?
            }
            Binding::Post | Binding::SimpleSign => {
                let content = request
                    .body_get(direction)?
                    .ok_or_else(|| missing_binding_parameter(direction))?;
                let bytes = decode_base64_with_limit(content, xml_limits.max_bytes)?;
                request
                    .body
                    .retain(|(key, _)| binding == Binding::SimpleSign && key != direction);
                bytes
            }
            Binding::Artifact | Binding::Soap => return Err(unsupported_binding(binding)),
        };
        xml_limits.check_input_bytes(bytes.len())?;
        let xml = crate::xml::decode_received_bytes(bytes)?;
        Ok(Self {
            request,
            binding,
            xml,
            parsed: None,
        })
    }

    pub(crate) fn soap(xml: String) -> Self {
        Self {
            request: HttpRequest::default(),
            binding: Binding::Soap,
            xml,
            parsed: None,
        }
    }

    pub(crate) fn resolved_request(xml: String) -> Self {
        Self {
            request: HttpRequest::default(),
            binding: Binding::Artifact,
            xml,
            parsed: None,
        }
    }

    pub(crate) fn binding(&self) -> Binding {
        self.binding
    }

    pub(crate) fn root_for_resolution(
        &mut self,
        limits: XmlLimits,
    ) -> Result<&QualifiedElement, SamlError> {
        let root = dom::parse_qualified_document(&self.xml, limits)?;
        Ok(&self.parsed.insert((limits, root)).1)
    }
}

#[cfg(not(crypto))]
fn verify_present_signatures(
    _xml: &str,
    _root: &QualifiedElement,
    _opts: &FlowOptions<'_>,
    _processed: &mut usize,
) -> Result<Vec<VerifiedXmlSignatureEvidence>, SamlError> {
    Err(SamlError::Unsupported(
        "signature verification requires a crypto provider feature".into(),
    ))
}

#[cfg(not(crypto))]
fn prepare_after_detached_signature(
    _xml: String,
    _root: QualifiedElement,
    _parser_type: ParserType,
    _opts: &FlowOptions<'_>,
    _assertion_signature: AssertionSignatureRequirement,
) -> Result<PreparedMessage, SamlError> {
    Err(SamlError::Unsupported(
        "signature verification requires a crypto provider feature".into(),
    ))
}

#[cfg(not(crypto))]
fn verify_and_prepare(
    _xml: String,
    _root: QualifiedElement,
    _parser_type: ParserType,
    _opts: &FlowOptions<'_>,
    _assertion_signature: AssertionSignatureRequirement,
    _response_signature: ResponseSignatureRequirement,
    _detached: MessageAuthentication,
) -> Result<PreparedMessage, SamlError> {
    Err(SamlError::Unsupported(
        "signature verification requires a crypto provider feature".into(),
    ))
}

#[cfg(not(crypto))]
fn verify_detached(
    _binding: Binding,
    _parser_type: ParserType,
    _request: &HttpRequest,
    _opts: &FlowOptions<'_>,
    _xml: &str,
) -> Result<String, SamlError> {
    Err(SamlError::Unsupported(
        "signature verification requires a crypto provider feature".into(),
    ))
}

fn validate_message_destination(
    parser_type: ParserType,
    extracted: &Value,
    expected_recipient: Option<&str>,
    authentication: MessageAuthentication,
    signed_destination: SignedMessageDestination,
) -> Result<(), SamlError> {
    let destination = match parser_type {
        ParserType::SamlResponse
        | ParserType::LogoutResponse
        | ParserType::ManageNameIdResponse => extracted.get_str(fields::response::DESTINATION),
        ParserType::LogoutRequest | ParserType::ManageNameIdRequest => {
            extracted.get_str(fields::request::DESTINATION)
        }
        ParserType::SamlRequest => return Ok(()),
    };
    validate_destination(
        destination,
        expected_recipient,
        authentication,
        signed_destination,
    )
}

fn validate_destination(
    destination: Option<&str>,
    expected_recipient: Option<&str>,
    authentication: MessageAuthentication,
    signed_destination: SignedMessageDestination,
) -> Result<(), SamlError> {
    let Some(expected) = expected_recipient else {
        return Ok(());
    };
    if authentication == MessageAuthentication::Authenticated
        && signed_destination == SignedMessageDestination::Required
        && destination.is_none()
    {
        return Err(SamlError::destination_mismatch(expected, None));
    }
    if destination.is_some_and(|destination| collapse_whitespace(destination) != expected) {
        return Err(SamlError::destination_mismatch(expected, destination));
    }
    Ok(())
}

pub(crate) fn correlated_status_message(
    response: QualifiedElement,
    expected_in_response_to: Option<&str>,
    expected_recipient: Option<&str>,
    signed_destination: SignedMessageDestination,
) -> Option<StatusMessage> {
    if response
        .attr("InResponseTo")
        .map(collapse_whitespace)
        .as_deref()
        != expected_in_response_to
    {
        return None;
    }
    validate_destination(
        response.attr("Destination"),
        expected_recipient,
        MessageAuthentication::Authenticated,
        signed_destination,
    )
    .ok()?;
    read_status_message(response)
}

fn validate_context(
    parser_type: ParserType,
    prepared: &PreparedMessage,
    extracted: &Value,
    opts: &FlowOptions<'_>,
    expected_recipient: Option<&str>,
    signed_destination: SignedMessageDestination,
) -> Result<(), SamlError> {
    let saml_content = &prepared.saml_content;
    let authentication = prepared.authentication;
    let expected = opts.from_issuer.as_str();
    let issuer = |element| response_issuer::sole_issuer(extracted, fields::ISSUER, element);
    let actual = match parser_type {
        ParserType::SamlRequest => {
            let root = prepared
                .root
                .as_ref()
                .ok_or(SamlError::SignedReferenceMismatch)?;
            crate::xml::protocol_element::at_most_one_child(
                root,
                crate::constants::namespace::ASSERTION,
                "Issuer",
            )?
            .map(|issuer| issuer.text.as_str())
        }
        ParserType::SamlResponse => response_issuer::sole_issuer(
            extracted,
            fields::login_response::ASSERTION_ISSUER,
            "Assertion",
        )?,
        ParserType::LogoutRequest => issuer("LogoutRequest")?,
        ParserType::LogoutResponse => issuer("LogoutResponse")?,
        ParserType::ManageNameIdRequest => issuer("ManageNameIDRequest")?,
        ParserType::ManageNameIdResponse => issuer("ManageNameIDResponse")?,
    };
    if actual != Some(expected) {
        if parser_type == ParserType::SamlResponse
            && actual.is_none()
            && crate::assertion_acceptance::consumed_assertion(prepared.response_root()?).is_none()
        {
            return Err(SamlError::AssertionMissing);
        }
        return Err(SamlError::issuer_mismatch(expected, actual));
    }
    if parser_type == ParserType::SamlResponse {
        response_issuer::validate_response_issuer(expected, prepared.response_root()?)?;
    }
    validate_in_response_to(
        extracted.get_str(fields::response::IN_RESPONSE_TO),
        opts.message.request_id(),
    )?;
    validate_message_destination(
        parser_type,
        extracted,
        expected_recipient,
        authentication,
        signed_destination,
    )?;
    if let ExpectedMessage::LoginResponse { audience, .. } = opts.message {
        crate::assertion_acceptance::accept_response_assertions(
            saml_content,
            prepared.response_root()?,
            prepared.assertion.as_ref().map(|span| (span, extracted)),
            opts,
            audience,
            expected_recipient,
        )?;
    }
    match parser_type {
        ParserType::ManageNameIdResponse => {
            check_status(saml_content, parser_type, opts.xml_limits)
        }
        ParserType::SamlResponse
        | ParserType::SamlRequest
        | ParserType::LogoutResponse
        | ParserType::LogoutRequest
        | ParserType::ManageNameIdRequest => Ok(()),
    }
}

fn validate_in_response_to(actual: Option<&str>, expected: Option<&str>) -> Result<(), SamlError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    if actual.map(collapse_whitespace).as_deref() != Some(expected) {
        return Err(SamlError::in_response_to_mismatch(Some(expected), actual));
    }
    Ok(())
}

fn detached_signature_is_present(binding: Binding, request: &HttpRequest) -> bool {
    match binding {
        Binding::Redirect => request.query.iter().any(|(name, _)| name == "Signature"),
        Binding::SimpleSign => request.body.iter().any(|(name, _)| name == "Signature"),
        Binding::Post | Binding::Artifact | Binding::Soap => false,
    }
}

fn uses_detached_signature(binding: Binding, request: &HttpRequest) -> bool {
    match binding {
        Binding::Redirect => true,
        Binding::SimpleSign => detached_signature_is_present(binding, request),
        Binding::Post | Binding::Artifact | Binding::Soap => false,
    }
}

fn signature_is_present(binding: Binding, request: &HttpRequest, root: &QualifiedElement) -> bool {
    detached_signature_is_present(binding, request)
        || saml_signature_candidates(root).next().is_some()
}

fn decrypt_assertion_elements(
    prepared: PreparedMessage,
    parser_type: ParserType,
    signature_verified: bool,
    opts: &FlowOptions<'_>,
) -> Result<PreparedMessage, SamlError> {
    let decrypt = parser_type == ParserType::SamlResponse
        && (opts.assertion_elements.is_selected()
            || (signature_verified
                && !opts.decryption_keys.is_empty()
                && match prepared.encrypted_elements {
                    Some(present) => present,
                    None => crate::encrypted_elements::carries_encrypted_elements(
                        &prepared.saml_content,
                    )?,
                }));
    if !decrypt {
        return Ok(prepared);
    }
    if !signature_verified {
        return Err(SamlError::SignatureMissing);
    }
    if opts.decryption_keys.is_empty() {
        return Err(SamlError::MissingKey("decryption_key".into()));
    }
    let (saml_content, root, assertion) =
        crate::encrypted_elements::decrypt_verified_assertion_elements(
            &prepared.saml_content,
            prepared.response_root()?,
            prepared.assertion_xml(),
            prepared.authentication,
            prepared.decryption_work,
            opts,
        )?;
    Ok(PreparedMessage {
        root: Some(root),
        saml_content,
        assertion,
        encrypted_elements: None,
        ..prepared
    })
}

fn flow_inner(
    opts: &FlowOptions<'_>,
    request: HttpRequest,
    expected_recipient: Option<&str>,
    assertion_signature: AssertionSignatureRequirement,
    response_signature: ResponseSignatureRequirement,
    signed_destination: SignedMessageDestination,
) -> Result<FlowResultWithSignatureEvidence, SamlError> {
    let received = ReceivedMessage::decode(
        opts.binding,
        opts.message.parser_type(),
        request,
        opts.redirect_inflate_max_bytes,
        opts.xml_limits,
    )?;
    validate_received_message(
        opts,
        received,
        expected_recipient,
        assertion_signature,
        response_signature,
        signed_destination,
    )
}

pub(crate) fn validate_received_message(
    opts: &FlowOptions<'_>,
    received: ReceivedMessage,
    expected_recipient: Option<&str>,
    assertion_signature: AssertionSignatureRequirement,
    response_signature: ResponseSignatureRequirement,
    signed_destination: SignedMessageDestination,
) -> Result<FlowResultWithSignatureEvidence, SamlError> {
    let ReceivedMessage {
        request,
        binding,
        xml,
        parsed,
    } = received;
    let parser_type = opts.message.parser_type();
    let root = match parsed {
        Some((limits, root)) if limits == opts.xml_limits => {
            crate::schema::validate(&xml, opts.schema_validator)?;
            root
        }
        _ => crate::schema::document(&xml, opts.xml_limits, opts.schema_validator)?,
    };
    validate_protocol_profile(&root, parser_type)?;
    if parser_type == ParserType::SamlResponse {
        if let Err(status) =
            crate::xml::status::status_from_root(&root).and_then(crate::Status::require_success)
        {
            let status_message = error_response::validate_error_response(
                opts,
                &request,
                binding,
                xml,
                root,
                expected_recipient,
                signed_destination,
            )?;
            return Err(status.with_status_message(status_message));
        }
    }

    let verify_signature = match opts.signature_check {
        SignatureCheck::Skip => false,
        SignatureCheck::VerifyIfPresent => signature_is_present(binding, &request, &root),
        SignatureCheck::Require => true,
    };
    let plaintext_assertion_forbidden =
        opts.require_encrypted_assertions && root.child_named("Assertion").is_some();
    #[cfg(crypto)]
    let encrypted_assertion = root.child_named("EncryptedAssertion").is_some();
    let (prepared, sig_alg) = match (verify_signature, uses_detached_signature(binding, &request)) {
        (false, _) => (PreparedMessage::received(xml, root, parser_type), None),
        (true, true) => {
            let sig_alg = verify_detached(binding, parser_type, &request, opts, &xml)?;
            let prepared = prepare_after_detached_signature(
                xml,
                root,
                parser_type,
                opts,
                assertion_signature,
            )?;
            (
                PreparedMessage {
                    authentication: MessageAuthentication::Authenticated,
                    ..prepared
                },
                Some(sig_alg),
            )
        }
        (true, false) => (
            verify_and_prepare(
                xml,
                root,
                parser_type,
                opts,
                assertion_signature,
                response_signature,
                MessageAuthentication::Unauthenticated,
            )?,
            None,
        ),
    };
    drop(request);
    if plaintext_assertion_forbidden {
        return Err(SamlError::EncryptionRequired {
            element: "Assertion",
        });
    }
    #[cfg(crypto)]
    let assertion_digest = if parser_type == ParserType::SamlResponse
        && matches!(binding, Binding::Post | Binding::SimpleSign)
        && signed_destination == SignedMessageDestination::Required
        && !encrypted_assertion
        && prepared
            .verified_xml_signatures
            .iter()
            .any(VerifiedXmlSignatureEvidence::assertion_directly_covered)
    {
        crate::assertion_acceptance::retrieval_digest(
            prepared.response_root()?,
            &prepared.saml_content,
        )?
    } else {
        None
    };
    let mut prepared = decrypt_assertion_elements(prepared, parser_type, verify_signature, opts)?;
    let fields = match parser_type {
        ParserType::SamlRequest => {
            if prepared.root.is_none() {
                prepared.root = Some(dom::parse_qualified_document(
                    &prepared.saml_content,
                    opts.xml_limits,
                )?);
            }
            &[][..]
        }
        ParserType::SamlResponse => &fields::login_response_fields(
            prepared
                .assertion_xml()
                .ok_or(SamlError::AssertionMissing)?,
        ),
        ParserType::LogoutRequest => fields::LOGOUT_REQUEST_FIELDS,
        ParserType::LogoutResponse => fields::LOGOUT_RESPONSE_FIELDS,
        ParserType::ManageNameIdRequest => fields::MANAGE_NAME_ID_REQUEST_FIELDS,
        ParserType::ManageNameIdResponse => fields::MANAGE_NAME_ID_RESPONSE_FIELDS,
    };
    let extracted = match prepared.root.as_ref() {
        Some(root) => crate::xml::extract::extract_from_root(
            &prepared.saml_content,
            root,
            crate::assertion_acceptance::consumed_assertion(root),
            fields,
            opts.xml_limits,
        )?,
        None => extract_with_limits(&prepared.saml_content, fields, opts.xml_limits)?,
    };
    validate_context(
        parser_type,
        &prepared,
        &extracted,
        opts,
        expected_recipient,
        signed_destination,
    )?;
    let PreparedMessage {
        root,
        saml_content,
        authentication,
        verified_xml_signatures,
        ..
    } = prepared;
    Ok(FlowResultWithSignatureEvidence {
        root: root.filter(|_| {
            matches!(
                parser_type,
                ParserType::SamlResponse
                    | ParserType::SamlRequest
                    | ParserType::LogoutRequest
                    | ParserType::LogoutResponse
            )
        }),
        #[cfg(not(crypto))]
        assertion_digest: None,
        #[cfg(crypto)]
        assertion_digest,
        flow_result: FlowResult {
            saml_content,
            extract: extracted,
            sig_alg,
        },
        verified_xml_signatures,
        authentication,
    })
}

pub(crate) fn flow_with_authentication(
    opts: &FlowOptions<'_>,
    request: HttpRequest,
) -> Result<FlowResultWithSignatureEvidence, SamlError> {
    flow_inner(
        opts,
        request,
        None,
        AssertionSignatureRequirement::Compatible,
        ResponseSignatureRequirement::Optional,
        SignedMessageDestination::Required,
    )
}

pub(crate) fn flow_with_expected_recipient_and_signature_evidence(
    opts: &FlowOptions<'_>,
    request: HttpRequest,
    expected_recipient: &str,
    assertion_signature: AssertionSignatureRequirement,
    response_signature: ResponseSignatureRequirement,
    signed_destination: SignedMessageDestination,
) -> Result<FlowResultWithSignatureEvidence, SamlError> {
    flow_inner(
        opts,
        request,
        Some(expected_recipient),
        assertion_signature,
        response_signature,
        signed_destination,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlated_status_message_reads_unqualified_response_attributes() -> Result<(), SamlError> {
        let destination = "https://sp.example.com/acs";
        let message = "MFA provider unavailable";
        for (in_response_to_attr, destination_attr, expected) in [
            ("InResponseTo", "Destination", Some(message)),
            ("other:InResponseTo", "Destination", None),
            ("InResponseTo", "other:Destination", None),
        ] {
            let xml = format!(
                r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"
                    xmlns:other="urn:example:other"
                    {in_response_to_attr}="_login" {destination_attr}="{destination}">
                    <Status><StatusMessage>{message}</StatusMessage></Status>
                </Response>"#
            );
            let diagnostic = correlated_status_message(
                crate::xml::protocol_element::parse_saml(&xml)?,
                Some("_login"),
                Some(destination),
                SignedMessageDestination::Required,
            );
            assert_eq!(
                diagnostic.as_ref().map(StatusMessage::as_str),
                expected,
                "{in_response_to_attr}, {destination_attr}",
            );
        }
        Ok(())
    }
}
