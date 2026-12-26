use std::sync::Arc;
use std::time::SystemTime;

use crate::config::{
    EntityId, HmacSecret, IdentifierEncryptionPolicy, NameIdFormat, SpDescriptor,
    XmlSignatureProfile,
};
use crate::constants::{namespace, Binding};
use crate::entity::{generate_id, EntitySetting};
use crate::error::SamlError;
use crate::flow::MessageAuthentication;
use crate::metadata::{EndpointDirection, Metadata};
use crate::model::{
    answerable_statuses, AnswerableStatuses, EndpointUrl, MessageId, NameId, Received, ReplayKey,
    RequestVersionMismatch, SamlValidationContext, Status, SubordinateStatusCode,
};
use crate::soap::{
    read_soap_body, read_soap_status_response, RequestSignature, SoapAuthentication, SoapChannel,
    SoapRequest, SoapResponse,
};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::protocol_element::{issuer, parse_saml_with_limits, SamlElement};
use crate::xml::status::read_status;
use crate::xml::write::Prefixes;
use crate::xml::XmlLimits;

mod encryption;
pub(crate) mod redirect;
pub(crate) mod xml;

pub(crate) use encryption::protect_request;
use encryption::{decrypt_name_id, decrypt_new_id, decryption_available};
use xml::{render_request, render_response, RequestXml, Requester, ResponseXml};

/// The change a `ManageNameIDRequest` makes to an established identifier.
///
/// The identifier's format and qualifiers stay as established.
/// The application maintains identifier and session state. See the duties after
/// each exchange in `docs/conformance/name-id-management.md#after-the-exchange`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a ManageNameIDRequest carries NewID, NewEncryptedID, or Terminate, and a decrypted NewEncryptedID is read as NewId"
)]
pub enum NameIdChange {
    /// `<NewID>`: the requester's new value for the identifier.
    ///
    /// From the identity provider, it replaces the `NameID` value. From the
    /// service provider, it is the `SPProvidedID` the identity provider sends
    /// with that identifier from now on. The service provider cannot set this
    /// attribute on an `entity` identifier. Either requester refuses a value that
    /// is empty or made only of XML whitespace.
    NewId(String),
    /// `<Terminate>`: the requester no longer issues or accepts assertions
    /// that use the identifier.
    Terminate,
}

/// `ManageNameIDRequest` received from a peer provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManageNameIdRequest {
    id: MessageId,
    issuer: EntityId,
    name_id: NameId,
    change: NameIdChange,
    soap_authentication: Option<SoapAuthentication>,
}

impl ManageNameIdRequest {
    /// Request `ID`, which the response's `InResponseTo` carries.
    pub fn id(&self) -> &MessageId {
        &self.id
    }

    /// Provider that sent the request.
    pub fn issuer(&self) -> &EntityId {
        &self.issuer
    }

    /// The identifier as both providers currently know it.
    ///
    /// A saml-rs requester writes both qualifiers of a persistent identifier,
    /// which the assertion that established it can omit. Another requester
    /// can omit a qualifier equal to its `Issuer`. Look the identifier up by
    /// [`Self::issuer`], the value, `NameQualifier`, and `SPNameQualifier`,
    /// reading an absent `NameQualifier` as the identity provider's entity ID
    /// and an absent `SPNameQualifier` as the service provider's. Ignore
    /// `SPProvidedID`, and do not compare it with a stored `NameId` using `==`.
    pub fn name_id(&self) -> &NameId {
        &self.name_id
    }

    /// The requested change.
    pub fn change(&self) -> &NameIdChange {
        &self.change
    }
}

/// Marker for a `ManageNameIDResponse` in [`Inbound`](crate::Inbound) and
/// [`Outbound`](crate::Outbound).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an uninhabited marker that names the ManageNameIDResponse message type"
)]
pub enum ManageNameIdResponse {}

/// Result of reading a peer's `ManageNameIDRequest`.
///
/// `Response` is the answer for the binding: [`SoapResponse`] over SOAP, and
/// [`Outbound<ManageNameIdResponse>`](crate::Outbound) over HTTP-Redirect.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the request goes to the caller or is already answered, and a new refusal is a NameIdManagementRefusal variant"
)]
pub enum NameIdManagementReceipt<Response = SoapResponse> {
    /// Apply the change, then answer with
    /// [`IdentityProvider::respond_name_id_management`](crate::IdentityProvider::respond_name_id_management),
    /// or its `_redirect` counterpart for HTTP-Redirect.
    Request(Box<Received<ManageNameIdRequest>>),
    /// The provider answered the request without processing it.
    Refused(RefusedNameIdManagement<Response>),
}

/// Why a provider answered a `ManageNameIDRequest` without processing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameIdManagementRefusal {
    /// The request has an unsupported newer version. The status is `VersionMismatch`.
    VersionMismatch,
    /// The request's `IssueInstant` falls outside the configured age window.
    /// The status is `Requester` with `RequestDenied`.
    RequestAgeOutsideWindow,
    /// The request's `EncryptedID` does not decrypt, with this provider's
    /// decryption key, to one `NameID` whose value has a character other
    /// than XML whitespace. The status is `Requester`. It includes
    /// `UnknownPrincipal` only when the request has no `NewEncryptedID`.
    UndecryptableIdentifier,
    /// The request's `NewEncryptedID` does not decrypt, with this provider's
    /// decryption key, to one `NewID` whose value has a character other than
    /// XML whitespace. The status is `Requester`.
    UndecryptableNewIdentifier,
    /// The request carries an `EncryptedID` or `NewEncryptedID`, and this
    /// provider has a decryption credential it cannot use: the build has no
    /// crypto provider, or the provider failed to start. The status is
    /// `Responder`. A provider without a decryption credential answers
    /// [`Self::UndecryptableIdentifier`] or [`Self::UndecryptableNewIdentifier`].
    DecryptionUnavailable,
    /// The authenticated request lacks a `major.minor` `Version`, an `ID` that
    /// is an `xs:NCName`, or a UTC `IssueInstant`, or does not carry one `NameID` or `EncryptedID`
    /// and one `NewID`, `NewEncryptedID`, or `Terminate`, in schema order and
    /// with the content their types allow. The status is `Requester`. Over
    /// HTTP-Redirect, a request without an `ID`, or whose `ID` is not an
    /// `xs:NCName`, returns an error instead, because the response must name
    /// it in `InResponseTo`.
    MalformedRequest,
    /// The request signature did not verify. The status is `Requester` with
    /// `RequestDenied`.
    RequestDenied,
    /// The request is signed, and this provider cannot verify the signature:
    /// the build has no crypto provider, or the provider failed to start. The
    /// status is `Responder`.
    VerificationUnavailable,
}

pub(crate) enum Refusal {
    VersionMismatch(RequestVersionMismatch),
    RequestAgeOutsideWindow,
    Undecryptable(Undecryptable),
    Malformed(SamlError),
    Denied(SamlError),
    Unverifiable(SamlError),
}

impl Refusal {
    fn reason(&self) -> NameIdManagementRefusal {
        match self {
            Self::VersionMismatch(_) => NameIdManagementRefusal::VersionMismatch,
            Self::RequestAgeOutsideWindow => NameIdManagementRefusal::RequestAgeOutsideWindow,
            Self::Undecryptable(
                Undecryptable::Identifier(_) | Undecryptable::IdentifierInPair(_),
            ) => NameIdManagementRefusal::UndecryptableIdentifier,
            Self::Undecryptable(Undecryptable::NewIdentifier(_)) => {
                NameIdManagementRefusal::UndecryptableNewIdentifier
            }
            Self::Undecryptable(Undecryptable::Unavailable(_)) => {
                NameIdManagementRefusal::DecryptionUnavailable
            }
            Self::Malformed(_) => NameIdManagementRefusal::MalformedRequest,
            Self::Denied(_) => NameIdManagementRefusal::RequestDenied,
            Self::Unverifiable(_) => NameIdManagementRefusal::VerificationUnavailable,
        }
    }

    pub(crate) fn status(&self) -> Status {
        match self {
            Self::VersionMismatch(mismatch) => mismatch.status(),
            Self::Undecryptable(Undecryptable::Identifier(_)) => {
                Status::requester().with_subordinate(SubordinateStatusCode::unknown_principal())
            }
            Self::Denied(_) | Self::RequestAgeOutsideWindow => {
                Status::requester().with_request_denied()
            }
            Self::Unverifiable(_) | Self::Undecryptable(Undecryptable::Unavailable(_)) => {
                Status::responder()
            }
            Self::Undecryptable(
                Undecryptable::IdentifierInPair(_) | Undecryptable::NewIdentifier(_),
            )
            | Self::Malformed(_) => Status::requester(),
        }
    }
}

/// `ManageNameIDResponse` returned for a request that was not processed.
#[derive(Debug, Clone)]
pub struct RefusedNameIdManagement<Response = SoapResponse> {
    response: Response,
    reason: NameIdManagementRefusal,
    error: Option<Arc<SamlError>>,
}

impl<Response> RefusedNameIdManagement<Response> {
    pub(crate) fn new(response: Response, refusal: Refusal) -> Self {
        let reason = refusal.reason();
        let error = match refusal {
            Refusal::Undecryptable(
                Undecryptable::Identifier(error)
                | Undecryptable::IdentifierInPair(error)
                | Undecryptable::NewIdentifier(error)
                | Undecryptable::Unavailable(error),
            )
            | Refusal::Malformed(error)
            | Refusal::Denied(error)
            | Refusal::Unverifiable(error) => Some(Arc::new(error)),
            Refusal::VersionMismatch(_) | Refusal::RequestAgeOutsideWindow => None,
        };
        Self {
            response,
            reason,
            error,
        }
    }

    /// Response to return to the requester.
    pub fn response(&self) -> &Response {
        &self.response
    }

    /// Why the request was not processed.
    pub fn reason(&self) -> NameIdManagementRefusal {
        self.reason
    }

    /// Borrow the local cause, if any. Use [`Self::reason`] to classify the refusal.
    ///
    /// Keep this diagnostic out of browser responses and operational events.
    pub fn error(&self) -> Option<&SamlError> {
        self.error.as_deref()
    }

    /// Why an `EncryptedID` or `NewEncryptedID` did not decrypt, for
    /// [`NameIdManagementRefusal::UndecryptableIdentifier`],
    /// [`NameIdManagementRefusal::UndecryptableNewIdentifier`], and
    /// [`NameIdManagementRefusal::DecryptionUnavailable`].
    ///
    /// The error stays local: the response carries only the SAML status. A
    /// missing decryption key, or a build without a crypto provider, is
    /// reported here.
    pub fn decryption_error(&self) -> Option<&SamlError> {
        match self.reason {
            NameIdManagementRefusal::UndecryptableIdentifier
            | NameIdManagementRefusal::UndecryptableNewIdentifier
            | NameIdManagementRefusal::DecryptionUnavailable => self.error(),
            NameIdManagementRefusal::VersionMismatch
            | NameIdManagementRefusal::RequestAgeOutsideWindow
            | NameIdManagementRefusal::MalformedRequest
            | NameIdManagementRefusal::RequestDenied
            | NameIdManagementRefusal::VerificationUnavailable => None,
        }
    }

    /// Why the request content was refused, for
    /// [`NameIdManagementRefusal::MalformedRequest`].
    ///
    /// The error stays local: the response carries only the SAML status.
    pub fn content_error(&self) -> Option<&SamlError> {
        match self.reason {
            NameIdManagementRefusal::MalformedRequest => self.error(),
            NameIdManagementRefusal::VersionMismatch
            | NameIdManagementRefusal::RequestAgeOutsideWindow
            | NameIdManagementRefusal::UndecryptableIdentifier
            | NameIdManagementRefusal::UndecryptableNewIdentifier
            | NameIdManagementRefusal::DecryptionUnavailable
            | NameIdManagementRefusal::RequestDenied
            | NameIdManagementRefusal::VerificationUnavailable => None,
        }
    }

    /// Why the request signature did not verify, for
    /// [`NameIdManagementRefusal::RequestDenied`], or why it could not be
    /// verified, for [`NameIdManagementRefusal::VerificationUnavailable`].
    ///
    /// The error stays local: the response carries only the SAML status.
    pub fn signature_error(&self) -> Option<&SamlError> {
        match self.reason {
            NameIdManagementRefusal::RequestDenied
            | NameIdManagementRefusal::VerificationUnavailable => self.error(),
            NameIdManagementRefusal::VersionMismatch
            | NameIdManagementRefusal::RequestAgeOutsideWindow
            | NameIdManagementRefusal::UndecryptableIdentifier
            | NameIdManagementRefusal::UndecryptableNewIdentifier
            | NameIdManagementRefusal::DecryptionUnavailable
            | NameIdManagementRefusal::MalformedRequest => None,
        }
    }
}

/// In-progress name identifier management started by the identity provider.
///
/// Send [`Self::request`] to the service provider, then pass its SOAP response
/// to [`Self::finish`].
///
/// Equality compares every data field and the stored schema callback address,
/// with the function-address limitations documented on [`crate::XmlPolicy`].
#[derive(Debug, Clone)]
pub struct StartedNameIdManagement {
    request: SoapRequest,
    request_id: String,
    service_provider: String,
    signing_certificates: Vec<crate::CertificatePem>,
    hmac_secret: Option<HmacSecret>,
    signature_profile: XmlSignatureProfile,
    xml_limits: XmlLimits,
    schema_validator: Option<crate::SchemaValidator>,
    authentication: SoapAuthentication,
}

impl PartialEq for StartedNameIdManagement {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            request,
            request_id,
            service_provider,
            signing_certificates,
            hmac_secret,
            signature_profile,
            xml_limits,
            schema_validator,
            authentication,
        } = self;
        request == &other.request
            && request_id == &other.request_id
            && service_provider == &other.service_provider
            && signing_certificates == &other.signing_certificates
            && hmac_secret == &other.hmac_secret
            && signature_profile == &other.signature_profile
            && xml_limits == &other.xml_limits
            && crate::schema::validator_addresses_equal(*schema_validator, other.schema_validator)
            && authentication == &other.authentication
    }
}

impl Eq for StartedNameIdManagement {}

impl StartedNameIdManagement {
    /// SOAP `ManageNameIDRequest` addressed to the service provider's
    /// `ManageNameIDService`.
    pub fn request(&self) -> &SoapRequest {
        &self.request
    }

    /// Read the service provider's SOAP `ManageNameIDResponse`.
    ///
    /// `Ok` means the service provider applied the change.
    /// A present XML signature must cover the response and verify against the
    /// service provider's signing keys captured when the exchange started.
    /// When the `channel` passed to
    /// [`IdentityProvider::start_name_id_management`](crate::IdentityProvider::start_name_id_management)
    /// did not attest mutual authentication and integrity, the response must
    /// carry that signature.
    ///
    /// See [`NameIdChange`](crate::NameIdChange) for duties after the exchange.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::StatusNotSuccess`] with the service provider's
    /// status codes when it did not apply the change, for example
    /// `UnknownPrincipal`. Returns [`SamlError::SoapChannelProtection`] for an
    /// unsigned response that needs a signature. Returns another
    /// [`SamlError`] when the envelope is not a `ManageNameIDResponse` from
    /// that service provider for this request.
    pub fn finish(&self, response_envelope: &str) -> Result<(), SamlError> {
        let (body, response) = read_soap_status_response(
            response_envelope,
            self.xml_limits,
            self.schema_validator,
            "ManageNameIDResponse",
            "SOAP body must be a ManageNameIDResponse",
            &self.request_id,
        )?;
        require_peer_issuer(&response, &self.service_provider)?;
        self.authentication.require_signed(&response)?;
        body.verify_signature_if_present(
            response_envelope,
            &response,
            &self.signing_certificates,
            self.hmac_secret.as_ref(),
            self.signature_profile,
        )?;
        read_status(&body.xml, self.xml_limits)?.require_success()
    }
}

pub(crate) struct LocalIdentityProvider<'a> {
    pub(crate) entity_id: &'a str,
    pub(crate) metadata: &'a Metadata,
    pub(crate) setting: &'a EntitySetting,
    pub(crate) issued_at: SystemTime,
}

pub(crate) fn start(
    idp: &LocalIdentityProvider<'_>,
    service_provider: &SpDescriptor,
    name_id: &NameId,
    change: &NameIdChange,
    identifier_encryption: IdentifierEncryptionPolicy,
    channel: SoapChannel,
) -> Result<StartedNameIdManagement, SamlError> {
    local_services(idp.metadata)?;
    let authentication = SoapAuthentication::for_channel(channel);
    let sp_entity_id = service_provider.entity_id().as_str();
    let receiver = service_provider
        .metadata()
        .as_metadata()
        .manage_name_id_services(Binding::Soap, EndpointDirection::Request)
        .into_iter()
        .next()
        .ok_or_else(|| SamlError::MissingMetadata("ManageNameIDService".into()))?;
    let request_id = generate_id();
    let xml = render_request(
        &Prefixes::of(idp.setting)?,
        &RequestXml {
            id: &request_id,
            issued_at: idp.issued_at,
            issuer: idp.entity_id,
            destination: &receiver.location,
            name_id,
            change,
            requester: Requester::IdentityProvider,
            default_format: idp.setting.default_name_id_format(),
            idp_entity_id: idp.entity_id,
            sp_entity_id,
        },
    )?;
    let xml = protect_request(
        xml,
        identifier_encryption,
        idp.setting,
        service_provider.metadata().as_metadata(),
        receiver.role,
    )?;
    let xml = authentication.protect(idp.setting, xml)?;
    let request = SoapRequest::try_new(EndpointUrl::try_new(receiver.location)?, &xml)?;
    Ok(StartedNameIdManagement {
        request,
        request_id,
        service_provider: sp_entity_id.to_string(),
        signing_certificates: service_provider
            .metadata()
            .as_metadata()
            .signing_key_certificates()
            .to_vec(),
        hmac_secret: service_provider.provider().setting.hmac_secret.clone(),
        signature_profile: idp.setting.xml_signatures,
        xml_limits: idp.setting.xml_limits,
        schema_validator: idp.setting.schema_validator,
        authentication,
    })
}

pub(crate) fn receive(
    idp: &LocalIdentityProvider<'_>,
    service_provider: &SpDescriptor,
    request_envelope: &str,
    channel: SoapChannel,
    mut validation: SamlValidationContext<'_>,
) -> Result<NameIdManagementReceipt, SamlError> {
    let locations = local_services(idp.metadata)?;
    let authentication = SoapAuthentication::for_channel(channel);
    let body = read_soap_body(request_envelope, idp.setting.xml_limits)?;
    crate::schema::validate(request_envelope, idp.setting.schema_validator)?;
    if body.local_name != "ManageNameIDRequest" || body.namespace != namespace::PROTOCOL {
        return Err(SamlError::ProtocolProfile(
            "SOAP body must be a ManageNameIDRequest".into(),
        ));
    }
    let request = parse_saml_with_limits(&body.xml, idp.setting.xml_limits)?;
    authentication.require_signed(&request)?;
    let sp_entity_id = service_provider.entity_id();
    require_peer_issuer(&request, sp_entity_id.as_str())?;
    let recipient = match validation.resolve_recipient_endpoint(locations) {
        Ok(recipient) => Some(recipient),
        Err(SamlError::RecipientEndpointAmbiguous) => None,
        Err(error) => return Err(error),
    };
    if let Some(destination) = request.attr("Destination") {
        let recipient = recipient.ok_or(SamlError::RecipientEndpointAmbiguous)?;
        if collapse_whitespace(destination) != recipient {
            return Err(SamlError::destination_mismatch(
                &recipient,
                Some(destination),
            ));
        }
    }
    let signature = body.check_request_signature(
        request_envelope,
        &request,
        service_provider
            .metadata()
            .as_metadata()
            .signing_key_certificates(),
        service_provider.provider().setting.hmac_secret.as_ref(),
        idp.setting.xml_signatures,
    );
    let id = request
        .required_attr("ID")
        .and_then(|id| MessageId::answerable("ManageNameIDRequest", id));
    let in_response_to = id.as_ref().ok().cloned();
    let signature_refusal = match (
        signature,
        answerable_statuses(request.attr("Version"))?,
        authentication,
    ) {
        (RequestSignature::Accepted, _, _) => None,
        (
            RequestSignature::Unverifiable(error) | RequestSignature::Rejected(error),
            AnswerableStatuses::RequestVersionTooHigh,
            _,
        )
        | (
            RequestSignature::Unverifiable(error) | RequestSignature::Rejected(error),
            AnswerableStatuses::Any,
            SoapAuthentication::Signature,
        ) => return Err(error),
        (
            RequestSignature::Unverifiable(error),
            AnswerableStatuses::Any,
            SoapAuthentication::Channel,
        ) => Some(Refusal::Unverifiable(error)),
        (
            RequestSignature::Rejected(error),
            AnswerableStatuses::Any,
            SoapAuthentication::Channel,
        ) => Some(Refusal::Denied(error)),
    };
    let refuse = |refusal| refused(idp, in_response_to.as_ref(), authentication, refusal);
    if let Some(refusal) = signature_refusal {
        return refuse(refusal);
    }
    match request
        .required_attr("Version")
        .and_then(|version| RequestVersionMismatch::for_request(&version))
    {
        Ok(None) => {}
        Ok(Some(mismatch)) => return refuse(Refusal::VersionMismatch(mismatch)),
        Err(error) => return refuse(Refusal::Malformed(error)),
    }
    let id = match id {
        Ok(id) => id,
        Err(error) => return refuse(Refusal::Malformed(error)),
    };
    let issue_instant = match request.required_issue_instant() {
        Ok(issue_instant) => issue_instant,
        Err(error) => return refuse(Refusal::Malformed(error)),
    };
    let (identifier, change) = match identifier_and_change(&request) {
        Ok(content) => content,
        Err(error) => return refuse(Refusal::Malformed(error)),
    };
    if validation
        .check_manage_name_id_request_issue_instant(&issue_instant)
        .is_err()
    {
        return refuse(Refusal::RequestAgeOutsideWindow);
    }
    validation.check_and_store_message_replay(ReplayKey::ManageNameIdRequest(id.clone()))?;
    match plaintext_content(&body.xml, identifier, change, idp.setting) {
        Ok((name_id, change)) => Ok(NameIdManagementReceipt::Request(Box::new(Received::new(
            ManageNameIdRequest {
                id,
                issuer: sp_entity_id.clone(),
                name_id,
                change,
                soap_authentication: Some(authentication),
            },
            Binding::Soap,
            None,
            MessageAuthentication::Authenticated,
        )))),
        Err(undecryptable) => refuse(Refusal::Undecryptable(undecryptable)),
    }
}

pub(crate) fn respond(
    idp: &LocalIdentityProvider<'_>,
    service_provider: &SpDescriptor,
    request: &Received<ManageNameIdRequest>,
    status: &Status,
) -> Result<SoapResponse, SamlError> {
    let Some(authentication) = request.message().soap_authentication else {
        return Err(SamlError::UnsupportedBinding {
            binding: Binding::Soap,
        });
    };
    let sp_entity_id = service_provider.entity_id();
    let issuer = request.message().issuer();
    if issuer != sp_entity_id {
        return Err(SamlError::issuer_mismatch(
            sp_entity_id.as_str(),
            Some(issuer.as_str()),
        ));
    }
    response(idp, Some(request.message().id()), authentication, status)
}

fn refused(
    idp: &LocalIdentityProvider<'_>,
    request_id: Option<&MessageId>,
    authentication: SoapAuthentication,
    refusal: Refusal,
) -> Result<NameIdManagementReceipt, SamlError> {
    Ok(NameIdManagementReceipt::Refused(
        RefusedNameIdManagement::new(
            response(idp, request_id, authentication, &refusal.status())?,
            refusal,
        ),
    ))
}

fn response(
    idp: &LocalIdentityProvider<'_>,
    request_id: Option<&MessageId>,
    authentication: SoapAuthentication,
    status: &Status,
) -> Result<SoapResponse, SamlError> {
    let xml = render_response(
        &Prefixes::of(idp.setting)?,
        &ResponseXml {
            id: &generate_id(),
            issued_at: idp.issued_at,
            issuer: idp.entity_id,
            destination: None,
            in_response_to: request_id.map(MessageId::as_str),
            status,
        },
    )?;
    SoapResponse::try_new(&authentication.protect(idp.setting, xml)?)
}

pub(crate) enum Identifier {
    Plain(NameId),
    Encrypted,
}

pub(crate) enum Change {
    Plain(NameIdChange),
    Encrypted,
}

pub(crate) fn identifier_and_change(
    request: &SamlElement,
) -> Result<(Identifier, Change), SamlError> {
    let mut content = request.children.iter().peekable();
    for (element_namespace, local_name) in [
        (namespace::ASSERTION, "Issuer"),
        (namespace::DSIG, "Signature"),
        (namespace::PROTOCOL, "Extensions"),
    ] {
        content.next_if(|child| child.is(element_namespace, local_name));
    }
    let malformed = || {
        SamlError::ProtocolProfile(
            "ManageNameIDRequest requires one NameID or EncryptedID and one NewID, NewEncryptedID, or Terminate, after at most one Issuer, Signature, and Extensions in that order"
                .into(),
        )
    };
    let (Some(identifier), Some(change), None) = (content.next(), content.next(), content.next())
    else {
        return Err(malformed());
    };
    let identifier = if identifier.is(namespace::ASSERTION, "NameID") {
        Identifier::Plain(name_id(simple_content(identifier)?))
    } else if identifier.is(namespace::ASSERTION, "EncryptedID") {
        Identifier::Encrypted
    } else {
        return Err(malformed());
    };
    let change = if change.is(namespace::PROTOCOL, "NewID") {
        Change::Plain(NameIdChange::NewId(
            simple_content(change)?.text.to_string(),
        ))
    } else if change.is(namespace::PROTOCOL, "Terminate") {
        if !simple_content(change)?
            .text
            .chars()
            .all(is_xml_whitespace_char)
        {
            return Err(SamlError::ProtocolProfile(
                "ManageNameIDRequest Terminate must be empty".into(),
            ));
        }
        Change::Plain(NameIdChange::Terminate)
    } else if change.is(namespace::PROTOCOL, "NewEncryptedID") {
        Change::Encrypted
    } else {
        return Err(malformed());
    };
    Ok((identifier, change))
}

pub(crate) enum Undecryptable {
    Identifier(SamlError),
    IdentifierInPair(SamlError),
    NewIdentifier(SamlError),
    Unavailable(SamlError),
}

pub(crate) fn plaintext_content(
    xml: &str,
    identifier: Identifier,
    change: Change,
    setting: &EntitySetting,
) -> Result<(NameId, NameIdChange), Undecryptable> {
    let encrypted =
        matches!(identifier, Identifier::Encrypted) || matches!(change, Change::Encrypted);
    if encrypted && !setting.decryption_keys.is_empty() {
        decryption_available().map_err(Undecryptable::Unavailable)?;
    }
    let name_id = match identifier {
        Identifier::Plain(name_id) => Ok(name_id),
        Identifier::Encrypted => decrypt_name_id(xml, setting).map_err(|error| match change {
            Change::Encrypted => Undecryptable::IdentifierInPair(error),
            Change::Plain(_) => Undecryptable::Identifier(error),
        }),
    };
    let change = match change {
        Change::Plain(change) => Ok(change),
        Change::Encrypted => decrypt_new_id(xml, setting)
            .map(NameIdChange::NewId)
            .map_err(Undecryptable::NewIdentifier),
    };
    Ok((name_id?, change?))
}

fn simple_content(element: &SamlElement) -> Result<&SamlElement, SamlError> {
    if element.children.is_empty() {
        return Ok(element);
    }
    Err(SamlError::ProtocolProfile(format!(
        "ManageNameIDRequest {} must not contain elements",
        element.local_name
    )))
}

fn name_id(element: &SamlElement) -> NameId {
    let attr = |name| element.attr(name).map(str::to_string);
    NameId::received(
        element.text.to_string(),
        element
            .attr("Format")
            .map(|format| NameIdFormat::from_uri(&collapse_whitespace(format))),
        attr("NameQualifier"),
        attr("SPNameQualifier"),
        attr("SPProvidedID"),
    )
}

fn require_peer_issuer(element: &SamlElement, expected: &str) -> Result<(), SamlError> {
    let issuer = issuer(element)?.ok_or_else(|| SamlError::issuer_mismatch(expected, None))?;
    if issuer.value != expected {
        return Err(SamlError::issuer_mismatch(expected, Some(&issuer.value)));
    }
    Ok(())
}

fn local_services(metadata: &Metadata) -> Result<Vec<String>, SamlError> {
    let locations =
        metadata.manage_name_id_service_locations(Binding::Soap, EndpointDirection::Request);
    if locations.is_empty() {
        return Err(SamlError::MissingMetadata("ManageNameIDService".into()));
    }
    Ok(locations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_callback_participates_in_name_id_management_equality(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let unchecked = StartedNameIdManagement {
            request: SoapRequest::try_new(
                EndpointUrl::try_new("https://sp.example.com/manage")?,
                r#"<samlp:ManageNameIDRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            )?,
            request_id: "_request".into(),
            service_provider: "https://sp.example.com/metadata".into(),
            signing_certificates: Vec::new(),
            hmac_secret: None,
            signature_profile: XmlSignatureProfile::ExcludeWeakAlgorithms,
            xml_limits: XmlLimits::default(),
            schema_validator: None,
            authentication: SoapAuthentication::Channel,
        };
        let checked = StartedNameIdManagement {
            schema_validator: Some(|_| Ok(())),
            ..unchecked.clone()
        };
        assert_ne!(unchecked, checked);
        assert_ne!(checked, unchecked);
        assert_eq!(checked.clone(), checked);
        let other_request = StartedNameIdManagement {
            request_id: "_other_request".into(),
            ..checked.clone()
        };
        assert_ne!(checked, other_request);
        Ok(())
    }
}
