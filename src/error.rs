//! Error types for `saml-rs`.
//!
//! [`SamlError`] is non-exhaustive. Callers should include a fallback match arm
//! so they can handle variants added in later releases.

use crate::config::{EntityId, NameIdFormat};
use crate::constants::Binding;
use crate::model::{
    AuthnContextReference, RefusedAuthnRequest, RefusedLogoutRequest, RelayState, ReplayKey,
    Status, StatusMessage, SubordinateStatusCode,
};
use crate::soap::SoapFaultCode;
use std::fmt;

/// Why an authentication request could not be matched to a trusted SP.
pub use IdpResolutionReason as SpResolutionReason;

/// Why issuer lookup could not select a trusted descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdpResolutionReason {
    /// No eligible issuer was present.
    MissingIssuer,
    /// More than one issuer element was present where one was expected, or
    /// the plaintext assertions named different issuers.
    AmbiguousIssuer,
    /// An eligible issuer had child elements, a `Format` other than
    /// `entity`, a qualifier attribute, or a value that
    /// [`EntityId::try_new`](crate::EntityId::try_new) rejects.
    InvalidIssuer,
    /// The configured resolver returned no descriptor for the issuer.
    UnknownEntityId,
}

impl fmt::Display for IdpResolutionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingIssuer => f.write_str("missing issuer"),
            Self::AmbiguousIssuer => f.write_str("ambiguous issuer"),
            Self::InvalidIssuer => f.write_str("invalid issuer"),
            Self::UnknownEntityId => f.write_str("unknown issuer"),
        }
    }
}

/// Reason a required SAML signature verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureVerificationReason {
    /// An embedded XML signature failed verification for a reason other than
    /// a [`Self::ReferenceDigest`] mismatch, such as no trusted key verifying
    /// `SignatureValue` over `SignedInfo`. A trusted certificate that is not
    /// the signer's is the usual cause. It is also returned when no trusted
    /// key can check the signature: a key of another type than the
    /// `SignatureMethod`, or a malformed signature. It is also returned for a
    /// document in which two elements
    /// share an identifier that [`SamlError::PotentialWrappingAttack`] does
    /// not cover. A `SignatureMethod` or `DigestMethod` that the crypto
    /// provider does not implement returns
    /// [`SamlError::AlgorithmUnsupported`] instead.
    XmlSignature,
    /// The `Signature` that HTTP-Redirect or HTTP-POST-SimpleSign carries
    /// beside the message failed verification. As with [`Self::XmlSignature`],
    /// this includes a trusted key of another type than `SigAlg` and a
    /// signature value of the wrong form for the `SigAlg`. A `SigAlg` that the
    /// crypto provider does not implement returns
    /// [`SamlError::AlgorithmUnsupported`] instead.
    BindingSignature,
    /// A `DigestValue` of an embedded XML signature does not match the
    /// referenced content as received. The content changed after signing, or
    /// it canonicalizes differently in the received document, as a message
    /// signed alone with Canonical XML and then wrapped in SOAP does. The
    /// digest is checked before any key, so this reason says nothing about the
    /// trusted keys.
    ReferenceDigest,
}

impl fmt::Display for SignatureVerificationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XmlSignature => f.write_str("xml signature"),
            Self::BindingSignature => f.write_str("binding signature"),
            Self::ReferenceDigest => f.write_str("reference digest"),
        }
    }
}

/// Reason a signed XML reference could not be resolved safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReferenceResolutionReason {
    /// Reference URI points outside the same XML document.
    ExternalReference,
    /// Reference URI syntax is not supported by the SAML verifier.
    UnsupportedReferenceUri,
    /// Signature contained no references to validate.
    MissingSignatureReference,
    /// Same-document reference did not resolve to an XML node.
    UnresolvedReference,
}

impl fmt::Display for ReferenceResolutionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExternalReference => f.write_str("external reference"),
            Self::UnsupportedReferenceUri => f.write_str("unsupported reference URI"),
            Self::MissingSignatureReference => f.write_str("missing signature reference"),
            Self::UnresolvedReference => f.write_str("unresolved reference"),
        }
    }
}

/// Bearer subject confirmation validation failure reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectConfirmationReason {
    /// SubjectConfirmation `Method` was missing or was not bearer.
    InvalidMethod,
    /// SubjectConfirmationData omitted `NotOnOrAfter`.
    MissingNotOnOrAfter,
    /// SubjectConfirmationData `NotBefore` or `NotOnOrAfter` time bounds were
    /// not satisfied, the assertion's `IssueInstant` is 24 hours old with
    /// clock skew applied, or the deadline before clock skew is more than 48
    /// hours ahead.
    TimeWindowInvalid,
    /// SubjectConfirmationData `Recipient` did not match the ACS URL.
    RecipientMismatch,
    /// SubjectConfirmationData `InResponseTo` did not match the request ID.
    InResponseToMismatch,
    /// No bearer SubjectConfirmation satisfied the validation requirements.
    MissingBearerConfirmation,
}

impl fmt::Display for SubjectConfirmationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMethod => f.write_str("method"),
            Self::MissingNotOnOrAfter => f.write_str("missing NotOnOrAfter"),
            Self::TimeWindowInvalid => f.write_str("time window"),
            Self::RecipientMismatch => f.write_str("recipient"),
            Self::InResponseToMismatch => f.write_str("InResponseTo"),
            Self::MissingBearerConfirmation => f.write_str("missing bearer confirmation"),
        }
    }
}

/// Why the root element of imported metadata failed a `validUntil` requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RootValidUntilReason {
    /// The root element has no `validUntil`.
    Missing,
    /// The root `validUntil` lies further after the validation time than the
    /// maximum validity interval.
    BeyondMaxValidity,
}

impl fmt::Display for RootValidUntilReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::BeyondMaxValidity => f.write_str("beyond the maximum validity interval"),
        }
    }
}

/// Time-bound check that failed.
///
/// Variants cover SAML time-bound fields, such as [`Self::Conditions`] and
/// [`Self::MetadataValidUntil`]. They also cover derived expiration checks
/// computed by the library, such as [`Self::ReplayExpiration`] and
/// [`Self::IdpIssuanceExpiration`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimeWindowField {
    /// Expiration derived from the typed IdP issuance lifetime could not be
    /// represented for the current issue instant.
    IdpIssuanceExpiration,
    /// LogoutRequest `NotOnOrAfter`.
    LogoutRequestNotOnOrAfter,
    /// Assertion session `SessionNotOnOrAfter`.
    SessionNotOnOrAfter,
    /// Assertion `Conditions` NotBefore/NotOnOrAfter window.
    Conditions,
    /// Replay cache retention window could not be computed, has elapsed, or
    /// would keep an SSO record for more than 48 hours before clock skew.
    ReplayExpiration,
    /// AuthnRequest `IssueInstant` age window.
    AuthnRequestIssueInstant,
    /// ManageNameIDRequest `IssueInstant` age window.
    ManageNameIdRequestIssueInstant,
    /// Metadata `validUntil` is malformed or has been reached.
    MetadataValidUntil,
    /// LogoutRequest `IssueInstant` age window, or a replay deadline that,
    /// before clock skew, is more than 48 hours ahead.
    LogoutRequestIssueInstant,
}

impl fmt::Display for TimeWindowField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdpIssuanceExpiration => f.write_str("IdP issuance expiration"),
            Self::LogoutRequestNotOnOrAfter => f.write_str("LogoutRequest@NotOnOrAfter"),
            Self::SessionNotOnOrAfter => f.write_str("SessionNotOnOrAfter"),
            Self::Conditions => f.write_str("Conditions"),
            Self::ReplayExpiration => f.write_str("ReplayExpiration"),
            Self::AuthnRequestIssueInstant => f.write_str("AuthnRequest@IssueInstant"),
            Self::ManageNameIdRequestIssueInstant => {
                f.write_str("ManageNameIDRequest@IssueInstant")
            }
            Self::LogoutRequestIssueInstant => f.write_str("LogoutRequest@IssueInstant"),
            Self::MetadataValidUntil => f.write_str("metadata validUntil"),
        }
    }
}

/// Resource limit that stopped reading an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceLimit {
    /// XML input bytes, [`crate::XmlLimits::max_bytes`].
    XmlBytes,
    /// Nested element depth, [`crate::XmlLimits::max_depth`]. The maximum is
    /// that value or 65,535, whichever is lower. Signing, signature
    /// verification, decryption, and the encryption of identifiers and
    /// attributes also refuse nesting deeper than 128 levels.
    XmlDepth,
    /// Elements in one XML document, [`crate::XmlLimits::max_elements`].
    XmlElements,
    /// Attributes on one element,
    /// [`crate::XmlLimits::max_attributes_per_element`].
    XmlAttributesPerElement,
    /// Namespace declarations other than `xmlns:xml` on one element and its
    /// ancestors. The maximum is
    /// [`crate::XmlLimits::max_attributes_per_element`].
    XmlNamespaceBindings,
    /// Decoded bytes of one attribute value,
    /// [`crate::XmlLimits::max_attribute_value_bytes`].
    XmlAttributeValueBytes,
    /// Decoded direct text bytes of one element,
    /// [`crate::XmlLimits::max_element_text_bytes`].
    XmlElementTextBytes,
    /// Bytes decoded from a base64 binding parameter. HTTP-POST and
    /// SimpleSign messages are bounded by [`crate::XmlLimits::max_bytes`], and
    /// HTTP-Redirect messages by
    /// [`crate::XmlPolicy::redirect_inflate_max_bytes`].
    Base64DecodedBytes,
    /// Bytes inflated from an HTTP-Redirect message,
    /// [`crate::XmlPolicy::redirect_inflate_max_bytes`].
    InflatedBytes,
    /// Estimated decryption work units per message,
    /// [`crate::XmlEncryptionPolicy::max_decryption_work`].
    DecryptionWork,
    /// Bytes of a received `RelayState`,
    /// [`crate::MAX_RECEIVED_RELAY_STATE_BYTES`].
    RelayStateBytes,
    /// Bytes of the prefixes and namespace names declared on one element and
    /// its ancestors. The maximum is
    /// [`crate::XmlLimits::max_attribute_value_bytes`].
    XmlNamespaceNameBytesInScope,
    /// Decoded bytes of namespace names written with a reference, literal
    /// tab, line feed, or carriage return, or containing a quotation mark, counted as
    /// [`crate::XmlLimits::max_bytes`] describes. The maximum is that limit.
    XmlDecodedNamespaceNameBytes,
    /// Prefix and namespace name bytes that exclusive canonicalization can
    /// write again. The maximum is [`crate::XmlLimits::max_bytes`].
    XmlNamespaceRedeclarationBytes,
    /// XML signatures processed per message or metadata document. The maximum is 16.
    XmlSignatures,
    /// Elements in a signature's `SignedInfo`, including itself. The maximum is 64.
    SignedInfoElements,
    /// Combined canonicalization work per document element. The maximum is 32 units.
    CanonicalizationWorkPerElement,
    /// Certificates in one `ds:X509Data` of a metadata `KeyDescriptor`. The
    /// maximum is 8.
    X509DataCertificates,
    /// Certificates in distinct multi-certificate `ds:X509Data` groups across
    /// the selected roles. The maximum is 32 per import or aggregate lookup.
    /// Groups with identical certificate text in the same order count once.
    X509ChainCertificates,
    /// Direct assertions in one SSO `Response`, decrypted ones included. The
    /// maximum is 16.
    ResponseAssertions,
}

impl fmt::Display for ResourceLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XmlBytes => f.write_str("XML bytes"),
            Self::XmlDepth => f.write_str("XML depth"),
            Self::XmlElements => f.write_str("XML elements"),
            Self::XmlAttributesPerElement => f.write_str("XML attributes per element"),
            Self::XmlNamespaceBindings => f.write_str("XML namespace bindings in scope"),
            Self::XmlNamespaceNameBytesInScope => f.write_str("XML namespace name bytes in scope"),
            Self::XmlDecodedNamespaceNameBytes => f.write_str("XML decoded namespace name bytes"),
            Self::XmlNamespaceRedeclarationBytes => {
                f.write_str("XML namespace redeclaration bytes")
            }
            Self::XmlSignatures => f.write_str("XML signatures"),
            Self::SignedInfoElements => f.write_str("SignedInfo elements"),
            Self::CanonicalizationWorkPerElement => {
                f.write_str("canonicalization work per element")
            }
            Self::XmlAttributeValueBytes => f.write_str("XML attribute value bytes"),
            Self::XmlElementTextBytes => f.write_str("XML text bytes per element"),
            Self::Base64DecodedBytes => f.write_str("base64-decoded bytes"),
            Self::InflatedBytes => f.write_str("inflated bytes"),
            Self::DecryptionWork => f.write_str("decryption work units"),
            Self::RelayStateBytes => f.write_str("received RelayState bytes"),
            Self::ResponseAssertions => f.write_str("assertions per Response"),
            Self::X509DataCertificates => f.write_str("certificates per metadata X509Data"),
            Self::X509ChainCertificates => {
                f.write_str("certificates in distinct metadata chains per import")
            }
        }
    }
}

/// Errors produced by the SAML-RS library.
///
/// Variants are grouped by validation category:
///
/// - wire and XML decoding failures;
/// - SAML protocol validation failures;
/// - signature, signed-reference, and delegated crypto failures;
/// - metadata and trust selection failures;
/// - configuration and unsupported binding failures.
///
/// A variant that wraps a lower-level failure returns it from
/// [`std::error::Error::source`]. Its type is not part of the API, except
/// for [`Self::SoapEnvelope`].
///
/// This enum is `#[non_exhaustive]`; downstream callers should include a
/// fallback arm when matching. Each variant with named fields is
/// `#[non_exhaustive]` too, so a pattern on it ends with `..` and a field can
/// be added later. [`Self::ReplayDetected`], [`Self::ReplayCacheUnavailable`],
/// and [`Self::ArtifactStoreUnavailable`] stay constructible, because a
/// [`crate::ReplayCache`], [`crate::ArtifactStore`], or [`crate::RequestArtifactStore`]
/// implementation returns them.
///
/// `Display` and `Debug` can include values read from the received message,
/// such as an issuer, a `Destination` URL, or a message ID. `Debug` can also
/// include a `RelayState`. For a log field or a metric label that holds none
/// of them, match the variants the application handles and give the rest one
/// fallback label, as `metric_label` does below. Reason enums such as
/// [`SignatureVerificationReason`] hold no value from the message.
///
/// # Examples
///
/// ```
/// use saml_rs::{SamlError, TopLevelStatusCode};
///
/// fn http_status(error: &SamlError) -> u16 {
///     match error {
///         SamlError::LimitExceeded { .. } => 413,
///         SamlError::ReplayCacheUnavailable { .. } => 503,
///         SamlError::StatusNotSuccess { status, .. }
///             if status.top_level() == TopLevelStatusCode::Responder =>
///         {
///             502
///         }
///         _ => 400,
///     }
/// }
///
/// fn metric_label(error: &SamlError) -> &'static str {
///     match error {
///         SamlError::SignatureVerification { .. } => "signature",
///         SamlError::IssuerMismatch { .. } => "issuer",
///         SamlError::TimeWindowInvalid { .. } => "time_window",
///         SamlError::ReplayDetected { .. } => "replay",
///         SamlError::StatusNotSuccess { .. } => "status",
///         _ => "other",
///     }
/// }
/// # let _ = (http_status, metric_label);
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SamlError {
    /// The configured IdP differs from the one selected in a sign-in link.
    #[error("the selected identity provider does not match the configured identity provider")]
    RequestInitiationIdpMismatch,
    /// Raw DEFLATE data could not be compressed or inflated.
    #[error("deflate error")]
    #[non_exhaustive]
    Deflate {
        /// Compression library error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Base64 decoding failed.
    #[error("base64 decode error")]
    #[non_exhaustive]
    Base64 {
        /// Decoder error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Input exceeded a resource limit.
    #[error("{limit} limit exceeded (maximum {maximum})")]
    #[non_exhaustive]
    LimitExceeded {
        /// Limit that stopped reading.
        limit: ResourceLimit,
        /// Largest value the limit accepts.
        maximum: usize,
    },
    /// Malformed or unexpected XML.
    #[error("xml error: {message}")]
    #[non_exhaustive]
    Xml {
        /// What could not be read.
        message: String,
        /// Parser error, when one caused this.
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// Input failed validation.
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A required attribute is absent in the selected name format.
    #[error("missing attribute `{name}` with NameFormat `{}`", name_format.as_uri())]
    #[non_exhaustive]
    MissingAttribute {
        /// Requested SAML name.
        name: String,
        /// Requested name format.
        name_format: crate::AttributeNameFormat,
    },
    /// A value lacks the `value@scope` form or its issuer cannot assert its scope.
    #[error("attribute `{name}` failed the scope check")]
    #[non_exhaustive]
    AttributeScopeViolation {
        /// Name of the first attribute with a violation.
        name: String,
    },
    /// XML violates SAML protocol requirements such as QName, version, required
    /// attributes, or their lexical forms.
    #[error("SAML protocol profile violation: {0}")]
    ProtocolProfile(String),
    /// A binding parameter or form field occurs more than once.
    #[error("binding parameter occurs more than once: {name}")]
    #[non_exhaustive]
    DuplicateBindingParameter {
        /// Binding parameter name.
        name: &'static str,
    },
    /// Required binding parameter is absent.
    #[error("required binding parameter missing: {name}")]
    #[non_exhaustive]
    MissingBindingParameter {
        /// Binding parameter name.
        name: &'static str,
    },

    /// An operation or input is unsupported, including operations that
    /// require a Cargo feature disabled in this build.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The called operation does not handle this binding.
    #[error("unsupported binding: {binding:?}")]
    #[non_exhaustive]
    UnsupportedBinding {
        /// Binding that reached the operation.
        binding: Binding,
    },
    /// The delivery action differs from the action this [`crate::Outbound`]
    /// accessor reads. Match on [`crate::Outbound::delivery`] to send the message.
    #[error("outbound delivery {actual:?} does not match this accessor")]
    #[non_exhaustive]
    OutboundDeliveryMismatch {
        /// Binding that represents the delivery action. An artifact delivered
        /// in a form reports [`Binding::Post`].
        actual: Binding,
    },

    /// Issuer in the message does not match the expected peer entity ID.
    #[error("issuer mismatch: expected {expected}, got {actual:?}")]
    #[non_exhaustive]
    IssuerMismatch {
        /// Expected peer entity ID.
        expected: String,
        /// Actual issuer value extracted from the message. `None` when the
        /// message has no `Issuer` value, or when the mismatch was found
        /// without one, as with an artifact `SourceID`. A repeated `Issuer`
        /// never gives `None`: the checks that reject it return another
        /// variant, such as [`SamlError::ProtocolProfile`].
        actual: Option<String>,
    },
    /// An unsolicited HTTP-POST response could not be matched to a trusted IdP.
    #[error("could not resolve the identity provider: {reason}")]
    #[non_exhaustive]
    IdpResolution {
        /// What prevented lookup of the identity provider.
        reason: IdpResolutionReason,
    },
    /// An authentication request could not be matched to a trusted SP.
    #[error("could not resolve the service provider: {reason}")]
    #[non_exhaustive]
    SpResolution {
        /// What prevented lookup of the service provider.
        reason: SpResolutionReason,
    },
    /// A message `Destination` does not match the expected recipient URL or is
    /// missing where required, or an outbound response would go to an
    /// unpublished assertion consumer.
    #[error("destination mismatch: expected {expected}, got {actual:?}")]
    #[non_exhaustive]
    DestinationMismatch {
        /// Expected recipient URL.
        expected: String,
        /// The URL compared with `expected`, when one is available: the
        /// message's `Destination`, or the published default assertion
        /// consumer for an outbound response.
        actual: Option<String>,
    },
    /// The receiving URL given to
    /// [`crate::SamlValidationContext::with_recipient_endpoint`] or
    /// [`crate::IdentityProvider::answer_artifact_resolve`] is not published
    /// in local metadata for the message's binding and direction.
    #[error("receiving endpoint is not published for this binding and message direction")]
    RecipientEndpointNotPublished,
    /// Local metadata publishes several endpoints for the message's binding
    /// and direction, and none was selected with
    /// [`crate::SamlValidationContext::with_recipient_endpoint`].
    #[error("several receiving endpoints are published; select one with with_recipient_endpoint")]
    RecipientEndpointAmbiguous,
    /// `InResponseTo` does not match the expected request ID.
    #[error("inResponseTo mismatch: expected {expected:?}, got {actual:?}")]
    #[non_exhaustive]
    InResponseToMismatch {
        /// Expected request ID. `None` means no request correlation was expected.
        expected: Option<String>,
        /// Actual `InResponseTo` value extracted from the message, when available.
        actual: Option<String>,
    },
    /// RelayState does not match the pending message correlation state.
    #[error("relay state mismatch")]
    #[non_exhaustive]
    RelayStateMismatch {
        /// Expected RelayState. `None` means no `RelayState` parameter.
        expected: Option<RelayState>,
        /// Received RelayState. `None` means no `RelayState` parameter.
        actual: Option<RelayState>,
    },
    /// The form of `binding` cannot send this RelayState unchanged.
    ///
    /// The value has a character outside the XML `Char` production, such as
    /// U+0000, or a CR or LF outside a CRLF pair, which HTML form submission
    /// sends as CRLF. The party that creates the value can encode it before
    /// building the [`RelayState`]. A responder must return a received value
    /// exactly, so it can only choose another delivery that the exchange
    /// permits, such as an HTTP-Redirect `LogoutResponse` or an artifact URL.
    #[error("RelayState cannot be sent unchanged in a {binding:?} form")]
    #[non_exhaustive]
    RelayStateNotRepresentable {
        /// Binding whose form would carry the value: HTTP-POST,
        /// HTTP-POST-SimpleSign, or HTTP-Artifact.
        binding: Binding,
    },
    /// HTTP-Redirect does not send this message, because its content holds
    /// an XML signature other than the message's own, such as an
    /// `AuthnRequest` extension element with a `ds:Signature`.
    ///
    /// Send the message over HTTP-POST, for example with
    /// [`crate::StartSso::post`], which carries the content unchanged.
    #[error("HTTP-Redirect does not send a message whose content holds an XML signature")]
    SignedContentOnRedirect,
    /// `<Audience>` does not include the expected Service Provider entity ID.
    #[error("audience restriction not satisfied: expected {expected}")]
    #[non_exhaustive]
    AudienceMismatch {
        /// Expected SP entity ID.
        expected: String,
    },
    /// The selected assertion's `<Conditions>` holds content this service
    /// provider cannot evaluate: a condition element it does not know, or an
    /// attribute that `<Conditions>` or a known condition does not declare.
    /// Namespace declarations and attributes in the XML Schema instance
    /// namespace, such as `xsi:type`, are not counted.
    #[error("assertion condition is not understood: {element}")]
    #[non_exhaustive]
    UnrecognizedCondition {
        /// Local name of the unknown condition element, or of the element
        /// that carries the attribute.
        element: String,
        /// The attribute name as written, prefix included, when an attribute
        /// is what this service provider cannot evaluate.
        attribute: Option<String>,
    },
    /// None of the consumed assertion's authentication statements matched the
    /// exact authentication context required by the pending request.
    #[error("authentication context mismatch")]
    #[non_exhaustive]
    AuthnContextMismatch {
        /// Exact authentication context references required by the pending
        /// request, in request order.
        expected: Vec<AuthnContextReference>,
        /// Authentication context class and declaration references reported by
        /// the consumed assertion's authentication statements, in statement
        /// order with each statement's class reference before its declaration
        /// reference.
        actual: Vec<AuthnContextReference>,
    },
    /// The assertion identifier differs from the standard format in the request's `NameIDPolicy`.
    #[error(
        "NameIDPolicy format mismatch: requested {}, issued {}",
        requested.as_uri(),
        issued.as_ref().map_or("no Format", NameIdFormat::as_uri)
    )]
    #[non_exhaustive]
    NameIdPolicyFormatMismatch {
        /// Standard identifier format the requester requires.
        requested: NameIdFormat,
        /// Format of the identifier that would be issued, or `None` if omitted.
        issued: Option<NameIdFormat>,
    },
    /// The identity provider cannot encrypt the identifier required by the request.
    #[error("cannot encrypt the subject identifier as required by NameIDPolicy")]
    NameIdPolicyRequiresEncryptedId,
    /// A `<Response>` with status `Success` carries no assertion to read: none
    /// at all, or only `<EncryptedAssertion>` elements that were not
    /// decrypted.
    #[error("response carries no assertion")]
    AssertionMissing,
    /// An `ArtifactResponse` did not contain the dereferenced protocol message.
    #[error("artifact response did not contain the protocol message")]
    ArtifactNotReturned,
    /// The SOAP channel lacks the protection this exchange requires.
    ///
    /// A SOAP responder that receives this refuses the exchange, for example
    /// with HTTP 403.
    #[error("SOAP channel protection is not sufficient for this exchange")]
    SoapChannelProtection,
    /// A received SOAP 1.1 envelope could not be processed before its SAML
    /// message was read.
    ///
    /// A SOAP responder answers with HTTP 500 and
    /// [`SoapFault::new`](crate::SoapFault::new) with `fault`. A requester
    /// that reads a reply gets the same variant and has no fault to send.
    #[error("SOAP envelope processing failed with a {fault} fault")]
    #[non_exhaustive]
    SoapEnvelope {
        /// SOAP fault code that answers the failure.
        fault: SoapFaultCode,
        /// The [`SamlError`] that stopped the envelope reader, such as
        /// [`Self::LimitExceeded`]. Read it with `downcast_ref::<SamlError>()`.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Response status has no top-level `StatusCode` value.
    #[error("response status code is missing")]
    StatusMissing,
    /// Response carried a top-level status other than `Success`.
    ///
    /// A top-level code outside the four SAML values is
    /// [`Self::ProtocolProfile`]. A subordinate code holds the peer's URI.
    #[error(
        "status not success: top={}, second={:?}",
        status.top_level().as_uri(),
        status.subordinate().map(SubordinateStatusCode::as_uri)
    )]
    #[non_exhaustive]
    StatusNotSuccess {
        /// Top-level and subordinate status codes.
        status: Status,
        /// Operator diagnostic from a verified login or logout response, when available.
        status_message: Option<StatusMessage>,
    },
    /// The authenticated LogoutRequest is refused with a `LogoutResponse` to
    /// send, as [`RefusedLogoutRequest::reason`] describes.
    #[error("logout request is refused with a LogoutResponse to send")]
    #[non_exhaustive]
    LogoutRequestRefused {
        /// Data for the refusal response.
        refusal: Box<RefusedLogoutRequest>,
    },
    /// A SAML message, assertion, session, or replay time bound is not satisfied.
    #[error("SAML time window is invalid for {field}")]
    #[non_exhaustive]
    TimeWindowInvalid {
        /// SAML field or validation scope whose time window failed.
        field: TimeWindowField,
    },
    /// The root element of imported metadata does not meet the required
    /// `validUntil` bound.
    #[error("metadata root validUntil is {reason}")]
    #[non_exhaustive]
    MetadataRootValidUntilRefused {
        /// Which part of the requirement failed.
        reason: RootValidUntilReason,
    },
    /// Bearer subject confirmation requirements are not satisfied.
    #[error("subject confirmation is not satisfied: {reason}")]
    #[non_exhaustive]
    SubjectConfirmationInvalid {
        /// Stable validation reason for callers and logs.
        reason: SubjectConfirmationReason,
    },
    /// A later assertion matches an outstanding logout that is still before
    /// `NotOnOrAfter`.
    #[error("assertion matches an outstanding logout")]
    AssertionMatchesOutstandingLogout,
    /// A message ID, assertion ID, or artifact was already accepted.
    #[error("replayed SAML message, assertion, or artifact: {}", key.cache_key())]
    ReplayDetected {
        /// Key that was already accepted.
        key: ReplayKey,
    },
    /// An HTTP-POST SSO response, or an HTTP-POST-SimpleSign one without a
    /// `Signature` field, requires a caller-owned replay cache.
    #[error("HTTP-POST SSO requires a replay cache")]
    ReplayCacheRequired,
    /// The replay cache could not check or store a key, so the message was
    /// not accepted.
    #[error("replay cache could not check or store the key")]
    ReplayCacheUnavailable {
        /// Cache error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The artifact store could not store, look up, or consume an artifact.
    #[error("artifact store could not complete the operation")]
    ArtifactStoreUnavailable {
        /// Store error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Required signature is absent.
    #[error("signature missing where required")]
    SignatureMissing,
    /// The identity provider will not fulfil an authentication request it can
    /// answer. [`RefusedAuthnRequest::reason`] says why.
    #[error("authentication request refused: {}", .refusal.reason())]
    #[non_exhaustive]
    AuthnRequestRefused {
        /// Data for a correlated SAML error response.
        refusal: Box<RefusedAuthnRequest>,
    },
    /// A refused ECP request that the IdP can answer with a SAML error.
    #[error("PAOS authentication request refused: {}", .refusal.reason())]
    #[non_exhaustive]
    PaosRequestRefused {
        /// Correlation data for the error response.
        refusal: Box<crate::RefusedPaosRequest>,
    },
    /// Signature verification failed for a semantic SAML validation reason.
    #[error("signature verification failed: {reason}")]
    #[non_exhaustive]
    SignatureVerification {
        /// Stable verification reason for callers and logs.
        reason: SignatureVerificationReason,
    },
    /// Signed reference could not be resolved safely.
    #[error("signed reference could not be resolved: {reason}")]
    #[non_exhaustive]
    ReferenceResolution {
        /// Stable reference-resolution reason for callers and logs.
        reason: ReferenceResolutionReason,
    },
    /// A signature does not have the shape of a SAML signature, or its
    /// verified reference does not cover the consumed payload.
    ///
    /// The shape is one `Reference` to the element that holds the signature,
    /// the enveloped-signature transform with at most one canonicalization
    /// transform after it, no `ds:Object`, no repeated child that the
    /// XML-DSig schema allows once, and no comment in a `SignedInfo`
    /// canonicalized with comments.
    #[error("signature reference does not have the accepted shape or does not cover the consumed payload")]
    SignedReferenceMismatch,
    /// Assertion-signature policy requires direct coverage of the consumed assertion.
    #[error("consumed assertion is not directly covered by a trusted XML signature")]
    AssertionSignatureRequired,
    /// The selected `XmlEncryptionPolicy` requires this assertion element in
    /// encrypted form, and the message carries it in plaintext.
    #[error("{element} must be encrypted")]
    #[non_exhaustive]
    EncryptionRequired {
        /// Local name of the plaintext element: `Assertion`, `NameID`, or
        /// `Attribute`.
        element: &'static str,
    },

    /// A signature selected an algorithm outside the configured
    /// [`crate::XmlSignatureProfile`], or a received signature that did not
    /// verify uses a `SignatureMethod`, `DigestMethod`, or `SigAlg` that the
    /// crypto provider does not implement.
    ///
    /// A reference transform is checked on every signature in the message
    /// before any signature is verified. The signature, digest, and
    /// canonicalization methods are checked on a signature that
    /// authenticates the message.
    #[error("signature algorithm is not allowed")]
    AlgorithmUnsupported,

    /// No trusted certificate could be selected for verification.
    #[error("no trusted certificate could be selected for verification")]
    NoTrustedCertificate,

    /// Caller supplied an empty request ID for response correlation.
    ///
    /// Prefer [`Self::InResponseToMismatch`] when a message value fails request
    /// correlation.
    #[error("request ID for response correlation is empty")]
    InvalidInResponseTo,
    /// A signature-wrapping (XSW) attempt was detected, such as two elements
    /// that share a SAML `ID` or `AssertionID` value.
    #[error("signature wrapping attempt detected")]
    PotentialWrappingAttack,
    /// Required metadata (endpoint/certificate) was missing.
    #[error("missing metadata: {0}")]
    MissingMetadata(String),
    /// The aggregate has no member with the requested entity ID.
    #[error("metadata aggregate has no EntityDescriptor for `{}`", .entity_id.as_str())]
    #[non_exhaustive]
    MetadataEntityNotFound {
        /// The requested entity ID.
        entity_id: EntityId,
    },
    /// The aggregate has several members with the requested entity ID.
    #[error("metadata aggregate has more than one EntityDescriptor for `{}`", .entity_id.as_str())]
    #[non_exhaustive]
    DuplicateMetadataEntity {
        /// The requested entity ID.
        entity_id: EntityId,
    },
    /// A required cryptographic key was missing.
    #[error("missing key: {0}")]
    MissingKey(String),
    /// A delegated cryptographic operation failed, or a configured key or
    /// certificate cannot be used.
    #[error("crypto error: {message}")]
    #[non_exhaustive]
    Crypto {
        /// What failed.
        message: String,
        /// Backend error, when one caused this.
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
}

impl SamlError {
    /// Borrow the response status, including any subordinate code.
    ///
    /// Only [`Self::StatusNotSuccess`] carries a response status. All other
    /// errors return `None`, even if a cause has a status.
    pub fn status(&self) -> Option<&Status> {
        if let Self::StatusNotSuccess { status, .. } = self {
            Some(status)
        } else {
            None
        }
    }

    /// Wrap a [`crate::ReplayCache`] failure as [`Self::ReplayCacheUnavailable`].
    ///
    /// Pass the original error to preserve its [source chain](std::error::Error::source).
    /// For a duplicate key, return [`Self::ReplayDetected`] instead.
    pub fn replay_cache_unavailable(
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::ReplayCacheUnavailable {
            source: source.into(),
        }
    }

    /// Wrap an artifact store failure as [`Self::ArtifactStoreUnavailable`].
    ///
    /// Pass the original error to preserve its [source chain](std::error::Error::source).
    pub fn artifact_store_unavailable(
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self::ArtifactStoreUnavailable {
            source: source.into(),
        }
    }

    /// Report that a replay key expired before the cache could record it.
    ///
    /// Return this from [`ReplayCache::check_and_store_live`](crate::ReplayCache::check_and_store_live)
    /// when the store's clock has reached the deadline.
    pub fn replay_expired() -> Self {
        Self::TimeWindowInvalid {
            field: TimeWindowField::ReplayExpiration,
        }
    }

    pub(crate) fn with_status_message(mut self, message: Option<StatusMessage>) -> Self {
        if let Self::StatusNotSuccess { status_message, .. } = &mut self {
            *status_message = message;
        }
        self
    }

    pub(crate) fn soap_envelope(fault: SoapFaultCode, source: SamlError) -> Self {
        Self::SoapEnvelope {
            fault,
            source: Box::new(source),
        }
    }

    pub(crate) fn xml(message: impl Into<String>) -> Self {
        Self::Xml {
            message: message.into(),
            source: None,
        }
    }

    #[cfg(crypto)]
    pub(crate) fn crypto(message: impl Into<String>) -> Self {
        Self::Crypto {
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn issuer_mismatch(expected: &str, actual: Option<&str>) -> Self {
        Self::IssuerMismatch {
            expected: expected.to_string(),
            actual: actual.map(str::to_string),
        }
    }

    pub(crate) fn destination_mismatch(expected: &str, actual: Option<&str>) -> Self {
        Self::DestinationMismatch {
            expected: expected.to_string(),
            actual: actual.map(str::to_string),
        }
    }

    pub(crate) fn in_response_to_mismatch(expected: Option<&str>, actual: Option<&str>) -> Self {
        Self::InResponseToMismatch {
            expected: expected.map(str::to_string),
            actual: actual.map(str::to_string),
        }
    }
}

pub(crate) fn xml_err(source: impl std::error::Error + Send + Sync + 'static) -> SamlError {
    SamlError::Xml {
        message: "document is not well-formed".into(),
        source: Some(Box::new(source)),
    }
}

#[cfg(crypto)]
pub(crate) fn crypto_err(source: impl std::error::Error + Send + Sync + 'static) -> SamlError {
    SamlError::Crypto {
        message: "backend operation failed".into(),
        source: Some(Box::new(source)),
    }
}
