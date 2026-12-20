use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, NamespaceResolver, ResolveResult};
use quick_xml::reader::Reader;

use crate::config::{HmacSecret, XmlSignatureProfile};
use crate::constants::namespace;
#[cfg(crypto)]
pub(crate) use crate::crypto::verify::verify_soap_body_signature;
use crate::error::{xml_err, SamlError};
use crate::http_header::{HttpHeader, CACHE_CONTROL, PRAGMA};
use crate::model::EndpointUrl;
use crate::xml::dom::{self, push_normalized_namespaces, reader_err, Node};
use crate::xml::fragment::standalone_element;
use crate::xml::protocol_element::{parse_saml_with_limits, SamlElement};
use crate::xml::write::XmlWriter;
use crate::xml::{xs_boolean, XmlLimits};

mod authentication;
mod fault;
mod query;
pub(crate) use authentication::SoapAuthentication;
pub(crate) use fault::read_fault_code;
pub use fault::ReceivedSoapFaultCode;

pub(crate) const SOAP_NAMESPACE: &str = "http://schemas.xmlsoap.org/soap/envelope/";
pub(crate) const SOAP_ACTOR_NEXT: &str = "http://schemas.xmlsoap.org/soap/actor/next";
const CONTENT_TYPE: HttpHeader = HttpHeader::new("Content-Type", "text/xml; charset=utf-8");
pub(crate) const RESPONSE_CACHE_CONTROL: HttpHeader = HttpHeader::new(
    "Cache-Control",
    "no-cache, no-store, must-revalidate, private",
);
const REQUEST_HEADERS: &[HttpHeader] = &[
    CONTENT_TYPE,
    HttpHeader::new(
        "SOAPAction",
        "http://www.oasis-open.org/committees/security",
    ),
    CACHE_CONTROL,
    PRAGMA,
];
pub(crate) const RESPONSE_HEADERS: &[HttpHeader] = &[CONTENT_TYPE, RESPONSE_CACHE_CONTROL, PRAGMA];

/// The caller's attestation of mutual authentication for a SOAP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the caller attests mutual authentication or does not"
)]
pub enum PartyAuthentication {
    /// The caller attests that each party authenticated the other.
    Mutual,
    /// The caller did not attest mutual authentication.
    Unattested,
}

/// The caller's attestation of integrity protection for a SOAP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the caller attests integrity protection or does not"
)]
pub enum MessageIntegrity {
    /// The caller attests that the exchange is protected against modification.
    Protected,
    /// The caller did not attest integrity protection.
    Unattested,
}

/// The caller's attestation of confidentiality for a SOAP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the caller attests confidentiality or does not"
)]
pub enum MessageConfidentiality {
    /// The caller attests that the exchange is confidential.
    Protected,
    /// The caller did not attest confidentiality.
    Unattested,
}

/// Channel protection attestations for one SOAP exchange.
///
/// The deployment handles TLS and HTTP authentication. Pass the properties
/// the deployment established for this exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoapChannel {
    authentication: PartyAuthentication,
    integrity: MessageIntegrity,
    confidentiality: MessageConfidentiality,
}

impl SoapChannel {
    /// Record the caller's attestations for the exchange.
    pub fn new(
        authentication: PartyAuthentication,
        integrity: MessageIntegrity,
        confidentiality: MessageConfidentiality,
    ) -> Self {
        Self {
            authentication,
            integrity,
            confidentiality,
        }
    }

    /// Set all three channel protection attestations to `Unattested`.
    pub fn unattested() -> Self {
        Self::new(
            PartyAuthentication::Unattested,
            MessageIntegrity::Unattested,
            MessageConfidentiality::Unattested,
        )
    }

    /// Mutual authentication, integrity protection, and confidentiality.
    pub fn mutually_authenticated_confidential() -> Self {
        Self::new(
            PartyAuthentication::Mutual,
            MessageIntegrity::Protected,
            MessageConfidentiality::Protected,
        )
    }

    /// The mutual authentication attestation.
    pub fn authentication(self) -> PartyAuthentication {
        self.authentication
    }

    /// The integrity protection attestation.
    pub fn integrity(self) -> MessageIntegrity {
        self.integrity
    }

    /// The confidentiality attestation.
    pub fn confidentiality(self) -> MessageConfidentiality {
        self.confidentiality
    }

    pub(crate) fn authenticates_peer(self) -> bool {
        self.authentication == PartyAuthentication::Mutual
            && self.integrity == MessageIntegrity::Protected
    }
}

/// Outbound SOAP 1.1 request carrying one XML element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapRequest {
    endpoint: EndpointUrl,
    envelope: String,
}

impl SoapRequest {
    /// Wrap the XML document element in a SOAP 1.1 request to `endpoint`.
    ///
    /// The payload can use any element name and namespace. Use a typed SAML
    /// operation such as [`crate::ServiceProvider::start_slo`] to construct a
    /// request for its protocol flow.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] when `protocol_xml` cannot be parsed as a document
    /// with one root element under the default [`XmlLimits`]. A processing
    /// instruction inside the element returns [`SamlError::Xml`]. The
    /// constructor accepts and omits a leading XML declaration.
    pub fn try_new(endpoint: EndpointUrl, protocol_xml: &str) -> Result<Self, SamlError> {
        Ok(Self {
            endpoint,
            envelope: envelope(outbound_element(protocol_xml)?),
        })
    }

    /// URL the deployment POSTs this envelope to.
    pub fn endpoint(&self) -> &EndpointUrl {
        &self.endpoint
    }

    /// SOAP 1.1 envelope.
    pub fn envelope(&self) -> &str {
        &self.envelope
    }

    /// HTTP headers to send with the POST: `Content-Type`, `SOAPAction`,
    /// `Cache-Control`, and `Pragma`.
    pub fn headers(&self) -> &[HttpHeader] {
        REQUEST_HEADERS
    }
}

/// SOAP 1.1 response carrying one XML element.
///
/// The deployment returns [`Self::envelope`] as the HTTP 200 body of the SOAP
/// request it answers, with [`Self::headers`]. That includes a SAML response
/// whose status reports an error. Answer a SOAP processing failure with a
/// [`SoapFault`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapResponse {
    envelope: String,
}

impl SoapResponse {
    /// Wrap the XML document element in a SOAP 1.1 response.
    ///
    /// The payload can use any element name and namespace. Use a typed SAML
    /// operation such as [`crate::IdentityProvider::respond_slo`] to construct a
    /// response for its protocol flow. Use [`SoapFault::new`] for a SOAP
    /// fault.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError`] for the XML input errors described by
    /// [`SoapRequest::try_new`].
    pub fn try_new(protocol_xml: &str) -> Result<Self, SamlError> {
        Ok(Self {
            envelope: envelope(outbound_element(protocol_xml)?),
        })
    }

    /// SOAP 1.1 envelope.
    pub fn envelope(&self) -> &str {
        &self.envelope
    }

    /// HTTP headers to send with the envelope: `Content-Type`,
    /// `Cache-Control`, and `Pragma`.
    pub fn headers(&self) -> &[HttpHeader] {
        RESPONSE_HEADERS
    }
}

/// SOAP 1.1 `faultcode` value, as defined by SOAP 1.1 §4.4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the crate writes only the four base faultcode values that SOAP 1.1 defines"
)]
pub enum SoapFaultCode {
    /// The envelope element is not in the SOAP 1.1 envelope namespace.
    VersionMismatch,
    /// The receiver did not process a header entry addressed to it with
    /// `mustUnderstand` set.
    MustUnderstand,
    /// The message is malformed or lacks information. Resending it unchanged
    /// fails again.
    Client,
    /// The receiver could not process a message for a reason that is not the
    /// message's content. A later attempt can succeed.
    Server,
}

impl SoapFaultCode {
    fn local_name(self) -> &'static str {
        match self {
            Self::VersionMismatch => "VersionMismatch",
            Self::MustUnderstand => "MustUnderstand",
            Self::Client => "Client",
            Self::Server => "Server",
        }
    }

    fn fault_string(self) -> &'static str {
        match self {
            Self::VersionMismatch => "SOAP envelope version is not supported",
            Self::MustUnderstand => "SOAP header entry was not understood",
            Self::Client => "SOAP message could not be processed",
            Self::Server => "SOAP server could not process the message",
        }
    }
}

impl std::fmt::Display for SoapFaultCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.local_name())
    }
}

/// SOAP 1.1 response carrying a `Fault`.
///
/// A SOAP responder answers each request in one of three ways:
///
/// - It returns a [`SoapResponse`] with HTTP 200 for every SAML response,
///   including one whose status reports an error.
/// - It refuses the exchange, for example with HTTP 403, after
///   [`SamlError::SoapChannelProtection`].
/// - It returns this fault's [`Self::envelope`] with HTTP 500 and
///   [`Self::headers`] when processing fails before a SAML response exists.
///   Use the `fault` code of a [`SamlError::SoapEnvelope`]. For another error,
///   use [`SoapFaultCode::Client`] only when you know the request must
///   change, such as a missing required signature, and
///   [`SoapFaultCode::Server`] otherwise.
///
/// # Examples
///
/// ```
/// use saml_rs::{SoapFault, SoapFaultCode};
///
/// let fault = SoapFault::new(SoapFaultCode::VersionMismatch);
/// assert!(fault
///     .envelope()
///     .contains("<faultcode>soap:VersionMismatch</faultcode>"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapFault {
    envelope: String,
}

impl SoapFault {
    /// Write a SOAP 1.1 fault with `code` and a fixed `faultstring`.
    ///
    /// A `Client` or `Server` fault also carries an empty `detail`, which
    /// says that the `Body` was not processed. A `VersionMismatch` or
    /// `MustUnderstand` fault carries none.
    pub fn new(code: SoapFaultCode) -> Self {
        let faultcode = format!("soap:{}", code.local_name());
        let mut writer = XmlWriter::new();
        writer.start("soap:Envelope", &[("xmlns:soap", SOAP_NAMESPACE)]);
        writer.start("soap:Body", &[]);
        writer.start("soap:Fault", &[]);
        writer.text_element("faultcode", &[], &faultcode);
        writer.text_element("faultstring", &[], code.fault_string());
        match code {
            SoapFaultCode::Client | SoapFaultCode::Server => writer.text_element("detail", &[], ""),
            SoapFaultCode::VersionMismatch | SoapFaultCode::MustUnderstand => {}
        }
        writer.end("soap:Fault");
        writer.end("soap:Body");
        writer.end("soap:Envelope");
        Self {
            envelope: writer.finish(),
        }
    }

    /// SOAP 1.1 envelope.
    pub fn envelope(&self) -> &str {
        &self.envelope
    }

    /// HTTP headers to send with the envelope: `Content-Type`,
    /// `Cache-Control`, and `Pragma`.
    pub fn headers(&self) -> &[HttpHeader] {
        RESPONSE_HEADERS
    }
}

/// One XML element read from a SOAP 1.1 body.
///
/// The element exposes its local name, namespace URI, and standalone XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapBodyElement {
    local_name: String,
    namespace: String,
    xml: String,
}

impl SoapBodyElement {
    /// Read the single element in a SOAP 1.1 body.
    ///
    /// The payload can use any element name and namespace. Use a typed receive
    /// operation such as [`crate::ServiceProvider::receive_slo`] to validate
    /// the SAML message for its protocol flow.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::SoapEnvelope`] with
    /// [`SoapFaultCode::VersionMismatch`] when the `Envelope` is not in the
    /// SOAP 1.1 namespace, and with [`SoapFaultCode::MustUnderstand`] for a
    /// header entry addressed to this receiver whose `mustUnderstand` is `1`
    /// or `true`, with only XML whitespace around it.
    /// Invalid XML under the default [`XmlLimits`], a root other than
    /// `Envelope`, or an envelope structure other than an optional `Header`
    /// followed by one `Body` with exactly one child element returns it with
    /// [`SoapFaultCode::Client`]. An element after the `Body` in a namespace
    /// other than SOAP 1.1 is ignored, and one that is unqualified or in the
    /// SOAP 1.1 namespace returns [`SoapFaultCode::Client`].
    ///
    /// This method checks no signature. Artifact resolution and SOAP name
    /// identifier management verify a signed message inside its envelope, so
    /// they refuse it when an element after the `Body` repeats an identifier
    /// attribute value of another element outside the `Header`.
    pub fn from_envelope(envelope: &str) -> Result<Self, SamlError> {
        let body = read_soap_body(envelope, XmlLimits::default())?;
        Ok(Self {
            local_name: body.local_name,
            namespace: body.namespace,
            xml: body.xml,
        })
    }

    /// Local name of the payload element.
    pub fn local_name(&self) -> &str {
        &self.local_name
    }

    /// Resolved namespace URI of the payload element, or an empty string if
    /// no namespace was resolved.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Standalone XML of the payload element with inherited namespace declarations.
    pub fn xml(&self) -> &str {
        &self.xml
    }
}

pub(crate) struct SoapBody {
    pub(crate) local_name: String,
    pub(crate) namespace: String,
    pub(crate) xml: String,
    pub(crate) message_start: usize,
}

pub(crate) fn has_signature(message: &SamlElement) -> bool {
    message
        .children
        .iter()
        .any(|child| child.is(namespace::DSIG, "Signature"))
}

pub(crate) enum RequestSignature {
    Accepted,
    Unverifiable(SamlError),
    Rejected(SamlError),
}

impl SoapBody {
    pub(crate) fn check_request_signature(
        &self,
        envelope: &str,
        message: &SamlElement,
        signing_certificates: &[crate::CertificatePem],
        hmac_secret: Option<&HmacSecret>,
        profile: XmlSignatureProfile,
    ) -> RequestSignature {
        if !has_signature(message) {
            return RequestSignature::Accepted;
        }
        if let Err(error) = signature_verification_available() {
            return RequestSignature::Unverifiable(error);
        }
        match self.verify_signature_if_present(
            envelope,
            message,
            signing_certificates,
            hmac_secret,
            profile,
        ) {
            Ok(()) => RequestSignature::Accepted,
            Err(error) => RequestSignature::Rejected(error),
        }
    }

    pub(crate) fn verify_signature_if_present(
        &self,
        envelope: &str,
        message: &SamlElement,
        signing_certificates: &[crate::CertificatePem],
        hmac_secret: Option<&HmacSecret>,
        profile: XmlSignatureProfile,
    ) -> Result<(), SamlError> {
        if has_signature(message) {
            let id = message
                .attr("ID")
                .ok_or(SamlError::SignedReferenceMismatch)?;
            verify_soap_body_signature(
                envelope,
                self.message_start,
                id,
                signing_certificates,
                hmac_secret,
                profile,
            )?;
        }
        Ok(())
    }
}

#[cfg(not(crypto))]
pub(crate) fn verify_soap_body_signature(
    _envelope: &str,
    _message_start: usize,
    _id: &str,
    _signing_certificates: &[crate::CertificatePem],
    _hmac_secret: Option<&HmacSecret>,
    _profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    Err(crypto_provider_required())
}

#[cfg(crypto)]
fn signature_verification_available() -> Result<(), SamlError> {
    crate::crypto::initialize_crypto_provider().map(|_| ())
}

#[cfg(not(crypto))]
fn signature_verification_available() -> Result<(), SamlError> {
    Err(crypto_provider_required())
}

#[cfg(not(crypto))]
fn crypto_provider_required() -> SamlError {
    SamlError::Unsupported("signature verification requires a crypto provider feature".into())
}

/// Read the single XML element of a SOAP 1.1 body.
///
/// A locally addressed header entry with SOAP `mustUnderstand` set is refused.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "every error other than a SOAP envelope error becomes a Client fault"
)]
pub(crate) fn read_soap_body(envelope: &str, limits: XmlLimits) -> Result<SoapBody, SamlError> {
    read_envelope_body(envelope, limits).map_err(|error| match error {
        SamlError::SoapEnvelope { .. } => error,
        error => SamlError::soap_envelope(SoapFaultCode::Client, error),
    })
}

fn read_envelope_body(envelope: &str, limits: XmlLimits) -> Result<SoapBody, SamlError> {
    let document = dom::parse_document(envelope, limits)?;
    let scan = scan_envelope(envelope, limits)?;
    let child_namespace = scan
        .child
        .ok_or_else(|| SamlError::xml("SOAP body must contain one SAML protocol element"))?;
    let body = scan
        .body_index
        .filter(|_| !scan.misplaced_header_or_body)
        .and_then(|index| document.root.children.get(index))
        .filter(|body| body.local_name == "Body")
        .ok_or_else(|| {
            SamlError::ProtocolProfile(
                "SOAP envelope must contain an optional Header followed by one Body".into(),
            )
        })?;
    let child = single_element_child(body)?;
    if child.local_name != child_namespace.local_name {
        return Err(SamlError::xml(
            "SOAP body element does not match its namespace declaration",
        ));
    }
    Ok(SoapBody {
        local_name: child.local_name.to_string(),
        namespace: child_namespace.namespace,
        xml: standalone_element(envelope, child.start, child.end)?,
        message_start: child.start,
    })
}

pub(crate) fn read_soap_status_response(
    envelope: &str,
    limits: XmlLimits,
    schema_validator: Option<crate::SchemaValidator>,
    expected_body: &str,
    wrong_body_error: &str,
    request_id: &str,
) -> Result<(SoapBody, SamlElement), SamlError> {
    let body = read_soap_body(envelope, limits)?;
    crate::schema::validate(envelope, schema_validator)?;
    let response =
        parse_status_response(&body, limits, expected_body, wrong_body_error, request_id)?;
    Ok((body, response))
}

pub(crate) fn parse_status_response(
    body: &SoapBody,
    limits: XmlLimits,
    expected_body: &str,
    wrong_body_error: &str,
    request_id: &str,
) -> Result<SamlElement, SamlError> {
    if body.local_name != expected_body || body.namespace != namespace::PROTOCOL {
        return Err(SamlError::ProtocolProfile(wrong_body_error.into()));
    }
    let response = parse_saml_with_limits(&body.xml, limits)?;
    if response.required_attr("Version")? != "2.0" {
        return Err(SamlError::ProtocolProfile(format!(
            "{expected_body} Version must be 2.0"
        )));
    }
    response.required_attr("ID")?;
    response.required_issue_instant()?;
    let in_response_to = response.attr("InResponseTo");
    if in_response_to
        .map(crate::xml::any_uri::collapse_whitespace)
        .as_deref()
        != Some(request_id)
    {
        return Err(SamlError::in_response_to_mismatch(
            Some(request_id),
            in_response_to,
        ));
    }
    Ok(response)
}

fn envelope(element_xml: &str) -> String {
    let mut writer = XmlWriter::new();
    writer.start("soap:Envelope", &[("xmlns:soap", SOAP_NAMESPACE)]);
    writer.start("soap:Body", &[]);
    writer.raw(element_xml);
    writer.end("soap:Body");
    writer.end("soap:Envelope");
    writer.finish()
}

fn outbound_element(xml: &str) -> Result<&str, SamlError> {
    let document = dom::parse_document(xml, XmlLimits::default())?;
    let element = xml
        .get(document.root.start..document.root.end)
        .ok_or_else(|| SamlError::xml("protocol element is incomplete"))?;
    reject_processing_instructions(element)?;
    Ok(element)
}

pub(crate) fn reject_processing_instructions(element_xml: &str) -> Result<(), SamlError> {
    let mut reader = Reader::from_str(element_xml);
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::PI(_) => {
                return Err(SamlError::xml(
                    "processing instructions are not allowed inside a SOAP payload",
                ));
            }
            Event::Eof => return Ok(()),
            Event::Start(_)
            | Event::End(_)
            | Event::Empty(_)
            | Event::Text(_)
            | Event::CData(_)
            | Event::Comment(_)
            | Event::Decl(_)
            | Event::DocType(_)
            | Event::GeneralRef(_) => {}
        }
    }
}

struct NamedNamespace {
    local_name: String,
    namespace: String,
}

fn single_element_child(body: &Node) -> Result<&Node, SamlError> {
    let mut children = body.children.iter();
    let child = children
        .next()
        .ok_or_else(|| SamlError::xml("SOAP body must contain one SAML protocol element"))?;
    if children.next().is_some() {
        return Err(SamlError::ProtocolProfile(
            "SOAP body must contain exactly one SAML protocol element".into(),
        ));
    }
    Ok(child)
}

fn scan_envelope(xml: &str, limits: XmlLimits) -> Result<SoapScan, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut resolver = NamespaceResolver::default();
    resolver.set_max_namespace_bindings(limits.max_attributes_per_element);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut scan = SoapScan::default();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(element)) => {
                depth += 1;
                push_normalized_namespaces(&mut resolver, &element)?;
                observe_start(&resolver, &element, depth, &mut scan, false)?;
            }
            Ok(Event::Empty(element)) => {
                push_normalized_namespaces(&mut resolver, &element)?;
                observe_start(&resolver, &element, depth + 1, &mut scan, true)?;
                resolver.pop();
            }
            Ok(Event::End(_)) => {
                resolver.pop();
                if scan.in_header && depth == scan.header_depth {
                    scan.in_header = false;
                }
                if scan.in_body && depth == scan.body_depth {
                    scan.in_body = false;
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::DocType(_)) => {
                return Err(SamlError::xml("DOCTYPE is not allowed"));
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(reader_err(err)),
        }
        buf.clear();
    }

    if !scan.saw_envelope {
        return Err(SamlError::xml(
            "SOAP message must use the SOAP 1.1 envelope namespace",
        ));
    }
    Ok(scan)
}

#[derive(Default)]
struct SoapScan {
    saw_envelope: bool,
    in_header: bool,
    header_depth: usize,
    in_body: bool,
    body_depth: usize,
    body_children: usize,
    child: Option<NamedNamespace>,
    envelope_children: usize,
    body_index: Option<usize>,
    misplaced_header_or_body: bool,
}

fn observe_start(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
    depth: usize,
    scan: &mut SoapScan,
    empty: bool,
) -> Result<(), SamlError> {
    if depth == 1 {
        let (local_name, namespace) = expanded_name(resolver, element);
        if local_name != "Envelope" {
            return Err(SamlError::xml("SOAP message root must be Envelope"));
        }
        if namespace.as_deref() != Some(SOAP_NAMESPACE) {
            return Err(SamlError::soap_envelope(
                SoapFaultCode::VersionMismatch,
                SamlError::xml("SOAP message must use the SOAP 1.1 envelope namespace"),
            ));
        }
        scan.saw_envelope = true;
        return Ok(());
    }

    if depth == 2 && scan.saw_envelope {
        let (local_name, namespace) = expanded_name(resolver, element);
        let index = scan.envelope_children;
        scan.envelope_children += 1;
        let after_body = scan.body_index.is_some();
        match (namespace.as_deref(), local_name.as_str()) {
            (Some(SOAP_NAMESPACE), "Header") => {
                scan.in_header = !empty;
                scan.header_depth = depth;
                scan.misplaced_header_or_body |= index != 0;
            }
            (Some(SOAP_NAMESPACE), "Body") if after_body => {
                scan.misplaced_header_or_body = true;
            }
            (Some(SOAP_NAMESPACE), "Body") => {
                scan.in_body = !empty;
                scan.body_depth = depth;
                scan.body_index = Some(index);
            }
            (Some(SOAP_NAMESPACE), _) => {
                return Err(SamlError::xml(
                    "SOAP envelope contains a SOAP 1.1 element other than Header or Body",
                ));
            }
            (Some(_), _) if after_body => {}
            (None, _) if after_body => {
                return Err(SamlError::xml(
                    "an element after the SOAP Body must be namespace-qualified",
                ));
            }
            (Some(_) | None, _) => {
                return Err(SamlError::xml(
                    "SOAP Header and Body must use the SOAP 1.1 namespace",
                ));
            }
        }
        return Ok(());
    }

    if scan.in_header
        && depth == scan.header_depth + 1
        && requires_local_processing(resolver, element)?
    {
        return Err(SamlError::soap_envelope(
            SoapFaultCode::MustUnderstand,
            SamlError::xml("SOAP header requires processing this responder does not provide"),
        ));
    }

    if scan.in_body && depth == scan.body_depth + 1 {
        scan.body_children += 1;
        if scan.body_children > 1 {
            return Err(SamlError::ProtocolProfile(
                "SOAP body must contain exactly one SAML protocol element".into(),
            ));
        }
        let (local_name, namespace) = expanded_name(resolver, element);
        scan.child = Some(NamedNamespace {
            local_name,
            namespace: namespace.unwrap_or_default(),
        });
    }
    Ok(())
}

fn expanded_name(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
) -> (String, Option<String>) {
    let (namespace, local_name) = resolver.resolve_element(element.name());
    (
        local_name.as_ref().to_owned(),
        bound_namespace(&namespace).map(str::to_owned),
    )
}

fn requires_local_processing(
    resolver: &NamespaceResolver,
    element: &BytesStart<'_>,
) -> Result<bool, SamlError> {
    let mut must_understand = false;
    for attribute in element.attributes() {
        let attribute = attribute.map_err(xml_err)?;
        let (namespace, local_name) = resolver.resolve_attribute(attribute.key);
        if !matches!(local_name.as_ref(), "actor" | "mustUnderstand") {
            continue;
        }
        if bound_namespace(&namespace) != Some(SOAP_NAMESPACE) {
            continue;
        }
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(xml_err)?;
        match local_name.as_ref() {
            "actor"
                if !matches!(
                    value.trim_matches([' ', '\t', '\r', '\n']),
                    "" | SOAP_ACTOR_NEXT
                ) =>
            {
                return Ok(false);
            }
            "mustUnderstand" if xs_boolean(Some(&value)) == Some(true) => {
                must_understand = true;
            }
            _ => {}
        }
    }
    Ok(must_understand)
}

fn bound_namespace<'xml>(result: &ResolveResult<'xml>) -> Option<&'xml str> {
    match result {
        ResolveResult::Bound(Namespace(uri)) => Some(*uri),
        ResolveResult::Unbound | ResolveResult::Unknown(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soap_channel_round_trips_another_protocol_element() -> Result<(), SamlError> {
        let logout = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z"><!-- <?example?> --><NameID xmlns="urn:oasis:names:tc:SAML:2.0:assertion">user@example.com</NameID></samlp:LogoutRequest>"#;
        let xml = format!(r#"<?xml version="1.0"?><?before?>{logout}<?after?>"#);
        let endpoint = EndpointUrl::try_new("https://idp.example.com/logout")?;
        let request = SoapRequest::try_new(endpoint, &xml)?;
        let envelope = request.envelope();
        assert!(envelope.contains(logout));
        assert!(!envelope.contains("<?before?>"));
        assert!(!envelope.contains("<?after?>"));
        let message = SoapBodyElement::from_envelope(envelope)?;

        assert_eq!(message.local_name(), "LogoutRequest");
        assert_eq!(message.namespace(), "urn:oasis:names:tc:SAML:2.0:protocol");
        assert!(message.xml().contains("ID=\"_logout\""));
        Ok(())
    }

    #[test]
    fn soap_request_rejects_a_processing_instruction_in_the_payload() -> Result<(), SamlError> {
        let xml = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">
            <?trace correlation="request-1"?>
            <NameID xmlns="urn:oasis:names:tc:SAML:2.0:assertion">user@example.com</NameID>
        </samlp:LogoutRequest>"#;
        let endpoint = EndpointUrl::try_new("https://idp.example.com/logout")?;
        let request = SoapRequest::try_new(endpoint, xml);
        assert!(matches!(request, Err(SamlError::Xml { .. })), "{request:?}");
        Ok(())
    }

    #[test]
    fn soap_response_rejects_a_processing_instruction_in_a_nested_element() {
        let xml = r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response" InResponseTo="_logout" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">
            <samlp:Status>
                <?trace correlation="request-1"?>
                <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
            </samlp:Status>
        </samlp:LogoutResponse>"#;
        let response = SoapResponse::try_new(xml);
        assert!(
            matches!(response, Err(SamlError::Xml { .. })),
            "{response:?}"
        );
    }

    #[test]
    fn soap_body_rejects_a_second_element() {
        let envelope = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><samlp:One xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/><samlp:Two xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body></soap:Envelope>"#;
        assert_eq!(
            fault_of(SoapBodyElement::from_envelope(envelope)),
            Some(SoapFaultCode::Client)
        );
    }

    fn fault_of(result: Result<SoapBodyElement, SamlError>) -> Option<SoapFaultCode> {
        match result {
            Err(SamlError::SoapEnvelope { fault, .. }) => Some(fault),
            Ok(_) | Err(_) => None,
        }
    }

    #[test]
    fn soap_header_must_understand_is_rejected() {
        let envelope = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" soap:mustUnderstand="1"/></soap:Header><soap:Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body></soap:Envelope>"#;
        assert_eq!(
            fault_of(SoapBodyElement::from_envelope(envelope)),
            Some(SoapFaultCode::MustUnderstand)
        );
    }

    #[test]
    fn soap_header_entries_share_the_document_namespace_redeclaration_limit(
    ) -> Result<(), SamlError> {
        let limits = XmlLimits {
            max_bytes: 2_048,
            ..XmlLimits::default()
        };
        let name = format!("urn:{}", "n".repeat(512 - "n".len() - "urn:".len()));
        let envelope = |attribute: &str, entries: usize| {
            format!(
                r#"<s:Envelope xmlns:s="{SOAP_NAMESPACE}"><s:Header xmlns:n="{name}"{attribute}>{}</s:Header><s:Body><Request/></s:Body></s:Envelope>"#,
                "<n:h/>".repeat(entries)
            )
        };
        read_soap_body(&envelope("", 4), limits)?;
        read_soap_body(&envelope(r#" n:a="1""#, 5), limits)?;
        let over = read_soap_body(&envelope("", 5), limits);
        assert!(matches!(
            over,
            Err(SamlError::SoapEnvelope { fault: SoapFaultCode::Client, source })
                if matches!(source.downcast_ref::<SamlError>(), Some(SamlError::LimitExceeded {
                    limit: crate::ResourceLimit::XmlNamespaceRedeclarationBytes,
                    maximum: 2_048,
                }))
        ));
        Ok(())
    }

    #[test]
    fn soap_envelope_scan_uses_the_configured_namespace_budget() -> Result<(), SamlError> {
        let declarations: String = (0..129)
            .map(|index| format!(r#" xmlns:n{index}="urn:example:{index}""#))
            .collect();
        let envelope = format!(
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"{declarations}><soap:Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body></soap:Envelope>"#
        );
        let raised = XmlLimits {
            max_attributes_per_element: 256,
            ..XmlLimits::default()
        };
        assert_eq!(
            read_soap_body(&envelope, raised)?.local_name,
            "ArtifactResolve"
        );
        Ok(())
    }

    #[test]
    fn soap_envelope_outside_soap_1_1_is_a_version_mismatch() -> Result<(), SamlError> {
        let body = r#"<Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></Body>"#;
        let soap_1_2 = format!(
            r#"<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">{body}</Envelope>"#
        );
        assert_eq!(
            fault_of(SoapBodyElement::from_envelope(&soap_1_2)),
            Some(SoapFaultCode::VersionMismatch)
        );
        let escaped = format!(
            r#"<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope&#47;">{body}</Envelope>"#
        );
        assert_eq!(
            SoapBodyElement::from_envelope(&escaped)?.local_name(),
            "ArtifactResolve"
        );
        let bare_message =
            r#"<samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#;
        assert_eq!(
            fault_of(SoapBodyElement::from_envelope(bare_message)),
            Some(SoapFaultCode::Client)
        );
        Ok(())
    }

    #[test]
    fn soap_fault_is_the_single_body_entry_with_a_qualified_code() -> Result<(), SamlError> {
        for (code, faultcode, entries) in [
            (SoapFaultCode::VersionMismatch, "VersionMismatch", 2),
            (SoapFaultCode::MustUnderstand, "MustUnderstand", 2),
            (SoapFaultCode::Client, "Client", 3),
            (SoapFaultCode::Server, "Server", 3),
        ] {
            let fault = SoapFault::new(code);
            let body = SoapBodyElement::from_envelope(fault.envelope())?;
            assert_eq!(
                (body.local_name(), body.namespace()),
                ("Fault", SOAP_NAMESPACE)
            );
            let element = dom::parse_document(body.xml(), XmlLimits::default())?.root;
            let children: Vec<(&str, &str)> = element
                .children
                .iter()
                .map(|child| (child.local_name.as_str(), child.text.as_str()))
                .collect();
            assert_eq!(
                children[0],
                ("faultcode", format!("soap:{faultcode}").as_str())
            );
            assert_eq!(children[1].0, "faultstring");
            assert_eq!(children.len(), entries, "{faultcode}");
            if entries == 3 {
                assert_eq!(children[2], ("detail", ""));
            }
            assert_eq!(fault.headers(), RESPONSE_HEADERS);
        }
        Ok(())
    }

    #[test]
    fn soap_header_padded_must_understand_is_rejected() {
        let envelope = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><extra soap:mustUnderstand=" 1 ">note</extra></soap:Header><soap:Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body></soap:Envelope>"#;
        assert_eq!(
            fault_of(SoapBodyElement::from_envelope(envelope)),
            Some(SoapFaultCode::MustUnderstand)
        );
    }

    #[test]
    fn soap_header_must_be_one_element_before_the_body() {
        let body = r#"<soap:Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body>"#;
        for children in [
            format!("{body}<soap:Header/>"),
            format!("<soap:Header/><soap:Header/>{body}"),
        ] {
            let envelope = format!(
                r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">{children}</soap:Envelope>"#
            );
            assert_eq!(
                fault_of(SoapBodyElement::from_envelope(&envelope)),
                Some(SoapFaultCode::Client),
                "{envelope}"
            );
        }
    }

    #[test]
    fn soap_body_keeps_namespaces_declared_on_the_envelope() -> Result<(), SamlError> {
        let envelope = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><soap:Body><samlp:LogoutRequest ID="_logout"/></soap:Body></soap:Envelope>"#;
        let message = SoapBodyElement::from_envelope(envelope)?;
        assert_eq!(
            message.xml(),
            r#"<samlp:LogoutRequest xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_logout"/>"#
        );
        Ok(())
    }

    #[test]
    fn soap_envelope_accepts_an_escaped_xml_prefix_declaration(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let envelope = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xml="&#x68;ttp://www.w3.org/XML/1998/namespace"><soap:Body><samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/></soap:Body></soap:Envelope>"#;
        assert_eq!(
            SoapBodyElement::from_envelope(envelope)?.local_name(),
            "ArtifactResolve"
        );
        Ok(())
    }

    #[test]
    fn soap_header_obligations_use_the_qualified_actor_and_must_understand() -> Result<(), SamlError>
    {
        for (attributes, mandatory_here) in [
            (r#"mustUnderstand="1""#, false),
            (r#"ext:mustUnderstand="1""#, false),
            (r#"s:actor="" s:mustUnderstand="1""#, true),
            (
                r#"xmlns:e="http://schemas.xmlsoap.org/soap/envelope&#47;" e:mustUnderstand="1""#,
                true,
            ),
            (
                r#"s:mustUnderstand="1" s:actor="urn:example:router""#,
                false,
            ),
            (
                r#"actor="urn:example:router" s:mustUnderstand="true""#,
                true,
            ),
            (
                r#"s:actor=" http://schemas.xmlsoap.org/soap/actor/next " s:mustUnderstand="1""#,
                true,
            ),
            (r#"s:mustUnderstand="&#x9; 1&#xA;""#, true),
            (r#"s:mustUnderstand="&#xA0;1""#, false),
        ] {
            let envelope = format!(
                r#"<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/" xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ext="urn:example:headers"><Header><ext:Trace {attributes}/></Header><Body><LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/></Body></Envelope>"#
            );
            let result = SoapBodyElement::from_envelope(&envelope);
            if mandatory_here {
                assert_eq!(
                    fault_of(result),
                    Some(SoapFaultCode::MustUnderstand),
                    "{attributes}"
                );
            } else {
                assert_eq!(result?.local_name(), "LogoutRequest", "{attributes}");
            }
        }
        Ok(())
    }
}
