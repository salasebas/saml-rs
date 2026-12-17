//! Inbound SAML messages, in the form their binding delivered them.
//!
//! References: SAML Bindings 2.0 <https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf> and HTTP POST-SimpleSign <https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.html>.

use core::marker::PhantomData;

use super::artifact::DeliveredArtifact;
use super::forms::FormField;
use super::MessageField;
use crate::artifact::ResolvedProtocolMessage;
use crate::binding::{
    build_simplesign_octet, decode_base64_with_limit, encode_base64, saml_query_params,
    single_parameter, SamlQueryParam, REDIRECT_MESSAGE_PARAMETERS,
};
use crate::constants::{url_params, Binding};
use crate::error::SamlError;
use crate::flow::HttpRequest;
use crate::logout::LogoutReceipt;
use crate::model::{AuthnRequest, LogoutRequest, LogoutResponse, RelayState, SsoResponse};
use crate::name_id_management::{ManageNameIdRequest, ManageNameIdResponse};
use crate::soap::{read_soap_body, SoapChannel};
use crate::xml::XmlLimits;

mod sealed {
    pub trait Sealed {}
}

/// A protocol message saml-rs receives over HTTP-Redirect.
///
/// It bounds [`Inbound::redirect`]. The trait is sealed: saml-rs implements
/// it for the messages it reads from HTTP-Redirect, and other crates cannot.
#[diagnostic::on_unimplemented(
    message = "saml-rs does not receive `{Self}` over HTTP-Redirect",
    label = "no HTTP-Redirect input for `{Self}`"
)]
pub trait RedirectMessage: sealed::Sealed {}

/// A protocol message saml-rs receives over HTTP-POST or HTTP-POST-SimpleSign.
///
/// It bounds [`Inbound::post`], [`Inbound::simple_sign`], [`Inbound::post_pairs`],
/// and [`Inbound::simple_sign_pairs`]. The trait is
/// sealed: saml-rs implements it for the messages it reads from both POST
/// bindings, and other crates cannot.
#[diagnostic::on_unimplemented(
    message = "saml-rs does not receive `{Self}` over HTTP-POST",
    label = "no HTTP-POST input for `{Self}`"
)]
pub trait PostMessage: sealed::Sealed {}

/// A Single Logout message that [`Inbound::soap`] reads from a SOAP exchange.
///
/// It bounds [`Inbound::soap`]. The trait is sealed: saml-rs implements it for
/// `LogoutRequest` and `LogoutResponse`, and other crates cannot. A SOAP
/// `ManageNameIDRequest` has its own operations, which take the envelope.
#[diagnostic::on_unimplemented(
    message = "`Inbound::soap` does not read `{Self}`",
    label = "no `Inbound::soap` input for `{Self}`",
    note = "`Inbound::soap` reads SOAP Single Logout messages; SOAP name identifier management has its own operations"
)]
pub trait SoapMessage: sealed::Sealed {}

impl sealed::Sealed for AuthnRequest {}
impl sealed::Sealed for SsoResponse {}
impl sealed::Sealed for LogoutRequest {}
impl sealed::Sealed for LogoutResponse {}
impl sealed::Sealed for ManageNameIdRequest {}
impl sealed::Sealed for ManageNameIdResponse {}

impl RedirectMessage for AuthnRequest {}
impl RedirectMessage for LogoutRequest {}
impl RedirectMessage for LogoutResponse {}
impl RedirectMessage for ManageNameIdRequest {}
impl RedirectMessage for ManageNameIdResponse {}

impl PostMessage for AuthnRequest {}
impl PostMessage for SsoResponse {}
impl PostMessage for LogoutRequest {}
impl PostMessage for LogoutResponse {}

impl SoapMessage for LogoutRequest {}
impl SoapMessage for LogoutResponse {}

/// A SAML message the deployment received, in the form its binding delivered
/// it.
///
/// Build it with the constructor for the binding the message arrived on and
/// pass it to the operation that reads `Message`. The operation's parameter
/// fixes `Message`, so the call needs no type annotation. A constructor exists
/// only for the bindings saml-rs receives `Message` over: see
/// [`RedirectMessage`], [`PostMessage`], and [`SoapMessage`]. Only an
/// [`SsoResponse`] arrives as a resolved artifact.
///
/// The operation reads the message that HTTP-Redirect, HTTP-POST, or
/// HTTP-POST-SimpleSign carries, after base64 and DEFLATE decoding, as XML
/// 1.0 §4.3.3 reads bytes without transport information about their encoding.
/// Bytes that start with a UTF-16 byte order mark are UTF-16, and bytes that
/// start with a UTF-8 byte order mark are UTF-8. Other bytes are in the
/// encoding that the message's XML declaration names, `UTF-8`, `ISO-8859-1`,
/// or `US-ASCII`, and in UTF-8 when the declaration names none. The operation
/// returns [`SamlError::Xml`] when the declaration names an encoding that
/// differs from the byte order mark or that saml-rs does not read, or when the
/// bytes are not valid in the encoding read.
///
/// # Examples
///
/// ```
/// use saml_rs::{
///     IdpDescriptor, Inbound, PendingAuthnRequest, SamlError, ServiceProvider, SsoSession,
/// };
///
/// fn finish(
///     sp: &ServiceProvider,
///     idp: &IdpDescriptor,
///     pending: &PendingAuthnRequest,
///     fields: Vec<(String, String)>,
///     replay_cache: &mut dyn saml_rs::ReplayCache,
/// ) -> Result<SsoSession, SamlError> {
///     let input = Inbound::post_pairs(fields);
///     sp.identity_provider(idp).finish_login(pending).inbound(input, replay_cache)
/// }
/// # let _ = finish;
/// ```
///
/// An SSO response does not arrive over HTTP-Redirect:
///
/// ```compile_fail,E0277
/// use saml_rs::{Inbound, SsoResponse};
///
/// let _: Inbound<SsoResponse> = Inbound::redirect("SAMLResponse=...");
/// ```
#[derive(Debug, Clone)]
pub struct Inbound<Message> {
    pub(crate) transport: Transport,
    _message: PhantomData<Message>,
}

impl<Message> PartialEq for Inbound<Message> {
    fn eq(&self, other: &Self) -> bool {
        self.transport == other.transport
    }
}

impl<Message> Eq for Inbound<Message> {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Transport {
    Redirect {
        raw_query: String,
    },
    Post {
        fields: Vec<FormField>,
    },
    SimpleSign {
        fields: Vec<FormField>,
    },
    Artifact {
        delivered: DeliveredArtifact,
        resolved: ResolvedProtocolMessage,
    },
    Soap {
        envelope: String,
        channel: SoapChannel,
    },
}

impl<Message> Inbound<Message> {
    /// Read the unverified RelayState to look up a pending request.
    ///
    /// Use the value only as a lookup key. It proves no identity and must
    /// never supply a return URL. Check the browser session and pass this
    /// same input and the stored request to the finish operation for
    /// verification and correlation.
    ///
    /// A missing parameter and SOAP return `None`. An empty parameter returns
    /// `Some` with an empty value. Artifact input uses the delivered value.
    /// POST and SimpleSign check only the decoded RelayState fields. Redirect
    /// checks SAMLEncoding first, then decodes the SAML parameters before
    /// selecting RelayState. The finish operation reads the original query
    /// again and checks the message and signature fields for duplicates.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{Inbound, LogoutResponse};
    ///
    /// let input = Inbound::<LogoutResponse>::redirect("?Rel%61yState=a+b%2Bc");
    /// let key = input.unverified_relay_state()?.ok_or("missing RelayState")?;
    /// assert_eq!(key.as_str(), "a b+c");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::DuplicateBindingParameter`] for repeated RelayState
    /// or Redirect SAMLEncoding and [`SamlError::LimitExceeded`] above
    /// [`crate::MAX_RECEIVED_RELAY_STATE_BYTES`]. Redirect also returns
    /// [`SamlError::Invalid`] for non-UTF-8 SAML parameters and
    /// [`SamlError::Unsupported`] for an encoding other than DEFLATE.
    pub fn unverified_relay_state(&self) -> Result<Option<RelayState>, SamlError> {
        let received = |value: Option<&str>| {
            value
                .map(|value| RelayState::received(value.to_string()))
                .transpose()
        };
        match &self.transport {
            Transport::Redirect { raw_query } => {
                let params = deflate_redirect_message_params(raw_query)?;
                received(single_parameter(
                    params
                        .iter()
                        .map(|param| (param.name, param.value.as_str())),
                    url_params::RELAY_STATE,
                )?)
            }
            Transport::Post { fields } | Transport::SimpleSign { fields } => {
                received(field_value(fields, url_params::RELAY_STATE)?)
            }
            Transport::Artifact { delivered, .. } => Ok(delivered.relay_state().cloned()),
            Transport::Soap { .. } => Ok(None),
        }
    }

    /// Create HTTP-Redirect input from the raw URL query, with or without a
    /// leading `?`.
    ///
    /// Pass the query as received, still URL-encoded: a Redirect signature
    /// covers the encoded parameters.
    ///
    /// The receiving operation reads `SAMLRequest`, `SAMLResponse`,
    /// `RelayState`, `SigAlg`, `Signature`, and `SAMLEncoding` by their
    /// decoded names and ignores other parameters. Names and values are
    /// form-URL-decoded: `+` is a space and `%2B` is a plus sign. The
    /// signature is still verified over the values as received.
    ///
    /// The operation reads `SAMLEncoding` first and returns
    /// [`SamlError::Unsupported`] when it names an encoding other than
    /// DEFLATE, before it reads the other parameters. It returns
    /// [`SamlError::Invalid`] when a parameter it reads is not UTF-8 after
    /// decoding, when the query also carries the message parameter of the
    /// other kind, such as `SAMLResponse` next to `SAMLRequest`, or when it
    /// carries `Signature` without `SigAlg`. A query with `SigAlg` and
    /// without `Signature` is unsigned.
    pub fn redirect(raw_query: impl Into<String>) -> Self
    where
        Message: RedirectMessage,
    {
        Self::from_transport(Transport::Redirect {
            raw_query: raw_query.into(),
        })
    }

    /// Create HTTP-POST input from the parsed form fields.
    ///
    /// The receiving operation reads only the SAML fields, so other controls
    /// and the way the form was submitted do not matter. It returns
    /// [`SamlError::Invalid`] when the form also carries the message field of
    /// the other kind, such as `SAMLResponse` next to `SAMLRequest`.
    ///
    /// `Inbound::post` requires a message type that implements [`PostMessage`]:
    ///
    /// ```compile_fail,E0277
    /// use saml_rs::{Inbound, ManageNameIdRequest};
    ///
    /// let _: Inbound<ManageNameIdRequest> = Inbound::post(Vec::new());
    /// ```
    pub fn post(fields: Vec<FormField>) -> Self
    where
        Message: PostMessage,
    {
        Self::from_transport(Transport::Post { fields })
    }

    /// Create [HTTP-POST input](Self::post) from decoded name and value pairs.
    ///
    /// Pass every field in order, including duplicates. A map can hide repeated names.
    pub fn post_pairs(
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self
    where
        Message: PostMessage,
    {
        Self::post(form_fields(pairs))
    }

    /// Create [HTTP-POST-SimpleSign input](Self::simple_sign) from decoded pairs.
    ///
    /// Pass every field in order, including duplicates. A map can hide repeated names.
    pub fn simple_sign_pairs(
        pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self
    where
        Message: PostMessage,
    {
        Self::simple_sign(form_fields(pairs))
    }

    /// Create HTTP-POST-SimpleSign input from the parsed form fields.
    ///
    /// The receiving operation reads the same fields as [`Self::post`] and
    /// also `SigAlg` and `Signature`. It ignores a `KeyInfo` field and
    /// verifies the signature with the peer descriptor's keys. A form without
    /// `Signature` is processed as [`Self::post`] input, with or without
    /// `SigAlg`: the operation applies its HTTP-POST signature rules, and
    /// still compares `Destination` with its HTTP-POST-SimpleSign endpoint.
    /// It returns [`SamlError::Unsupported`] for a signed message, one with
    /// `SigAlg` and `Signature`, whose bytes are not the UTF-8 form of the
    /// characters read from them: a message in UTF-16, or in ISO-8859-1 with
    /// a byte outside US-ASCII.
    ///
    /// `Inbound::simple_sign` requires a message type that implements
    /// [`PostMessage`]:
    ///
    /// ```compile_fail,E0277
    /// use saml_rs::{Inbound, ManageNameIdRequest};
    ///
    /// let _: Inbound<ManageNameIdRequest> = Inbound::simple_sign(Vec::new());
    /// ```
    pub fn simple_sign(fields: Vec<FormField>) -> Self
    where
        Message: PostMessage,
    {
        Self::from_transport(Transport::SimpleSign { fields })
    }

    /// Create SOAP input from the envelope of a synchronous exchange.
    ///
    /// `channel` records the protection the deployment established for the
    /// exchange. With [`SoapChannel::unattested`], the message must carry an
    /// XML signature, and an unsigned one returns
    /// [`SamlError::SignatureMissing`]. When `channel` attests mutual
    /// authentication and integrity, an unsigned message is accepted, and a
    /// present signature is still verified.
    ///
    /// The signature is verified where the message sits in `envelope`, with the
    /// namespaces and `xml` attributes the envelope puts in scope. Its one
    /// reference must name the message `ID` and use the enveloped-signature
    /// transform, optionally followed by one canonicalization transform.
    /// Another reference, or another order or number of those transforms,
    /// returns [`SamlError::SignedReferenceMismatch`], and another transform
    /// returns [`SamlError::AlgorithmUnsupported`].
    ///
    /// Attest mutual authentication only when the credential that
    /// authenticated the peer belongs to the peer descriptor of the receiving
    /// operation: the TLS or HTTP client credential for a `LogoutRequest`
    /// passed to `receive_slo`, or the TLS server certificate for a
    /// `LogoutResponse` passed to `finish_slo`.
    ///
    /// `Inbound::soap` requires a message type that implements [`SoapMessage`]:
    ///
    /// ```compile_fail,E0277
    /// use saml_rs::{AuthnRequest, Inbound, SoapChannel};
    ///
    /// let _: Inbound<AuthnRequest> = Inbound::soap("<soap:Envelope/>", SoapChannel::unattested());
    /// ```
    pub fn soap(envelope: impl Into<String>, channel: SoapChannel) -> Self
    where
        Message: SoapMessage,
    {
        Self::from_transport(Transport::Soap {
            envelope: envelope.into(),
            channel,
        })
    }

    /// Binding selected by the constructor used to create this input.
    ///
    /// It stays [`Binding::SimpleSign`] for a [`Self::simple_sign`] form
    /// without `Signature`, which the receiving operation processes as
    /// HTTP-POST.
    pub fn binding(&self) -> Binding {
        match self.transport {
            Transport::Redirect { .. } => Binding::Redirect,
            Transport::Post { .. } => Binding::Post,
            Transport::SimpleSign { .. } => Binding::SimpleSign,
            Transport::Artifact { .. } => Binding::Artifact,
            Transport::Soap { .. } => Binding::Soap,
        }
    }

    pub(crate) fn attested_soap_envelope(&self) -> Option<&str> {
        match &self.transport {
            Transport::Soap { envelope, channel } => {
                channel.authenticates_peer().then_some(envelope.as_str())
            }
            Transport::Redirect { .. }
            | Transport::Post { .. }
            | Transport::SimpleSign { .. }
            | Transport::Artifact { .. } => None,
        }
    }

    fn from_transport(transport: Transport) -> Self {
        Self {
            transport,
            _message: PhantomData,
        }
    }
}

fn form_fields(
    pairs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
) -> Vec<FormField> {
    pairs
        .into_iter()
        .map(|(name, value)| FormField::new(name, value))
        .collect()
}

impl Inbound<SsoResponse> {
    /// Create HTTP-Artifact input from the delivered artifact and the
    /// message it resolved to.
    ///
    /// `resolved` comes from
    /// [`ArtifactResolution::finish`](crate::ArtifactResolution::finish) on the
    /// resolution of [`DeliveredArtifact::artifact`].
    pub fn artifact(delivered: DeliveredArtifact, resolved: ResolvedProtocolMessage) -> Self {
        Self::from_transport(Transport::Artifact {
            delivered,
            resolved,
        })
    }

    pub(crate) fn into_http_request(self, limits: XmlLimits) -> Result<HttpRequest, SamlError> {
        match self.transport {
            Transport::Redirect { .. } => Err(SamlError::UnsupportedBinding {
                binding: Binding::Redirect,
            }),
            transport @ (Transport::Post { .. }
            | Transport::SimpleSign { .. }
            | Transport::Artifact { .. }
            | Transport::Soap { .. }) => {
                http_request_from_transport(transport, MessageField::Response, limits)
            }
        }
    }
}

impl Inbound<AuthnRequest> {
    pub(crate) fn into_http_request(
        self,
        limits: XmlLimits,
    ) -> Result<(Binding, HttpRequest), SamlError> {
        let binding = self.binding();
        let (encoding, transport) = match self.transport {
            Transport::SimpleSign { fields }
                if field_value(&fields, url_params::SIGNATURE)?.is_none() =>
            {
                (Binding::Post, Transport::Post { fields })
            }
            transport @ (Transport::Redirect { .. }
            | Transport::Post { .. }
            | Transport::SimpleSign { .. }
            | Transport::Artifact { .. }
            | Transport::Soap { .. }) => (binding, transport),
        };
        Ok((
            encoding,
            http_request_from_transport(transport, MessageField::Request, limits)?,
        ))
    }
}

impl Inbound<LogoutRequest> {
    pub(crate) fn into_logout_receipt(
        self,
        limits: XmlLimits,
        schema_validator: Option<crate::SchemaValidator>,
    ) -> Result<(LogoutReceipt, HttpRequest), SamlError> {
        received_logout(
            self.transport,
            MessageField::Request,
            limits,
            schema_validator,
        )
    }
}

impl Inbound<LogoutResponse> {
    pub(crate) fn into_logout_receipt(
        self,
        limits: XmlLimits,
        schema_validator: Option<crate::SchemaValidator>,
    ) -> Result<(LogoutReceipt, HttpRequest), SamlError> {
        received_logout(
            self.transport,
            MessageField::Response,
            limits,
            schema_validator,
        )
    }
}

impl Inbound<ManageNameIdRequest> {
    pub(crate) fn into_http_request(self) -> Result<HttpRequest, SamlError> {
        http_request_from_transport(self.transport, MessageField::Request, XmlLimits::default())
    }
}

impl Inbound<ManageNameIdResponse> {
    pub(crate) fn into_http_request(self) -> Result<HttpRequest, SamlError> {
        http_request_from_transport(self.transport, MessageField::Response, XmlLimits::default())
    }
}

fn received_logout(
    transport: Transport,
    expected_message: MessageField,
    limits: XmlLimits,
    schema_validator: Option<crate::SchemaValidator>,
) -> Result<(LogoutReceipt, HttpRequest), SamlError> {
    let binding = match transport {
        Transport::Soap { envelope, channel } => {
            let body = read_soap_body(&envelope, limits)?;
            crate::schema::validate(&envelope, schema_validator)?;
            let request = HttpRequest::post(vec![(
                expected_message.param_name().to_string(),
                encode_base64(body.xml.as_bytes()),
            )]);
            return Ok((LogoutReceipt::soap(channel, envelope, body), request));
        }
        Transport::Redirect { .. } => Binding::Redirect,
        Transport::Post { .. } => Binding::Post,
        Transport::SimpleSign { .. } => Binding::SimpleSign,
        Transport::Artifact { .. } => {
            return Err(SamlError::UnsupportedBinding {
                binding: Binding::Artifact,
            })
        }
    };
    Ok((
        LogoutReceipt::Browser(binding),
        http_request_from_transport(transport, expected_message, limits)?,
    ))
}

fn http_request_from_transport(
    transport: Transport,
    expected_message: MessageField,
    limits: XmlLimits,
) -> Result<HttpRequest, SamlError> {
    match transport {
        Transport::Redirect { raw_query } => {
            let params = deflate_redirect_message_params(&raw_query)?;
            let octet_string = redirect_octet(&params, expected_message)?;
            let query = params
                .into_iter()
                .map(|param| (param.name.to_string(), param.value))
                .collect();
            Ok(HttpRequest {
                query,
                octet_string,
                ..Default::default()
            })
        }
        Transport::Post { fields } => {
            validate_form_message_kind(&fields, expected_message)?;
            Ok(HttpRequest::post(fields_to_pairs(fields)))
        }
        Transport::SimpleSign { fields } => {
            let octet_string = simplesign_octet_from_fields(&fields, expected_message, limits)?;
            let mut request = HttpRequest::post(fields_to_pairs(fields));
            request.octet_string = octet_string;
            Ok(request)
        }
        Transport::Artifact { .. } => Err(SamlError::UnsupportedBinding {
            binding: Binding::Artifact,
        }),
        Transport::Soap { .. } => Err(SamlError::UnsupportedBinding {
            binding: Binding::Soap,
        }),
    }
}

fn deflate_redirect_message_params(raw_query: &str) -> Result<Vec<SamlQueryParam<'_>>, SamlError> {
    let encoding = saml_query_params(raw_query, &[url_params::SAML_ENCODING])?;
    let encoding = single_parameter(
        encoding
            .iter()
            .map(|param| (param.name, param.value.as_str())),
        url_params::SAML_ENCODING,
    )?;
    match encoding {
        None | Some(url_params::DEFLATE_ENCODING) => {
            saml_query_params(raw_query, REDIRECT_MESSAGE_PARAMETERS)
        }
        Some(_) => Err(SamlError::Unsupported(
            "HTTP-Redirect SAMLEncoding other than DEFLATE".into(),
        )),
    }
}

fn unique_encoded_query_value<'a>(
    params: &'a [SamlQueryParam<'a>],
    name: &'static str,
) -> Result<Option<&'a str>, SamlError> {
    single_parameter(
        params.iter().map(|param| (param.name, param.encoded_value)),
        name,
    )
}

fn validate_query_message_kind<'a>(
    params: &'a [SamlQueryParam<'a>],
    expected_message: MessageField,
) -> Result<&'a str, SamlError> {
    let expected_name = expected_message.param_name();
    let opposite_name = expected_message.opposite_param_name();
    let expected = unique_encoded_query_value(params, expected_name)?;
    let opposite = unique_encoded_query_value(params, opposite_name)?;
    match (expected, opposite) {
        (Some(value), None) => Ok(value),
        (None, None) => Err(SamlError::MissingBindingParameter {
            name: expected_name,
        }),
        (None, Some(_)) | (Some(_), Some(_)) => Err(SamlError::Invalid(format!(
            "expected Redirect field {expected_name}, found {opposite_name}"
        ))),
    }
}

fn redirect_octet(
    params: &[SamlQueryParam<'_>],
    expected_message: MessageField,
) -> Result<Option<String>, SamlError> {
    let message_name = expected_message.param_name();
    let message_value = validate_query_message_kind(params, expected_message)?;
    let relay_state = unique_encoded_query_value(params, url_params::RELAY_STATE)?;
    let sig_alg = unique_encoded_query_value(params, url_params::SIG_ALG)?;
    let signature = unique_encoded_query_value(params, url_params::SIGNATURE)?;

    if signature.is_none() {
        return Ok(None);
    }
    let sig_alg = sig_alg
        .ok_or_else(|| SamlError::Invalid("incomplete Redirect signature parameters".into()))?;

    Ok(Some(match relay_state {
        Some(relay_state) => {
            format!("{message_name}={message_value}&RelayState={relay_state}&SigAlg={sig_alg}")
        }
        None => format!("{message_name}={message_value}&SigAlg={sig_alg}"),
    }))
}

fn fields_to_pairs(fields: Vec<FormField>) -> Vec<(String, String)> {
    fields.into_iter().map(FormField::into_pair).collect()
}

fn field_value<'a>(
    fields: &'a [FormField],
    name: &'static str,
) -> Result<Option<&'a str>, SamlError> {
    single_parameter(
        fields.iter().map(|field| (field.name(), field.value())),
        name,
    )
}

fn validate_form_message_kind(
    fields: &[FormField],
    expected_message: MessageField,
) -> Result<&str, SamlError> {
    let expected_name = expected_message.param_name();
    let opposite_name = expected_message.opposite_param_name();
    let expected = field_value(fields, expected_name)?;
    let opposite = field_value(fields, opposite_name)?;
    match (expected, opposite) {
        (Some(value), None) => Ok(value),
        (None, None) => Err(SamlError::MissingBindingParameter {
            name: expected_name,
        }),
        (None, Some(_)) | (Some(_), Some(_)) => Err(SamlError::Invalid(format!(
            "expected form field {expected_name}, found {opposite_name}"
        ))),
    }
}

fn simplesign_octet_from_fields(
    fields: &[FormField],
    expected_message: MessageField,
    limits: XmlLimits,
) -> Result<Option<String>, SamlError> {
    let message_name = expected_message.param_name();
    let encoded = validate_form_message_kind(fields, expected_message)?;
    let signed = fields
        .iter()
        .any(|field| field.name() == url_params::SIGNATURE);
    let Some(sig_alg) = field_value(fields, url_params::SIG_ALG)? else {
        if signed {
            return Err(SamlError::MissingBindingParameter {
                name: url_params::SIG_ALG,
            });
        }
        return Ok(None);
    };
    if !signed {
        return Ok(None);
    }
    let message = decode_base64_with_limit(encoded, limits.max_bytes)?;
    let raw_xml = crate::xml::decode_received_bytes(message.clone())?;
    if raw_xml.as_bytes() != message {
        return Err(SamlError::Unsupported(
            "an HTTP-POST-SimpleSign signature on a message that is not UTF-8 text is not supported"
                .into(),
        ));
    }
    let relay_state = field_value(fields, url_params::RELAY_STATE)?;
    Ok(Some(build_simplesign_octet(
        message_name,
        &raw_xml,
        relay_state,
        sig_alg,
    )))
}
