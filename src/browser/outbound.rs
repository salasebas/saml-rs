use core::marker::PhantomData;

use super::artifact::ArtifactEncoding;
use super::forms::{form_submits_unchanged, FormField, PostForm};
use super::MessageField;
use crate::artifact::Artifact;
use crate::binding::append_redirect_query;
use crate::constants::url_params;
use crate::constants::Binding;
use crate::entity::BindingContext;
use crate::error::SamlError;
use crate::http_header::{HttpHeader, CACHE_CONTROL, PRAGMA};
use crate::model::{
    AuthnRequest, EndpointUrl, LogoutRequest, LogoutResponse, MessageId, RelayState, SessionIndex,
    SsoResponse,
};
use crate::name_id_management::{ManageNameIdRequest, ManageNameIdResponse};
use crate::soap::{SoapRequest, SoapResponse};

const BROWSER_HEADERS: &[HttpHeader] = &[CACHE_CONTROL, PRAGMA];

#[derive(Debug, Clone)]
enum OutboundAction {
    Redirect(String),
    Post(PostForm),
    SimpleSignPost(PostForm),
    SoapRequest(SoapRequest),
    SoapResponse(SoapResponse),
}

impl OutboundAction {
    fn delivery_mismatch(&self) -> SamlError {
        let actual = match self {
            Self::Redirect(_) => Binding::Redirect,
            Self::Post(_) => Binding::Post,
            Self::SimpleSignPost(_) => Binding::SimpleSign,
            Self::SoapRequest(_) | Self::SoapResponse(_) => Binding::Soap,
        };
        SamlError::OutboundDeliveryMismatch { actual }
    }
}

/// How to send an [`Outbound`] message, from [`Outbound::delivery`].
///
/// Match on it to turn any outbound message into an HTTP message. A message
/// that carries an artifact is a [`Self::Redirect`] or a [`Self::PostForm`],
/// like the message it stands for.
///
/// # Examples
///
/// ```
/// use saml_rs::{Outbound, OutboundDelivery};
///
/// enum Send<'a> {
///     Respond { status: u16, location: Option<&'a str> },
///     PostTo(&'a str),
/// }
///
/// fn send<Message>(outbound: &Outbound<Message>) -> Option<Send<'_>> {
///     match outbound.delivery() {
///         OutboundDelivery::Redirect(url) => Some(Send::Respond {
///             status: 303,
///             location: Some(url),
///         }),
///         OutboundDelivery::PostForm(_) | OutboundDelivery::SoapResponse(_) => Some(Send::Respond {
///             status: 200,
///             location: None,
///         }),
///         OutboundDelivery::SoapRequest(request) => Some(Send::PostTo(request.endpoint().as_str())),
///         _ => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum OutboundDelivery<'a> {
    /// Redirect the browser to this URL, with HTTP 302 or 303.
    Redirect(&'a str),
    /// Send the page of [`PostForm::to_html_document`] so the browser POSTs
    /// the form, for HTTP-POST, SimpleSign, or an artifact delivered in a
    /// form.
    PostForm(&'a PostForm),
    /// POST this SOAP request to its endpoint.
    SoapRequest(&'a SoapRequest),
    /// Return this SOAP response as the body of the HTTP response.
    SoapResponse(&'a SoapResponse),
}

/// Typed outbound browser action, or the SOAP message of a back-channel
/// exchange.
///
/// Send [`Self::headers`] with the HTTP message that carries it.
///
/// A redirect keeps the query of the endpoint and appends the SAML
/// parameters to it. An operation that builds a redirect returns
/// [`SamlError::Invalid`] when the endpoint query already has `SAMLRequest`,
/// `SAMLResponse`, `SAMLart`, `RelayState`, `SigAlg`, `Signature`, or
/// `SAMLEncoding`, matched by decoded name.
///
/// # Examples
///
/// ```
/// use saml_rs::{AuthnRequest, Outbound, StartSso};
/// # use saml_rs::{
/// #     AcsEndpoint, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, MetadataTrustPolicy,
/// #     ServiceProvider, SpConfig, SsoEndpoint,
/// # };
/// #
/// # fn main() -> Result<(), saml_rs::SamlError> {
/// # if cfg!(not(crypto)) { return Ok(()); }
/// # let sp = ServiceProvider::new(
/// #     SpConfig::builder(
/// #         EntityId::try_new("https://sp.example.com/metadata")?,
/// #         AcsEndpoint::post("https://sp.example.com/acs")?,
/// #     )
/// #     .build()?,
/// # );
/// # let idp = IdentityProvider::new(
/// #     IdpConfig::builder(
/// #         EntityId::try_new("https://idp.example.com/metadata")?,
/// #         SsoEndpoint::redirect("https://idp.example.com/sso/redirect")?,
/// #     )
/// #     .sso_endpoint(SsoEndpoint::post("https://idp.example.com/sso/post")?)
/// #     .build()?,
/// # );
/// # let idp = IdpDescriptor::from_metadata_xml(
/// #     EntityId::try_new("https://idp.example.com/metadata")?,
/// #     idp.metadata_xml(),
/// #     MetadataTrustPolicy::Unverified,
/// # )?;
/// let redirect: Outbound<AuthnRequest> = sp.start_sso(&idp, StartSso::redirect())?.outbound;
/// assert!(redirect.redirect_url()?.contains("SAMLRequest="));
///
/// let post = sp.start_sso(&idp, StartSso::post())?.outbound;
/// assert_eq!(post.post_form()?.action().as_str(), "https://idp.example.com/sso/post");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Outbound<Message> {
    id: MessageId,
    relay_state: Option<RelayState>,
    action: OutboundAction,
    session_index: Option<SessionIndex>,
    _message: PhantomData<Message>,
}

impl<Message> Outbound<Message> {
    /// Message ID.
    pub fn id(&self) -> &MessageId {
        &self.id
    }

    /// RelayState parameter, when present.
    pub fn relay_state(&self) -> Option<&RelayState> {
        self.relay_state.as_ref()
    }

    /// How to send this message.
    pub fn delivery(&self) -> OutboundDelivery<'_> {
        match &self.action {
            OutboundAction::Redirect(url) => OutboundDelivery::Redirect(url),
            OutboundAction::Post(form) | OutboundAction::SimpleSignPost(form) => {
                OutboundDelivery::PostForm(form)
            }
            OutboundAction::SoapRequest(request) => OutboundDelivery::SoapRequest(request),
            OutboundAction::SoapResponse(response) => OutboundDelivery::SoapResponse(response),
        }
    }

    /// Redirect URL for Redirect actions, and for an artifact delivered in a
    /// redirect.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::OutboundDeliveryMismatch`] when this action is not
    /// Redirect.
    pub fn redirect_url(&self) -> Result<&str, SamlError> {
        match &self.action {
            OutboundAction::Redirect(url) => Ok(url),
            OutboundAction::Post(_)
            | OutboundAction::SimpleSignPost(_)
            | OutboundAction::SoapRequest(_)
            | OutboundAction::SoapResponse(_) => Err(self.action.delivery_mismatch()),
        }
    }

    /// POST form for POST and SimpleSign actions, and for an artifact
    /// delivered in a form.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::OutboundDeliveryMismatch`] when this action is a
    /// redirect or a SOAP message.
    pub fn post_form(&self) -> Result<&PostForm, SamlError> {
        match &self.action {
            OutboundAction::Post(form) | OutboundAction::SimpleSignPost(form) => Ok(form),
            OutboundAction::Redirect(_)
            | OutboundAction::SoapRequest(_)
            | OutboundAction::SoapResponse(_) => Err(self.action.delivery_mismatch()),
        }
    }

    /// HTTP headers to send with this message.
    ///
    /// A redirect or a POST form, including one that carries an artifact, gets
    /// `Cache-Control: no-cache, no-store` and `Pragma: no-cache`. A SOAP
    /// message gets the headers of [`SoapRequest::headers`] or
    /// [`SoapResponse::headers`]. The slice does not hold `Location`, which is
    /// [`Self::redirect_url`], or the `Content-Type` of the page that renders
    /// [`Self::post_form`].
    pub fn headers(&self) -> &[HttpHeader] {
        match &self.action {
            OutboundAction::Redirect(_)
            | OutboundAction::Post(_)
            | OutboundAction::SimpleSignPost(_) => BROWSER_HEADERS,
            OutboundAction::SoapRequest(request) => request.headers(),
            OutboundAction::SoapResponse(response) => response.headers(),
        }
    }
}

impl Outbound<LogoutRequest> {
    /// SOAP request for a [`crate::LogoutBinding::Soap`] logout.
    ///
    /// POST [`SoapRequest::envelope`] to [`SoapRequest::endpoint`] with
    /// [`SoapRequest::headers`], and pass the SOAP response body to
    /// `finish_slo`.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::OutboundDeliveryMismatch`] for other delivery
    /// actions.
    pub fn soap_request(&self) -> Result<&SoapRequest, SamlError> {
        match &self.action {
            OutboundAction::SoapRequest(request) => Ok(request),
            OutboundAction::Redirect(_)
            | OutboundAction::Post(_)
            | OutboundAction::SimpleSignPost(_)
            | OutboundAction::SoapResponse(_) => Err(self.action.delivery_mismatch()),
        }
    }
}

impl Outbound<LogoutResponse> {
    /// SOAP response that answers a logout request received over SOAP.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::OutboundDeliveryMismatch`] for other delivery
    /// actions.
    pub fn soap_response(&self) -> Result<&SoapResponse, SamlError> {
        match &self.action {
            OutboundAction::SoapResponse(response) => Ok(response),
            OutboundAction::Redirect(_)
            | OutboundAction::Post(_)
            | OutboundAction::SimpleSignPost(_)
            | OutboundAction::SoapRequest(_) => Err(self.action.delivery_mismatch()),
        }
    }
}

impl Outbound<SsoResponse> {
    /// `SessionIndex` this library wrote in the issued assertion's
    /// `AuthnStatement`.
    ///
    /// Record it with the user's session to match the `SessionIndex` of a
    /// later `LogoutRequest`. It is available when the assertion is encrypted
    /// or delivered by artifact. An error response or an IdP without a
    /// Single Logout endpoint has no session index.
    pub fn session_index(&self) -> Option<&SessionIndex> {
        self.session_index.as_ref()
    }

    pub(crate) fn with_session_index(mut self, session_index: Option<SessionIndex>) -> Self {
        self.session_index = session_index;
        self
    }
}

impl<Message> Outbound<Message> {
    pub(crate) fn artifact(
        id: String,
        relay_state: Option<RelayState>,
        acs: &str,
        artifact: &Artifact,
        encoding: ArtifactEncoding,
    ) -> Result<Self, SamlError> {
        let raw_context = BindingContext {
            id,
            context: artifact.as_str().to_string(),
            relay_state: relay_state
                .as_ref()
                .map(|relay_state| relay_state.as_str().to_string()),
            entity_endpoint: acs.to_string(),
            binding: Binding::Artifact,
            request_type: url_params::SAML_ART,
            signature: None,
            sig_alg: None,
        };
        let id = MessageId::try_new(raw_context.id.clone())?;
        let action = match encoding {
            ArtifactEncoding::Url => {
                let query = crate::binding::redirect_binding_query(
                    url_params::SAML_ART,
                    artifact.as_str(),
                    raw_context.relay_state.as_deref(),
                );
                let url = append_redirect_query(acs, &query)?;
                EndpointUrl::try_new(url.clone())?;
                OutboundAction::Redirect(url)
            }
            ArtifactEncoding::Form => {
                OutboundAction::Post(post_form_from_context(&raw_context, None)?)
            }
        };
        Ok(Self {
            id,
            relay_state,
            action,
            session_index: None,
            _message: PhantomData,
        })
    }
}

impl Outbound<AuthnRequest> {
    pub(crate) fn from_context(raw_context: BindingContext) -> Result<Self, SamlError> {
        outbound_from_context(
            raw_context,
            MessageField::Request,
            RelayState::try_new,
            SimpleSignSignature::Optional,
        )
    }
}

impl Outbound<SsoResponse> {
    pub(crate) fn echoing_received_relay_state(
        raw_context: BindingContext,
    ) -> Result<Self, SamlError> {
        if raw_context.binding == Binding::Redirect {
            return Err(SamlError::UnsupportedBinding {
                binding: Binding::Redirect,
            });
        }
        outbound_from_context(
            raw_context,
            MessageField::Response,
            RelayState::received,
            SimpleSignSignature::Required,
        )
    }
}

impl Outbound<LogoutRequest> {
    pub(crate) fn from_context(raw_context: BindingContext) -> Result<Self, SamlError> {
        if raw_context.binding == Binding::Soap {
            validate_context_message_kind(&raw_context, MessageField::Request)?;
            let endpoint = EndpointUrl::try_new(raw_context.entity_endpoint.clone())?;
            let request = SoapRequest::try_new(endpoint, &raw_context.context)?;
            return soap_outbound(raw_context, OutboundAction::SoapRequest(request));
        }
        outbound_from_context(
            raw_context,
            MessageField::Request,
            RelayState::try_new,
            SimpleSignSignature::Required,
        )
    }
}

impl Outbound<LogoutResponse> {
    pub(crate) fn echoing_received_relay_state(
        raw_context: BindingContext,
    ) -> Result<Self, SamlError> {
        Self::logout_response(raw_context, RelayState::received)
    }

    fn logout_response(
        raw_context: BindingContext,
        relay_state: RelayStateConstructor,
    ) -> Result<Self, SamlError> {
        if raw_context.binding == Binding::Soap {
            validate_context_message_kind(&raw_context, MessageField::Response)?;
            let response = SoapResponse::try_new(&raw_context.context)?;
            return soap_outbound(raw_context, OutboundAction::SoapResponse(response));
        }
        outbound_from_context(
            raw_context,
            MessageField::Response,
            relay_state,
            SimpleSignSignature::Required,
        )
    }
}

fn soap_outbound<Message>(
    raw_context: BindingContext,
    action: OutboundAction,
) -> Result<Outbound<Message>, SamlError> {
    if raw_context.relay_state.is_some() {
        return Err(SamlError::Invalid(
            "a SOAP message does not carry RelayState".into(),
        ));
    }
    reject_detached_signature_for_post(&raw_context)?;
    Ok(Outbound {
        id: MessageId::try_new(raw_context.id)?,
        relay_state: None,
        action,
        session_index: None,
        _message: PhantomData,
    })
}

impl Outbound<ManageNameIdRequest> {
    pub(crate) fn from_context(raw_context: BindingContext) -> Result<Self, SamlError> {
        outbound_from_context(
            raw_context,
            MessageField::Request,
            RelayState::try_new,
            SimpleSignSignature::Required,
        )
    }
}

impl Outbound<ManageNameIdResponse> {
    pub(crate) fn echoing_received_relay_state(
        raw_context: BindingContext,
    ) -> Result<Self, SamlError> {
        outbound_from_context(
            raw_context,
            MessageField::Response,
            RelayState::received,
            SimpleSignSignature::Required,
        )
    }
}

#[derive(Clone, Copy)]
enum SimpleSignSignature {
    Required,
    Optional,
}

type RelayStateConstructor = fn(String) -> Result<RelayState, SamlError>;

fn outbound_from_context<Message>(
    raw_context: BindingContext,
    expected_message: MessageField,
    relay_state: RelayStateConstructor,
    simple_sign_signature: SimpleSignSignature,
) -> Result<Outbound<Message>, SamlError> {
    validate_context_message_kind(&raw_context, expected_message)?;
    let id = MessageId::try_new(raw_context.id.clone())?;
    let relay_state = raw_context
        .relay_state
        .clone()
        .map(relay_state)
        .transpose()?;
    let action = match raw_context.binding {
        Binding::Redirect => {
            EndpointUrl::try_new(raw_context.context.clone())?;
            validate_redirect_message_kind(&raw_context.context, expected_message)?;
            OutboundAction::Redirect(raw_context.context)
        }
        Binding::Post => {
            reject_detached_signature_for_post(&raw_context)?;
            let form = post_form_from_context(&raw_context, None)?;
            OutboundAction::Post(form)
        }
        Binding::SimpleSign => {
            let signature = detached_signature_fields(&raw_context, simple_sign_signature)?;
            let form = post_form_from_context(&raw_context, signature)?;
            OutboundAction::SimpleSignPost(form)
        }
        binding @ (Binding::Artifact | Binding::Soap) => {
            return Err(SamlError::UnsupportedBinding { binding });
        }
    };
    Ok(Outbound {
        id,
        relay_state,
        action,
        session_index: None,
        _message: PhantomData,
    })
}

fn validate_context_message_kind(
    context: &BindingContext,
    expected_message: MessageField,
) -> Result<(), SamlError> {
    let expected_name = expected_message.param_name();
    if context.request_type == expected_name {
        return Ok(());
    }
    Err(SamlError::Invalid(format!(
        "outbound context request_type must be {expected_name}"
    )))
}

fn validate_redirect_message_kind(
    raw_url: &str,
    expected_message: MessageField,
) -> Result<(), SamlError> {
    let expected_name = expected_message.param_name();
    let opposite_name = expected_message.opposite_param_name();
    let parsed = url::Url::parse(raw_url).map_err(|err| SamlError::Invalid(err.to_string()))?;
    let (expected_count, opposite_count) =
        parsed
            .query_pairs()
            .fold((0usize, 0usize), |(expected, opposite), (name, _)| {
                if name == expected_name {
                    (expected + 1, opposite)
                } else if name == opposite_name {
                    (expected, opposite + 1)
                } else {
                    (expected, opposite)
                }
            });

    match (expected_count, opposite_count) {
        (1, 0) => Ok(()),
        (0, 0) => Err(SamlError::MissingBindingParameter {
            name: expected_name,
        }),
        (count, 0) if count > 1 => Err(SamlError::DuplicateBindingParameter {
            name: expected_name,
        }),
        (_, _) => Err(SamlError::Invalid(format!(
            "expected Redirect field {expected_name}, found {opposite_name}"
        ))),
    }
}

fn reject_detached_signature_for_post(context: &BindingContext) -> Result<(), SamlError> {
    if context.sig_alg.is_some() || context.signature.is_some() {
        return Err(SamlError::Invalid(
            "POST and SOAP outbound must not carry detached signature fields".into(),
        ));
    }
    Ok(())
}

fn detached_signature_fields(
    context: &BindingContext,
    simple_sign_signature: SimpleSignSignature,
) -> Result<Option<(&str, &str)>, SamlError> {
    match (context.sig_alg.as_deref(), context.signature.as_deref()) {
        (Some(algorithm), Some(signature)) => Ok(Some((algorithm, signature))),
        (None, None) => match simple_sign_signature {
            SimpleSignSignature::Optional => Ok(None),
            SimpleSignSignature::Required => Err(SamlError::Invalid(
                "SimpleSign requires SigAlg and Signature".into(),
            )),
        },
        (Some(_), None) | (None, Some(_)) => Err(SamlError::Invalid(
            "partial detached signature state is invalid".into(),
        )),
    }
}

fn post_form_from_context(
    context: &BindingContext,
    signature_fields: Option<(&str, &str)>,
) -> Result<PostForm, SamlError> {
    let action = EndpointUrl::try_new(context.entity_endpoint.clone())?;
    let mut fields = vec![FormField::new(
        context.request_type,
        context.context.clone(),
    )];
    if let Some(relay_state) = &context.relay_state {
        if !form_submits_unchanged(relay_state) {
            return Err(SamlError::RelayStateNotRepresentable {
                binding: context.binding,
            });
        }
        fields.push(FormField::new("RelayState", relay_state.clone()));
    }
    if let Some((algorithm, signature)) = signature_fields {
        fields.push(FormField::new("SigAlg", algorithm));
        fields.push(FormField::new("Signature", signature));
    }
    Ok(PostForm::new(action, fields))
}
