use crate::constants::{namespace, Binding};
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::flow::{
    correlated_status_message, flow_with_authentication,
    flow_with_expected_recipient_and_signature_evidence, AssertionSignatureRequirement,
    ExpectedMessage, FlowOptions, FlowResult, HttpRequest, MessageWithoutAssertion, Peer,
    ResponseSignatureRequirement, SignatureCheck, SignedMessageDestination,
};
use crate::model::{ClockSkew, Status, StatusMessage};
use crate::soap::{SoapBody, SoapChannel};
use crate::xml::protocol_element::{parse_saml_with_limits, SamlElement};
use crate::xml::status::read_status;
use crate::xml::validate_protocol_profile;
use std::time::SystemTime;

use super::ASYNC_SLO_NAMESPACE;

pub(crate) fn has_async_slo_marker(request: &SamlElement) -> bool {
    request.is(namespace::PROTOCOL, "LogoutRequest")
        && request
            .children
            .iter()
            .filter(|child| child.is(namespace::PROTOCOL, "Extensions"))
            .flat_map(|extensions| &extensions.children)
            .any(|child| child.is(ASYNC_SLO_NAMESPACE, "Asynchronous"))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LogoutFlowValidation<'a> {
    expected_recipient: Option<&'a str>,
    now: SystemTime,
    clock_skew: ClockSkew,
}

impl<'a> LogoutFlowValidation<'a> {
    pub(crate) fn typed(
        expected_recipient: Option<&'a str>,
        now: SystemTime,
        clock_skew: ClockSkew,
    ) -> Self {
        Self {
            expected_recipient,
            now,
            clock_skew,
        }
    }
}

pub(crate) enum LogoutReceipt {
    Browser(Binding),
    Soap(SoapLogoutMessage),
}

pub(crate) struct SoapLogoutMessage {
    channel: SoapChannel,
    envelope: String,
    body: SoapBody,
}

impl LogoutReceipt {
    pub(crate) fn soap(channel: SoapChannel, envelope: String, body: SoapBody) -> Self {
        Self::Soap(SoapLogoutMessage {
            channel,
            envelope,
            body,
        })
    }

    fn decode_as(&self) -> Binding {
        match self {
            Self::Browser(binding) => *binding,
            Self::Soap(_) => Binding::Post,
        }
    }

    fn flow_signature_check(&self) -> SignatureCheck {
        match self {
            Self::Browser(_) => SignatureCheck::Require,
            Self::Soap(_) => SignatureCheck::Skip,
        }
    }

    fn signed_destination(&self) -> SignedMessageDestination {
        match self {
            Self::Browser(_) => SignedMessageDestination::Required,
            Self::Soap(_) => SignedMessageDestination::Optional,
        }
    }

    fn verify_soap_signature(&self, options: &FlowOptions<'_>) -> Result<(), SamlError> {
        let Self::Soap(message) = self else {
            return Ok(());
        };
        crate::schema::document(
            &message.body.xml,
            options.xml_limits,
            options.schema_validator,
        )?;
        validate_protocol_profile(
            &message.body.xml,
            options.message.parser_type(),
            options.xml_limits,
        )?;
        let element = parse_saml_with_limits(&message.body.xml, options.xml_limits)?;
        let signed = element
            .children
            .iter()
            .any(|child| child.is(namespace::DSIG, "Signature"));
        if !signed && !message.channel.authenticates_peer() {
            return Err(SamlError::SignatureMissing);
        }
        message.body.verify_signature_if_present(
            &message.envelope,
            &element,
            options.signing_certs,
            options.hmac_secret,
            options.xml_signatures,
        )
    }
}

pub(crate) fn parse_logout_request_at(
    self_setting: &EntitySetting,
    peer: Peer<'_>,
    receipt: &LogoutReceipt,
    request: &HttpRequest,
    validation: LogoutFlowValidation<'_>,
) -> Result<FlowResult, SamlError> {
    let options = FlowOptions::for_message_without_assertion(
        MessageWithoutAssertion {
            binding: receipt.decode_as(),
            message: ExpectedMessage::LogoutRequest,
            signature_check: receipt.flow_signature_check(),
            now: validation.now,
            clock_skew: validation.clock_skew,
        },
        self_setting,
        peer,
    );
    receipt.verify_soap_signature(&options)?;
    run_logout_flow(
        &options,
        request,
        validation.expected_recipient,
        receipt.signed_destination(),
    )
}

pub(crate) struct ParsedLogoutResponse {
    pub(crate) flow: FlowResult,
    pub(crate) status: Status,
    pub(crate) status_message: Option<StatusMessage>,
}

pub(crate) fn parse_logout_response_at(
    self_setting: &EntitySetting,
    peer: Peer<'_>,
    receipt: &LogoutReceipt,
    request: &HttpRequest,
    request_id: &str,
    validation: LogoutFlowValidation<'_>,
) -> Result<ParsedLogoutResponse, SamlError> {
    if request_id.is_empty() {
        return Err(SamlError::InvalidInResponseTo);
    }
    let options = FlowOptions::for_message_without_assertion(
        MessageWithoutAssertion {
            binding: receipt.decode_as(),
            message: ExpectedMessage::LogoutResponse {
                in_response_to: request_id,
            },
            signature_check: receipt.flow_signature_check(),
            now: validation.now,
            clock_skew: validation.clock_skew,
        },
        self_setting,
        peer,
    );
    receipt.verify_soap_signature(&options)?;
    let flow = run_logout_flow(
        &options,
        request,
        validation.expected_recipient,
        receipt.signed_destination(),
    )?;
    let status = read_status(&flow.saml_content, self_setting.xml_limits)
        .and_then(|status| status.clone().require_success().map(|()| status));
    let status_message = correlated_status_message(
        &flow.saml_content,
        self_setting.xml_limits,
        Some(request_id),
        validation.expected_recipient,
        receipt.signed_destination(),
    );
    match status {
        Ok(status) => Ok(ParsedLogoutResponse {
            flow,
            status,
            status_message,
        }),
        Err(error) => Err(error.with_status_message(status_message)),
    }
}

fn run_logout_flow(
    options: &FlowOptions<'_>,
    request: &HttpRequest,
    expected_recipient: Option<&str>,
    signed_destination: SignedMessageDestination,
) -> Result<FlowResult, SamlError> {
    match expected_recipient {
        Some(expected_recipient) => {
            let result = flow_with_expected_recipient_and_signature_evidence(
                options,
                request,
                expected_recipient,
                AssertionSignatureRequirement::Compatible,
                ResponseSignatureRequirement::Optional,
                signed_destination,
            )?;
            Ok(result.into_parts().0)
        }
        None => Ok(flow_with_authentication(options, request)?.into_flow_result()),
    }
}
