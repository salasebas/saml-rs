use super::response_issuer::validate_response_issuer;
use super::{
    correlated_status_message, signature_is_present, uses_detached_signature,
    validate_in_response_to, validate_message_destination, verify_and_prepare, verify_detached,
    verify_present_signatures, AssertionSignatureRequirement, FlowOptions, HttpRequest,
    MessageAuthentication, PreparedMessage, ResponseSignatureRequirement, SignatureCheck,
    SignedMessageDestination,
};
use crate::constants::{Binding, ParserType};
use crate::error::SamlError;
use crate::model::StatusMessage;
use crate::xml::{extract::extract_from_root, fields};

pub(super) fn validate_error_response(
    opts: &FlowOptions<'_>,
    request: &HttpRequest,
    binding: Binding,
    xml: String,
    root: crate::xml::dom::QualifiedElement,
    expected_recipient: Option<&str>,
    signed_destination: SignedMessageDestination,
) -> Result<Option<StatusMessage>, SamlError> {
    let prepared = verify_present_signature(opts, request, binding, xml, root)?;
    let root = prepared.root.ok_or(SamlError::AssertionMissing)?;
    let xml = &prepared.saml_content;
    let authentication = prepared.authentication;
    validate_response_issuer(opts.from_issuer.as_str(), &root)?;
    let extracted = extract_from_root(
        xml,
        &root,
        None,
        fields::LOGIN_ERROR_RESPONSE_FIELDS,
        opts.xml_limits,
    )?;
    if let Some(actual) = extracted.get_str(fields::response::IN_RESPONSE_TO) {
        validate_in_response_to(Some(actual), opts.message.request_id())?;
    }
    validate_message_destination(
        ParserType::SamlResponse,
        &extracted,
        expected_recipient,
        authentication,
        signed_destination,
    )?;
    if authentication == MessageAuthentication::Authenticated && expected_recipient.is_some() {
        return Ok(correlated_status_message(
            root,
            opts.message.request_id(),
            expected_recipient,
            signed_destination,
        ));
    }
    Ok(None)
}

fn verify_present_signature(
    opts: &FlowOptions<'_>,
    request: &HttpRequest,
    binding: Binding,
    xml: String,
    root: crate::xml::dom::QualifiedElement,
) -> Result<PreparedMessage, SamlError> {
    let verify = match opts.signature_check {
        SignatureCheck::Skip => false,
        SignatureCheck::VerifyIfPresent | SignatureCheck::Require => {
            signature_is_present(binding, request, &root)
        }
    };
    if !verify {
        return Ok(PreparedMessage::received(
            xml,
            root,
            ParserType::SamlResponse,
        ));
    }
    if uses_detached_signature(binding, request) {
        verify_detached(binding, ParserType::SamlResponse, request, opts, &xml)?;
        verify_present_signatures(&xml, &root, opts, &mut 0)?;
        return Ok(PreparedMessage {
            authentication: MessageAuthentication::Authenticated,
            ..PreparedMessage::received(xml, root, ParserType::SamlResponse)
        });
    }
    let mut signature_only = opts.clone();
    signature_only.decryption_keys = &[];
    verify_and_prepare(
        xml,
        root,
        ParserType::SamlResponse,
        &signature_only,
        AssertionSignatureRequirement::Compatible,
        ResponseSignatureRequirement::Optional,
        MessageAuthentication::Unauthenticated,
    )
}
