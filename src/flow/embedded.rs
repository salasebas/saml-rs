use super::{
    AssertionSignatureRequirement, FlowOptions, MessageAuthentication, PreparedMessage,
    ResponseSignatureRequirement, VerifiedXmlSignatureEvidence,
};
use std::ops::Range;

use crate::assertion_acceptance::{consumed_assertion, first_login_assertion_xml};
use crate::constants::ParserType;
use crate::crypto::verify::{
    SignatureVerification, VerifiedEmbeddedSignature, VerifiedSignedContent,
};
use crate::encrypted_elements::{decrypt_assertions, encrypted_assertion_key};
use crate::error::SamlError;
use crate::xml::dom::{self, Node};
use crate::xml::fragment::standalone_element;
use crate::xml::signature_placement::saml_signature_candidates;

fn verify_embedded_signature(
    xml: &str,
    opts: &FlowOptions<'_>,
    processed: &mut usize,
) -> Result<SignatureVerification, SamlError> {
    crate::crypto::verify::verify_signatures_detailed_with_profile(
        processed,
        xml,
        opts.signing_certs,
        opts.hmac_secret,
        opts.xml_limits,
        opts.xml_signatures,
    )
}

fn xml_signature_evidence(
    signatures: &[VerifiedEmbeddedSignature],
) -> Vec<VerifiedXmlSignatureEvidence> {
    signatures
        .iter()
        .map(|signature| VerifiedXmlSignatureEvidence {
            algorithm_uri: signature.algorithm_uri().to_string(),
            assertion_directly_covered: signature.assertion_directly_covered(),
            response_covered: signature.response_covered(),
        })
        .collect()
}

fn response_authentication(verified: &VerifiedSignedContent) -> MessageAuthentication {
    if verified.response_covered() {
        MessageAuthentication::Authenticated
    } else {
        MessageAuthentication::Unauthenticated
    }
}

pub(super) fn verify_present_signatures(
    xml: &str,
    root: &Node,
    opts: &FlowOptions<'_>,
    processed: &mut usize,
) -> Result<Vec<VerifiedXmlSignatureEvidence>, SamlError> {
    let signatures = crate::crypto::verify::verify_present_signatures(
        processed,
        xml,
        opts.signing_certs,
        opts.hmac_secret,
        root,
        opts.xml_signatures,
    )?;
    Ok(xml_signature_evidence(&signatures))
}

fn verify_decrypted_assertions(
    response: &str,
    decrypted: &[Range<usize>],
    requirement: AssertionSignatureRequirement,
    opts: &FlowOptions<'_>,
    evidence: &mut Vec<VerifiedXmlSignatureEvidence>,
    processed: &mut usize,
) -> Result<(), SamlError> {
    if decrypted.is_empty() {
        return Ok(());
    }
    let document = dom::parse_document(response, opts.xml_limits)?;
    let consumed_start = consumed_assertion(&document.root).map(|assertion| assertion.start);
    let consumed = decrypted
        .iter()
        .position(|range| Some(range.start) == consumed_start);
    if consumed.is_some() {
        evidence.retain_mut(|signature| {
            signature.assertion_directly_covered = false;
            signature.response_covered
        });
    }
    for (index, range) in decrypted.iter().enumerate() {
        let node = document
            .root
            .children_named("Assertion")
            .find(|assertion| assertion.start == range.start)
            .ok_or(SamlError::AssertionMissing)?;
        let signed = !saml_signature_candidates(node).is_empty();
        let signatures = match (requirement, signed) {
            (AssertionSignatureRequirement::Direct, false) => {
                return Err(SamlError::SignatureMissing);
            }
            (AssertionSignatureRequirement::Direct, true) => {
                let assertion = standalone_element(response, range.start, range.end)?;
                let verified =
                    verify_embedded_signature(&assertion, opts, processed)?.require_verified()?;
                require_direct_assertion_coverage(&verified)?;
                xml_signature_evidence(verified.signatures())
            }
            (AssertionSignatureRequirement::Compatible, false) => Vec::new(),
            (AssertionSignatureRequirement::Compatible, true) => {
                let assertion = standalone_element(response, range.start, range.end)?;
                let standalone = dom::parse_document(&assertion, opts.xml_limits)?;
                verify_present_signatures(&assertion, &standalone.root, opts, processed)?
            }
        };
        if consumed == Some(index) {
            evidence.extend(signatures);
        }
    }
    Ok(())
}

fn require_direct_assertion_coverage(verified: &VerifiedSignedContent) -> Result<(), SamlError> {
    if verified.assertion_directly_covered() {
        Ok(())
    } else {
        Err(SamlError::AssertionSignatureRequired)
    }
}

fn meet_assertion_signature_requirement(
    requirement: AssertionSignatureRequirement,
    verified: &VerifiedSignedContent,
) -> Result<(), SamlError> {
    match requirement {
        AssertionSignatureRequirement::Direct => require_direct_assertion_coverage(verified),
        AssertionSignatureRequirement::Compatible => Ok(()),
    }
}

fn response_signature_is_required(
    requirement: ResponseSignatureRequirement,
    xml: &str,
) -> Result<bool, SamlError> {
    match requirement {
        ResponseSignatureRequirement::Optional => Ok(false),
        ResponseSignatureRequirement::RequiredForEncryptedCbc => {
            crate::crypto::enc::response_uses_cbc_encrypted_assertion(xml)
        }
        ResponseSignatureRequirement::Required => Ok(true),
    }
}

pub(super) fn prepare_after_detached_signature<'a>(
    xml: String,
    root: &'a Node,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
) -> Result<PreparedMessage<'a>, SamlError> {
    let signed_request =
        parser_type == ParserType::SamlRequest && !saml_signature_candidates(root).is_empty();
    let direct_assertion_signature = parser_type == ParserType::SamlResponse
        && assertion_signature == AssertionSignatureRequirement::Direct;
    if signed_request || direct_assertion_signature {
        return verify_and_prepare(
            xml,
            root,
            parser_type,
            opts,
            assertion_signature,
            ResponseSignatureRequirement::Optional,
        );
    }
    if parser_type != ParserType::SamlResponse {
        return Ok(PreparedMessage::received(xml, root, parser_type));
    }
    let mut processed = 0;
    let mut verified_xml_signatures = verify_present_signatures(&xml, root, opts, &mut processed)?;
    let Some(key) = encrypted_assertion_key(root, parser_type, opts) else {
        return Ok(PreparedMessage {
            verified_xml_signatures,
            ..PreparedMessage::received(xml, root, parser_type)
        });
    };
    let (saml_content, assertions) = decrypt_assertions(&xml, key, parser_type, opts)?;
    let assertion = first_login_assertion_xml(&saml_content, opts.xml_limits)?;
    verify_decrypted_assertions(
        &saml_content,
        &assertions,
        assertion_signature,
        opts,
        &mut verified_xml_signatures,
        &mut processed,
    )?;
    Ok(PreparedMessage {
        received_root: None,
        saml_content,
        assertion,
        authentication: MessageAuthentication::Authenticated,
        verified_xml_signatures,
    })
}

pub(super) fn verify_and_prepare<'a>(
    xml: String,
    root: &'a Node,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
    response_signature: ResponseSignatureRequirement,
) -> Result<PreparedMessage<'a>, SamlError> {
    let mut processed = 0;
    let verification = crate::crypto::verify::verify_signatures_in_document(
        &mut processed,
        &xml,
        root,
        opts.signing_certs,
        opts.hmac_secret,
        opts.xml_signatures,
    )?;
    let response_signature_required = response_signature_is_required(response_signature, &xml)?;
    let key = encrypted_assertion_key(root, parser_type, opts);
    let verified = match (verification, key) {
        (SignatureVerification::Verified(verified), Some(key)) if verified.response_covered() => {
            return prepare_verified_then_decrypted(
                &xml,
                &verified,
                root,
                key,
                opts,
                assertion_signature,
                &mut processed,
            );
        }
        (_, Some(key)) if !response_signature_required => {
            return prepare_decrypted_then_verified(
                &xml,
                key,
                opts,
                assertion_signature,
                &mut processed,
            );
        }
        (verification, _) => verification.require_verified()?,
    };
    if response_signature_required && !verified.response_covered() {
        return Err(SamlError::SignedReferenceMismatch);
    }
    prepare_verified(xml, root, verified, parser_type, assertion_signature)
}

fn prepare_decrypted_then_verified(
    xml: &str,
    key: &str,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
    processed: &mut usize,
) -> Result<PreparedMessage<'static>, SamlError> {
    let (content, _) = decrypt_assertions(xml, key, ParserType::SamlResponse, opts)?;
    let verified = verify_embedded_signature(&content, opts, processed)?.require_verified()?;
    meet_assertion_signature_requirement(assertion_signature, &verified)?;
    Ok(PreparedMessage {
        received_root: None,
        saml_content: content,
        verified_xml_signatures: xml_signature_evidence(verified.signatures()),
        assertion: Some(verified.into_content()),
        authentication: MessageAuthentication::Unauthenticated,
    })
}

fn prepare_verified_then_decrypted(
    xml: &str,
    verified: &VerifiedSignedContent,
    root: &Node,
    key: &str,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
    processed: &mut usize,
) -> Result<PreparedMessage<'static>, SamlError> {
    let (content, assertions) = decrypt_assertions(xml, key, ParserType::SamlResponse, opts)?;
    let assertion = first_login_assertion_xml(&content, opts.xml_limits)?;
    if root.child_named("Assertion").is_some() {
        meet_assertion_signature_requirement(assertion_signature, verified)?;
    }
    let mut verified_xml_signatures = xml_signature_evidence(verified.signatures());
    verify_decrypted_assertions(
        &content,
        &assertions,
        assertion_signature,
        opts,
        &mut verified_xml_signatures,
        processed,
    )?;
    Ok(PreparedMessage {
        received_root: None,
        assertion,
        saml_content: content,
        authentication: response_authentication(verified),
        verified_xml_signatures,
    })
}

fn prepare_verified<'a>(
    xml: String,
    root: &'a Node,
    verified: VerifiedSignedContent,
    parser_type: ParserType,
    assertion_signature: AssertionSignatureRequirement,
) -> Result<PreparedMessage<'a>, SamlError> {
    meet_assertion_signature_requirement(assertion_signature, &verified)?;
    let verified_xml_signatures = xml_signature_evidence(verified.signatures());
    match parser_type {
        ParserType::SamlResponse => Ok(PreparedMessage {
            received_root: Some(root),
            saml_content: xml,
            authentication: response_authentication(&verified),
            assertion: Some(verified.into_content()),
            verified_xml_signatures,
        }),
        ParserType::SamlRequest
        | ParserType::LogoutRequest
        | ParserType::LogoutResponse
        | ParserType::ManageNameIdRequest
        | ParserType::ManageNameIdResponse => Ok(PreparedMessage {
            received_root: None,
            saml_content: verified.into_content(),
            assertion: None,
            authentication: MessageAuthentication::Authenticated,
            verified_xml_signatures,
        }),
    }
}
