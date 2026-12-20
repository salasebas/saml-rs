use super::{
    AssertionSignatureRequirement, FlowOptions, MessageAuthentication, PreparedMessage,
    ResponseSignatureRequirement, VerifiedXmlSignatureEvidence,
};

use crate::assertion_acceptance::{consumed_assertion, selected_assertion_range};
use crate::constants::ParserType;
use crate::crypto::verify::{
    SignatureSource, SignatureVerification, VerifiedEmbeddedSignature, VerifiedSignedContent,
};
use crate::encrypted_elements::{decrypt_assertions, should_decrypt_assertions, DecryptedResponse};
use crate::error::SamlError;
use crate::xml::dom::{self, QualifiedElement as Node};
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
    response: &DecryptedResponse,
    requirement: AssertionSignatureRequirement,
    opts: &FlowOptions<'_>,
    evidence: &mut Vec<VerifiedXmlSignatureEvidence>,
    processed: &mut usize,
) -> Result<(), SamlError> {
    let root = &response.root;
    let decrypted = &response.assertions;
    let consumed_start = consumed_assertion(root).map(|assertion| assertion.start);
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
        let node = root
            .children_named("Assertion")
            .find(|assertion| assertion.start == range.start)
            .ok_or(SamlError::AssertionMissing)?;
        let signed = saml_signature_candidates(node).next().is_some();
        let signatures = match (requirement, signed) {
            (AssertionSignatureRequirement::Direct, false) => {
                return Err(SamlError::SignatureMissing);
            }
            (AssertionSignatureRequirement::Direct, true) => {
                let assertion = standalone_element(&response.xml, range.start, range.end)?;
                let verified =
                    verify_embedded_signature(&assertion, opts, processed)?.require_verified()?;
                require_direct_assertion_coverage(&verified)?;
                xml_signature_evidence(verified.signatures())
            }
            (AssertionSignatureRequirement::Compatible, false) => Vec::new(),
            (AssertionSignatureRequirement::Compatible, true) => {
                let assertion = standalone_element(&response.xml, range.start, range.end)?;
                let standalone = dom::parse_qualified_document(&assertion, opts.xml_limits)?;
                verify_present_signatures(&assertion, &standalone, opts, processed)?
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
    source: &mut SignatureSource<'_>,
) -> Result<bool, SamlError> {
    match requirement {
        ResponseSignatureRequirement::Optional => Ok(false),
        ResponseSignatureRequirement::RequiredForEncryptedCbc => {
            crate::crypto::enc::response_uses_cbc_encrypted_assertion(source.document()?)
        }
        ResponseSignatureRequirement::Required => Ok(true),
    }
}

pub(super) fn prepare_after_detached_signature(
    xml: String,
    root: Node,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
) -> Result<PreparedMessage, SamlError> {
    let signed_request =
        parser_type == ParserType::SamlRequest && saml_signature_candidates(&root).next().is_some();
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
            MessageAuthentication::Authenticated,
        );
    }
    if parser_type != ParserType::SamlResponse {
        return Ok(PreparedMessage::received(xml, root, parser_type));
    }
    let mut processed = 0;
    let mut verified_xml_signatures = verify_present_signatures(&xml, &root, opts, &mut processed)?;
    if !should_decrypt_assertions(&root, parser_type, opts) {
        return Ok(PreparedMessage {
            verified_xml_signatures,
            ..PreparedMessage::received(xml, root, parser_type)
        });
    }
    drop(root);
    let response = decrypt_assertions(
        SignatureSource::new(&xml),
        parser_type,
        MessageAuthentication::Authenticated,
        opts,
    )?;
    let assertion = selected_assertion_range(&response.root);
    verify_decrypted_assertions(
        &response,
        assertion_signature,
        opts,
        &mut verified_xml_signatures,
        &mut processed,
    )?;
    Ok(PreparedMessage {
        root: Some(response.root),
        decryption_work: response.work,
        encrypted_elements: None,
        saml_content: response.xml,
        assertion,
        authentication: MessageAuthentication::Authenticated,
        verified_xml_signatures,
    })
}

pub(super) fn verify_and_prepare(
    xml: String,
    root: Node,
    parser_type: ParserType,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
    response_signature: ResponseSignatureRequirement,
    detached: MessageAuthentication,
) -> Result<PreparedMessage, SamlError> {
    let mut processed = 0;
    let mut source = SignatureSource::new(&xml);
    let verification = crate::crypto::verify::verify_signatures_in_document(
        &mut processed,
        &mut source,
        &root,
        opts.signing_certs,
        opts.hmac_secret,
        opts.xml_signatures,
    )?;
    let response_signature_required =
        response_signature_is_required(response_signature, &mut source)?;
    let decrypt = should_decrypt_assertions(&root, parser_type, opts);
    let verified = match (verification, decrypt) {
        (SignatureVerification::Verified(verified), true) if verified.response_covered() => {
            return prepare_verified_then_decrypted(
                source,
                &verified,
                root,
                opts,
                assertion_signature,
                &mut processed,
            );
        }
        (_, true) if !response_signature_required => {
            drop(root);
            return prepare_decrypted_then_verified(
                source,
                detached,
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
    let encrypted_elements = if parser_type == ParserType::SamlResponse
        && !opts.decryption_keys.is_empty()
        && !opts.assertion_elements.is_selected()
    {
        Some(crate::crypto::enc::carries_encrypted_assertion_elements(
            source.document()?,
        )?)
    } else {
        None
    };
    drop(source);
    prepare_verified(
        xml,
        root,
        verified,
        parser_type,
        assertion_signature,
        encrypted_elements,
    )
}

fn prepare_decrypted_then_verified(
    source: SignatureSource<'_>,
    detached: MessageAuthentication,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
    processed: &mut usize,
) -> Result<PreparedMessage, SamlError> {
    let response = decrypt_assertions(source, ParserType::SamlResponse, detached, opts)?;
    let verified = crate::crypto::verify::verify_signatures_in_document(
        processed,
        &mut SignatureSource::new(&response.xml),
        &response.root,
        opts.signing_certs,
        opts.hmac_secret,
        opts.xml_signatures,
    )?
    .require_verified()?;
    meet_assertion_signature_requirement(assertion_signature, &verified)?;
    Ok(PreparedMessage {
        root: Some(response.root),
        decryption_work: response.work,
        encrypted_elements: None,
        saml_content: response.xml,
        verified_xml_signatures: xml_signature_evidence(verified.signatures()),
        assertion: Some(verified.into_content_range()),
        authentication: MessageAuthentication::Unauthenticated,
    })
}

fn prepare_verified_then_decrypted(
    source: SignatureSource<'_>,
    verified: &VerifiedSignedContent,
    root: Node,
    opts: &FlowOptions<'_>,
    assertion_signature: AssertionSignatureRequirement,
    processed: &mut usize,
) -> Result<PreparedMessage, SamlError> {
    let has_plaintext_assertion = root.child_named("Assertion").is_some();
    drop(root);
    let response = decrypt_assertions(
        source,
        ParserType::SamlResponse,
        response_authentication(verified),
        opts,
    )?;
    let assertion = selected_assertion_range(&response.root);
    if has_plaintext_assertion {
        meet_assertion_signature_requirement(assertion_signature, verified)?;
    }
    let mut verified_xml_signatures = xml_signature_evidence(verified.signatures());
    verify_decrypted_assertions(
        &response,
        assertion_signature,
        opts,
        &mut verified_xml_signatures,
        processed,
    )?;
    Ok(PreparedMessage {
        root: Some(response.root),
        decryption_work: response.work,
        encrypted_elements: None,
        assertion,
        saml_content: response.xml,
        authentication: response_authentication(verified),
        verified_xml_signatures,
    })
}

fn prepare_verified(
    xml: String,
    root: Node,
    verified: VerifiedSignedContent,
    parser_type: ParserType,
    assertion_signature: AssertionSignatureRequirement,
    encrypted_elements: Option<bool>,
) -> Result<PreparedMessage, SamlError> {
    meet_assertion_signature_requirement(assertion_signature, &verified)?;
    let verified_xml_signatures = xml_signature_evidence(verified.signatures());
    match parser_type {
        ParserType::SamlResponse => Ok(PreparedMessage {
            root: Some(root),
            encrypted_elements,
            decryption_work: 0,
            saml_content: xml,
            authentication: response_authentication(&verified),
            assertion: Some(verified.into_content_range()),
            verified_xml_signatures,
        }),
        ParserType::SamlRequest
        | ParserType::LogoutRequest
        | ParserType::LogoutResponse
        | ParserType::ManageNameIdRequest
        | ParserType::ManageNameIdResponse => {
            let content = verified.into_content_range();
            let (saml_content, root) = if content == (0..xml.len()) {
                (xml, Some(root))
            } else {
                (xml[content].to_owned(), None)
            };
            Ok(PreparedMessage {
                root,
                encrypted_elements: None,
                decryption_work: 0,
                saml_content,
                assertion: None,
                authentication: MessageAuthentication::Authenticated,
                verified_xml_signatures,
            })
        }
    }
}
