use super::{
    allows_canonicalization, allows_digest_method, allows_signature_method, bergshamra_ns,
    reference_target, BergshamraDocument, BergshamraNodeId, DsigContext, SamlError,
    SignatureFailure, SignatureVerificationReason, VerifiedReference, VerifyResult,
    XmlSignatureProfile,
};
use crate::constants::transform_algorithm;
use crate::crypto::signature_profile::{
    provider_computes_digest, provider_verifies_signature_method,
};
use bergshamra::c14n::C14nMode;
use bergshamra::core::algorithm;
use bergshamra::dsig::verify::verify_all_document_with_source;
use bergshamra::xml::NodeKind;

pub(super) fn exactly_one_dsig_child(
    document: &BergshamraDocument<'_>,
    parent: BergshamraNodeId,
    local_name: &str,
) -> Option<BergshamraNodeId> {
    let mut children = document
        .child_elements_by_name_ns(parent, bergshamra_ns::DSIG, local_name)
        .into_iter();
    let only = children.next()?;
    children.next().is_none().then_some(only)
}

pub(super) fn authn_request_signature_result<'a>(
    document: &BergshamraDocument<'_>,
    results: &'a [VerifyResult],
) -> Option<(BergshamraNodeId, &'a VerifyResult)> {
    let signature = exactly_one_dsig_child(
        document,
        document.document_element()?,
        bergshamra_ns::node::SIGNATURE,
    )?;
    // `verify_all_document_with_source` returns one result per `ds:Signature`
    // element, in document order.
    document_signatures(document)
        .zip(results)
        .find(|(node, result)| {
            *node == signature
                && match result {
                    VerifyResult::Valid { signature_node, .. } => *signature_node == signature,
                    VerifyResult::Invalid { .. } => true,
                }
        })
}

/// Bergshamra checks every `Reference` digest before `SignatureValue` and
/// reports a digest mismatch only as `VerifyResult::Invalid` text with this
/// prefix.
const REFERENCE_DIGEST_FAILURE: &str = "Reference digest failed";

pub(super) fn invalid_signature(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
    invalid_reason: &str,
) -> Result<SignatureFailure, SamlError> {
    if invalid_reason.starts_with(REFERENCE_DIGEST_FAILURE) {
        return Ok(SignatureFailure::Invalid(
            SignatureVerificationReason::ReferenceDigest,
        ));
    }
    failed_signature(document, signature)
}

pub(super) fn failed_signature(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
) -> Result<SignatureFailure, SamlError> {
    Ok(if uses_unimplemented_algorithm(document, signature)? {
        SignatureFailure::AlgorithmUnsupported
    } else {
        SignatureFailure::Invalid(SignatureVerificationReason::XmlSignature)
    })
}

fn uses_unimplemented_algorithm(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
) -> Result<bool, SamlError> {
    // Read the elements Bergshamra verifies with: the first `SignedInfo`, its
    // first `SignatureMethod`, and the first `DigestMethod` of each `Reference`.
    let Some(signed_info) = document.first_child_element_by_name_ns(
        signature,
        bergshamra_ns::DSIG,
        bergshamra_ns::node::SIGNED_INFO,
    ) else {
        return Ok(false);
    };
    let algorithm = |parent, local_name| {
        document
            .first_child_element_by_name_ns(parent, bergshamra_ns::DSIG, local_name)
            .and_then(|method| dsig_algorithm(document, method))
    };
    if let Some(method) = algorithm(signed_info, bergshamra_ns::node::SIGNATURE_METHOD) {
        if !provider_verifies_signature_method(method)? {
            return Ok(true);
        }
    }
    for reference in document.child_elements_by_name_ns(
        signed_info,
        bergshamra_ns::DSIG,
        bergshamra_ns::node::REFERENCE,
    ) {
        if let Some(digest) = algorithm(reference, bergshamra_ns::node::DIGEST_METHOD) {
            if !provider_computes_digest(digest)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn dsig_algorithm<'a>(
    document: &'a BergshamraDocument<'_>,
    node: BergshamraNodeId,
) -> Option<&'a str> {
    document
        .element(node)
        .and_then(|element| element.get_attribute(bergshamra_ns::attr::ALGORITHM))
}

pub(super) fn verify_all_signatures(
    context: &DsigContext,
    document: &BergshamraDocument<'_>,
    xml: &str,
    profile: XmlSignatureProfile,
) -> Result<Vec<VerifyResult>, SamlError> {
    preflight_signature_processing(document, SignatureSelection::All, profile)?;
    // `verify_all` returns an `Err` only for a failure of the whole document,
    // such as an identifier that two elements share. It reports a signature it
    // cannot check as `Invalid`.
    let mut results =
        verify_all_document_with_source(context, document, Some(xml)).map_err(|_| {
            SamlError::SignatureVerification {
                reason: SignatureVerificationReason::XmlSignature,
            }
        })?;
    for result in &mut results {
        enforce_hmac_truncation_minimum(document, result);
    }
    Ok(results)
}

pub(super) fn enforce_hmac_truncation_minimum(
    document: &BergshamraDocument<'_>,
    result: &mut VerifyResult,
) {
    if let VerifyResult::Valid { signature_node, .. } = result {
        if let Some(reason) = invalid_hmac_truncation(document, *signature_node) {
            *result = VerifyResult::Invalid { reason };
        }
    }
}

fn invalid_hmac_truncation(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
) -> Option<String> {
    // Match the first namespaced children and first text or CDATA node read by Bergshamra.
    let signed_info = document.first_child_element_by_name_ns(
        signature,
        bergshamra_ns::DSIG,
        bergshamra_ns::node::SIGNED_INFO,
    )?;
    let method = document.first_child_element_by_name_ns(
        signed_info,
        bergshamra_ns::DSIG,
        bergshamra_ns::node::SIGNATURE_METHOD,
    )?;
    let minimum_bits = match dsig_algorithm(document, method)? {
        algorithm::HMAC_SHA384 => 192,
        algorithm::HMAC_SHA512 => 256,
        _ => return None, // Bergshamra's 160-bit floor covers the other supported HMAC algorithms.
    };
    let length = document.first_child_element_by_name_ns(
        method,
        bergshamra_ns::DSIG,
        bergshamra_ns::node::HMAC_OUTPUT_LENGTH,
    )?;
    match document
        .element_text(length)
        .and_then(|text| text.trim().parse::<usize>().ok())
    {
        Some(bits) if bits >= minimum_bits => None,
        Some(bits) => Some(format!(
            "HMACOutputLength {bits} bits is below minimum {minimum_bits} bits"
        )),
        None => Some("invalid HMACOutputLength value".to_owned()),
    }
}

struct SignatureParts {
    signed_info: BergshamraNodeId,
    canonicalization: BergshamraNodeId,
    signature_method: BergshamraNodeId,
    reference: BergshamraNodeId,
    digest_method: BergshamraNodeId,
}

fn only_dsig_child(
    document: &BergshamraDocument<'_>,
    parent: BergshamraNodeId,
    local_name: &str,
) -> Result<BergshamraNodeId, SamlError> {
    exactly_one_dsig_child(document, parent, local_name).ok_or(SamlError::SignedReferenceMismatch)
}

fn optional_dsig_child(
    document: &BergshamraDocument<'_>,
    parent: BergshamraNodeId,
    local_name: &str,
) -> Result<Option<BergshamraNodeId>, SamlError> {
    let mut children = document
        .child_elements_by_name_ns(parent, bergshamra_ns::DSIG, local_name)
        .into_iter();
    let first = children.next();
    match children.next() {
        Some(_) => Err(SamlError::SignedReferenceMismatch),
        None => Ok(first),
    }
}

// Bergshamra reads the first of each repeated child and every `Reference`.
// Each child below occurs once in the XML-DSig schema, so refusing a repeat
// keeps every check of this crate on the child that Bergshamra uses.
fn signature_parts(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
) -> Result<SignatureParts, SamlError> {
    let signed_info = only_dsig_child(document, signature, bergshamra_ns::node::SIGNED_INFO)?;
    only_dsig_child(document, signature, bergshamra_ns::node::SIGNATURE_VALUE)?;
    optional_dsig_child(document, signature, bergshamra_ns::node::KEY_INFO)?;
    if !document
        .child_elements_by_name_ns(signature, bergshamra_ns::DSIG, bergshamra_ns::node::OBJECT)
        .is_empty()
    {
        return Err(SamlError::SignedReferenceMismatch);
    }
    let canonicalization = only_dsig_child(
        document,
        signed_info,
        bergshamra_ns::node::CANONICALIZATION_METHOD,
    )?;
    let signature_method =
        only_dsig_child(document, signed_info, bergshamra_ns::node::SIGNATURE_METHOD)?;
    optional_dsig_child(
        document,
        signature_method,
        bergshamra_ns::node::HMAC_OUTPUT_LENGTH,
    )?;
    let reference = only_dsig_child(document, signed_info, bergshamra_ns::node::REFERENCE)?;
    let digest_method = only_dsig_child(document, reference, bergshamra_ns::node::DIGEST_METHOD)?;
    only_dsig_child(document, reference, bergshamra_ns::node::DIGEST_VALUE)?;
    Ok(SignatureParts {
        signed_info,
        canonicalization,
        signature_method,
        reference,
        digest_method,
    })
}

fn reference_uri<'a>(document: &'a BergshamraDocument<'_>, reference: BergshamraNodeId) -> &'a str {
    document
        .element(reference)
        .and_then(|element| element.get_attribute(bergshamra_ns::attr::URI))
        .unwrap_or_default()
}

pub(super) fn enforce_profile_on_verified_signature(
    document: &BergshamraDocument<'_>,
    signature_node: BergshamraNodeId,
    references: &[VerifiedReference],
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let [reference] = references else {
        return Err(SamlError::SignedReferenceMismatch);
    };
    if reference.resolved_node.is_none()
        || reference.resolved_node != document.parent(signature_node)
    {
        return Err(SamlError::SignedReferenceMismatch);
    }
    enforce_profile_algorithms(document, signature_node, profile)
}

pub(super) fn enforce_profile_algorithms(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let parts = signature_parts(document, signature)?;
    let allowed = |node, allows: fn(XmlSignatureProfile, &str) -> bool| {
        dsig_algorithm(document, node).is_some_and(|algorithm| allows(profile, algorithm))
    };
    if allowed(parts.canonicalization, allows_canonicalization)
        && allowed(parts.signature_method, allows_signature_method)
        && allowed(parts.digest_method, allows_digest_method)
    {
        Ok(())
    } else {
        Err(SamlError::AlgorithmUnsupported)
    }
}

pub(super) fn enforce_message_signature_reference(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
    id: &str,
) -> Result<(), SamlError> {
    let reference = signature_parts(document, signature)?.reference;
    if reference_uri(document, reference).strip_prefix('#') == Some(id) {
        Ok(())
    } else {
        Err(SamlError::SignedReferenceMismatch)
    }
}

fn enforce_reference_transforms(
    document: &BergshamraDocument<'_>,
    reference: BergshamraNodeId,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let transforms = optional_dsig_child(document, reference, bergshamra_ns::node::TRANSFORMS)?
        .ok_or(SamlError::SignedReferenceMismatch)?;
    let mut algorithms = Vec::new();
    // Bergshamra executes every direct child whose local name is
    // `Transform`, including elements outside the XML-DSig namespace.
    for child in document.children_iter(transforms) {
        let Some(element) = document.element(child) else {
            continue;
        };
        let algorithm = element
            .matches_name_ns(bergshamra_ns::DSIG, bergshamra_ns::node::TRANSFORM)
            .then(|| element.get_attribute(bergshamra_ns::attr::ALGORITHM))
            .flatten()
            .filter(|&algorithm| {
                algorithm == transform_algorithm::ENVELOPED_SIGNATURE
                    || allows_canonicalization(profile, algorithm)
            })
            .ok_or(SamlError::AlgorithmUnsupported)?;
        algorithms.push(algorithm);
    }
    match algorithms.as_slice() {
        [transform_algorithm::ENVELOPED_SIGNATURE] => Ok(()),
        [transform_algorithm::ENVELOPED_SIGNATURE, canonicalization]
            if *canonicalization != transform_algorithm::ENVELOPED_SIGNATURE =>
        {
            Ok(())
        }
        _ => Err(SamlError::SignedReferenceMismatch),
    }
}

#[derive(Clone, Copy)]
pub(super) enum SignatureSelection {
    First,
    All,
}

pub(super) fn document_signatures<'a>(
    document: &'a BergshamraDocument<'_>,
) -> impl Iterator<Item = BergshamraNodeId> + 'a {
    document
        .descendants(document.root())
        .into_iter()
        .filter(|node| {
            document.element(*node).is_some_and(|element| {
                element.matches_name_ns(bergshamra_ns::DSIG, bergshamra_ns::node::SIGNATURE)
            })
        })
}

pub(super) fn preflight_signature_processing(
    document: &BergshamraDocument<'_>,
    selection: SignatureSelection,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let count = match selection {
        SignatureSelection::First => 1,
        SignatureSelection::All => usize::MAX,
    };
    for signature in document_signatures(document).take(count) {
        let parts = signature_parts(document, signature)?;
        reference_target(reference_uri(document, parts.reference))?;
        enforce_reference_transforms(document, parts.reference, profile)?;
        refuse_signed_info_comments(document, &parts)?;
    }
    Ok(())
}

// Bergshamra canonicalizes `SignedInfo` without comments, whatever its
// `CanonicalizationMethod` says.
fn refuse_signed_info_comments(
    document: &BergshamraDocument<'_>,
    parts: &SignatureParts,
) -> Result<(), SamlError> {
    let with_comments = dsig_algorithm(document, parts.canonicalization)
        .and_then(C14nMode::from_uri)
        .is_some_and(|mode| mode.with_comments());
    let has_comment = || {
        document
            .descendants(parts.signed_info)
            .into_iter()
            .any(|node| matches!(document.node_kind(node), Some(NodeKind::Comment(_))))
    };
    if with_comments && has_comment() {
        Err(SamlError::SignedReferenceMismatch)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bergshamra::core::algorithm::{HMAC_SHA384, HMAC_SHA512};

    #[test]
    fn hmac_truncation_uses_the_minimum_for_each_signature_method(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for (method, bits, expected_valid) in [
            (HMAC_SHA384, Some(184), false),
            (HMAC_SHA384, Some(192), true),
            (HMAC_SHA512, Some(248), false),
            (HMAC_SHA512, Some(256), true),
            (HMAC_SHA512, None, true),
        ] {
            let length = bits.map_or_else(String::new, |bits| {
                format!("<ds:HMACOutputLength>{bits}</ds:HMACOutputLength>")
            });
            let xml = format!(
                r#"<ds:Signature xmlns:ds="{dsig}"><ds:SignedInfo><ds:SignatureMethod Algorithm="{method}">{length}</ds:SignatureMethod></ds:SignedInfo></ds:Signature>"#,
                dsig = bergshamra_ns::DSIG,
            );
            let document = uppsala::parse(&xml)?;
            let mut result = VerifyResult::Valid {
                signature_node: document.document_element().ok_or("missing Signature")?,
                references: Vec::new(),
                key_info: bergshamra::VerifiedKeyInfo {
                    algorithm: "HMAC".into(),
                    key_name: None,
                    x509_chain: Vec::new(),
                },
            };
            enforce_hmac_truncation_minimum(&document, &mut result);
            assert_eq!(
                matches!(result, VerifyResult::Valid { .. }),
                expected_valid,
                "{method}, {bits:?}: {result:?}"
            );
        }
        Ok(())
    }
}
