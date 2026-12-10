//! Preflight restrictions and verified-signature profile checks.

use super::{
    allows_canonicalization, allows_digest_method, allows_signature_method, bergshamra_ns,
    reference_target, saml_id_attr, transform_algorithm, BergshamraDocument, BergshamraNodeId,
    SamlError, VerifiedReference, XmlSignatureProfile,
};
use crate::xml::dom;
use bergshamra::c14n::C14nMode;
use bergshamra::xml::NodeKind;
use std::collections::HashSet;

const MAX_SIGNED_INFO_ELEMENTS: usize = 64;
const MAX_SIGNATURES: usize = 16;

fn dsig_algorithm<'a>(
    document: &'a BergshamraDocument<'_>,
    node: BergshamraNodeId,
) -> Option<&'a str> {
    document
        .element(node)
        .and_then(|element| element.get_attribute(bergshamra_ns::attr::ALGORITHM))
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
    optional_dsig_child(document, parent, local_name)?.ok_or(SamlError::SignedReferenceMismatch)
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

/// Check one verifier-accepted signature: its one reference must resolve to
/// the element that contains it, and its methods must be ones `profile`
/// accepts.
///
/// Callers apply this only to a signature that authenticated the message or
/// metadata document being accepted. An invalid, untrusted, or unrelated
/// signature therefore cannot reject it.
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

/// Check that `profile` accepts the canonicalization, signature, and digest
/// methods of `signature`.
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

/// Accept the enveloped-signature transform, optionally followed by one
/// canonicalization transform that `profile` accepts. None of them leaves an
/// element, attribute, or text of the referenced element out of the digest.
fn enforce_reference_transforms(
    document: &BergshamraDocument<'_>,
    reference: BergshamraNodeId,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let transforms = optional_dsig_child(document, reference, bergshamra_ns::node::TRANSFORMS)?
        .ok_or(SamlError::SignedReferenceMismatch)?;
    let mut algorithms = Vec::new();
    // Bergshamra executes every direct child whose local name is
    // `Transform`, including elements outside the XML-DSig namespace, and
    // holds each intermediate result in memory when a transform follows the
    // canonicalization.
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

/// Whether two `ID` or `AssertionID` attributes of `document`, prefixed or
/// not, carry the same value.
fn repeats_saml_id(document: &BergshamraDocument<'_>) -> bool {
    let mut seen = HashSet::new();
    document
        .descendants(document.root())
        .into_iter()
        .filter_map(|node| document.element(node))
        .flat_map(|element| &element.attributes)
        .any(|attribute| {
            attribute.name.prefix.as_deref() != Some("xmlns")
                && saml_id_attr(&attribute.name.local_name)
                && !attribute.value.is_empty()
                && !seen.insert(attribute.value.as_ref())
        })
}

/// Check each signature that the verifier will process before it resolves a
/// reference, runs a transform, or verifies a value.
pub(super) fn preflight_signature_processing(
    document: &BergshamraDocument<'_>,
    selection: SignatureSelection,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    if repeats_saml_id(document) {
        return Err(SamlError::PotentialWrappingAttack);
    }
    let count = match selection {
        SignatureSelection::First => 1,
        SignatureSelection::All => usize::MAX,
    };
    let signatures: Vec<_> = document_signatures(document).take(count).collect();
    // Bergshamra digests every reference of a signature before it checks the
    // signature value.
    if signatures.len() > MAX_SIGNATURES {
        return Err(dom::limit_exceeded("max signatures", MAX_SIGNATURES));
    }
    for signature in signatures {
        for signed_info in document.child_elements_by_name_ns(
            signature,
            bergshamra_ns::DSIG,
            bergshamra_ns::node::SIGNED_INFO,
        ) {
            // Bergshamra canonicalizes the whole `SignedInfo` into memory.
            let elements = 1 + document
                .descendants(signed_info)
                .into_iter()
                .filter(|&node| document.element(node).is_some())
                .count();
            if elements > MAX_SIGNED_INFO_ELEMENTS {
                return Err(dom::limit_exceeded(
                    "max SignedInfo elements",
                    MAX_SIGNED_INFO_ELEMENTS,
                ));
            }
        }
        let parts = signature_parts(document, signature)?;
        let uri = document
            .element(parts.reference)
            .and_then(|element| element.get_attribute(bergshamra_ns::attr::URI))
            .unwrap_or_default();
        reference_target(uri)?;
        enforce_reference_transforms(document, parts.reference, profile)?;
        refuse_signed_info_comments(document, &parts)?;
    }
    Ok(())
}
