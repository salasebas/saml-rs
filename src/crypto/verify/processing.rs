//! Preflight restrictions and verified-signature profile checks.

use super::{
    allows_canonicalization, allows_digest_method, allows_signature_method, bergshamra_ns,
    reference_target, saml_id_attr, transform_algorithm, BergshamraDocument, BergshamraNodeId,
    SamlError, VerifiedReference, XmlSignatureProfile,
};
use crate::xml::dom;
use bergshamra::c14n::C14nMode;
use bergshamra::xml::NodeKind;
use std::collections::{HashMap, HashSet};

const MAX_SIGNED_INFO_ELEMENTS: usize = 64;
const MAX_SIGNATURES: usize = 16;
const MAX_CANONICALIZATION_WORK_PER_ELEMENT: usize = 32;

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
/// canonicalization transform that `profile` accepts, and return that
/// canonicalization transform. None of them leaves an element, attribute, or
/// text of the referenced element out of the digest.
fn enforce_reference_transforms(
    document: &BergshamraDocument<'_>,
    reference: BergshamraNodeId,
    profile: XmlSignatureProfile,
) -> Result<Option<BergshamraNodeId>, SamlError> {
    let transforms = optional_dsig_child(document, reference, bergshamra_ns::node::TRANSFORMS)?
        .ok_or(SamlError::SignedReferenceMismatch)?;
    let mut steps = Vec::new();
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
        steps.push((child, algorithm));
    }
    match steps.as_slice() {
        [(_, transform_algorithm::ENVELOPED_SIGNATURE)] => Ok(None),
        [(_, transform_algorithm::ENVELOPED_SIGNATURE), (canonicalization, algorithm)]
            if *algorithm != transform_algorithm::ENVELOPED_SIGNATURE =>
        {
            Ok(Some(*canonicalization))
        }
        _ => Err(SamlError::SignedReferenceMismatch),
    }
}

/// The prefixes of the `InclusiveNamespaces` `PrefixList` that Bergshamra
/// reads from the children of `method`.
fn prefix_list_len(document: &BergshamraDocument<'_>, method: BergshamraNodeId) -> usize {
    document
        .children_iter(method)
        .filter_map(|child| document.element(child))
        .find_map(|element| {
            (*element.name.local_name == *bergshamra_ns::node::INCLUSIVE_NAMESPACES)
                .then(|| element.get_attribute(bergshamra_ns::attr::PREFIX_LIST))
                .flatten()
        })
        .map_or(0, |list| list.split_whitespace().count())
}

// Bergshamra's inclusive canonicalization copies every namespace binding in
// scope at each element it writes, so one pass costs, for each element, one
// visit, one more for each binding in scope, and one more for each KiB of
// their prefixes and namespace names.
fn inclusive_canonicalization_work(document: &BergshamraDocument<'_>) -> usize {
    let mut in_scope: HashMap<&str, usize> = HashMap::new();
    let mut in_scope_bytes = 0usize;
    let mut visits = 0usize;
    let mut copied_bytes = 0usize;
    let mut open = vec![(document.children_iter(document.root()), Vec::new())];
    while let Some((children, _)) = open.last_mut() {
        let Some(child) = children.next() else {
            if let Some((_, replaced)) = open.pop() {
                for (prefix, previous) in replaced.into_iter().rev() {
                    in_scope_bytes -= rebind(&mut in_scope, prefix, previous).unwrap_or(0);
                    in_scope_bytes += previous.unwrap_or(0);
                }
            }
            continue;
        };
        let Some(element) = document.element(child) else {
            continue;
        };
        let mut replaced = Vec::new();
        for (prefix, uri) in &element.namespace_declarations {
            let binding =
                (!uri.is_empty() || prefix.is_empty()).then_some(prefix.len() + uri.len());
            let previous = rebind(&mut in_scope, prefix, binding);
            in_scope_bytes = in_scope_bytes - previous.unwrap_or(0) + binding.unwrap_or(0);
            replaced.push((prefix.as_ref(), previous));
        }
        visits = visits.saturating_add(1 + in_scope.len());
        copied_bytes = copied_bytes.saturating_add(in_scope_bytes);
        open.push((document.children_iter(child), replaced));
    }
    visits.saturating_add(copied_bytes / 1024)
}

/// Bind `prefix` to a namespace of `bytes`, or unbind it for `None`, and
/// return the bytes of the binding it replaces.
fn rebind<'d>(
    in_scope: &mut HashMap<&'d str, usize>,
    prefix: &'d str,
    bytes: Option<usize>,
) -> Option<usize> {
    match bytes {
        Some(bytes) => in_scope.insert(prefix, bytes),
        None => in_scope.remove(prefix),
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

pub(super) enum SignatureSelection<'a> {
    First,
    All(&'a mut usize),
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
    selection: SignatureSelection<'_>,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    if repeats_saml_id(document) {
        return Err(SamlError::PotentialWrappingAttack);
    }
    let candidates = document_signatures(document);
    let signatures: Vec<_> = match selection {
        SignatureSelection::First => candidates.take(1).collect(),
        SignatureSelection::All(processed) => {
            let remaining = MAX_SIGNATURES - *processed;
            let signatures: Vec<_> = candidates.take(remaining + 1).collect();
            if signatures.len() > remaining {
                return Err(dom::limit_exceeded("max signatures", MAX_SIGNATURES));
            }
            *processed += signatures.len();
            signatures
        }
    };
    let elements = document
        .descendants(document.root())
        .into_iter()
        .filter(|&node| document.element(node).is_some())
        .count();
    let mut inclusive_work = None;
    let mut work = 0usize;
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
        let canonicalization = enforce_reference_transforms(document, parts.reference, profile)?;
        refuse_signed_info_comments(document, &parts)?;
        // A reference without a canonicalization transform is canonicalized
        // with Canonical XML 1.0. Exclusive canonicalization copies each
        // `PrefixList` prefix at each element it writes.
        let exclusive = canonicalization
            .and_then(|node| dsig_algorithm(document, node))
            .and_then(C14nMode::from_uri)
            .is_some_and(|mode| mode.is_exclusive());
        let reference_work = if exclusive {
            elements
        } else {
            *inclusive_work.get_or_insert_with(|| inclusive_canonicalization_work(document))
        };
        let prefixes = prefix_list_len(document, parts.canonicalization)
            + canonicalization.map_or(0, |node| prefix_list_len(document, node));
        work = work
            .saturating_add(reference_work)
            .saturating_add(elements.saturating_mul(prefixes));
    }
    if work > elements.saturating_mul(MAX_CANONICALIZATION_WORK_PER_ELEMENT) {
        return Err(dom::limit_exceeded(
            "max canonicalization work per element",
            MAX_CANONICALIZATION_WORK_PER_ELEMENT,
        ));
    }
    Ok(())
}
