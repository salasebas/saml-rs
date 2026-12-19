use crate::constants::{namespace, transform_algorithm};
use crate::error::SamlError;
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::protocol_element::SamlElement;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MetadataSignatureTransforms {
    Profile,
    AllowInclusiveCanonicalization,
}

pub(crate) enum MetadataSignatureScope {
    Root,
    RootAndMembers,
}

pub(super) fn import_signatures(
    root: &SamlElement,
    transforms: MetadataSignatureTransforms,
    scope: MetadataSignatureScope,
) -> Result<Vec<(&SamlElement, &SamlElement)>, SamlError> {
    if !is_metadata_root(root) {
        return Ok(Vec::new());
    }
    let mut signatures = Vec::new();
    let mut pending = vec![root];
    while let Some(owner) = pending.pop() {
        let mut signed = false;
        for child in &owner.children {
            if child.is(namespace::DSIG, "Signature") {
                if signed || contains_signature_object(child) {
                    return Err(SamlError::SignedReferenceMismatch);
                }
                ensure_signature_shape(owner, child, transforms)?;
                signatures.push((owner, child));
                signed = true;
            } else if matches!(scope, MetadataSignatureScope::RootAndMembers)
                && owner.is(namespace::METADATA, "EntitiesDescriptor")
                && (child.is(namespace::METADATA, "EntityDescriptor")
                    || child.is(namespace::METADATA, "EntitiesDescriptor"))
            {
                pending.push(child);
            }
        }
        if signed && owner.start != root.start {
            if !owner.is(namespace::METADATA, "EntityDescriptor") {
                return Err(SamlError::SignedReferenceMismatch);
            }
            if owner
                .attr("entityID")
                .is_none_or(|id| id.chars().all(is_xml_whitespace_char))
            {
                return Err(SamlError::MissingMetadata("entityID".into()));
            }
        }
    }
    signatures.sort_unstable_by_key(|(_, signature)| signature.start);
    let count = root
        .descendants()
        .filter(|element| element.is(namespace::DSIG, "Signature"))
        .count();
    if signatures.len() != count
        || signatures
            .first()
            .is_some_and(|(owner, _)| owner.start != root.start)
    {
        return Err(SamlError::SignedReferenceMismatch);
    }
    Ok(signatures)
}

fn ensure_signature_shape(
    root: &SamlElement,
    signature: &SamlElement,
    transforms: MetadataSignatureTransforms,
) -> Result<(), SamlError> {
    let Some(identifier) = root.attr("ID").filter(|identifier| !identifier.is_empty()) else {
        return Err(SamlError::SignedReferenceMismatch);
    };
    let references = signature_references(signature);
    let [reference] = references.as_slice() else {
        return Err(SamlError::SignedReferenceMismatch);
    };
    let expected_uri = format!("#{identifier}");
    if reference.attr("URI") != Some(expected_uri.as_str()) {
        return Err(SamlError::SignedReferenceMismatch);
    }
    let algorithms = transform_algorithms(reference)?;
    if !algorithms.contains(&transform_algorithm::ENVELOPED_SIGNATURE) {
        return Err(SamlError::SignedReferenceMismatch);
    }
    if algorithms
        .iter()
        .any(|algorithm| !allowed_transform(algorithm, transforms))
    {
        return Err(SamlError::SignedReferenceMismatch);
    }
    Ok(())
}

fn is_metadata_root(root: &SamlElement) -> bool {
    matches!(
        root.local_name.as_str(),
        "EntityDescriptor" | "EntitiesDescriptor"
    )
}

fn profile_transform(algorithm: &str) -> bool {
    matches!(
        algorithm,
        transform_algorithm::ENVELOPED_SIGNATURE
            | transform_algorithm::EXC_C14N
            | transform_algorithm::EXC_C14N_WITH_COMMENTS
    )
}

fn allowed_transform(algorithm: &str, transforms: MetadataSignatureTransforms) -> bool {
    if profile_transform(algorithm) {
        return true;
    }
    transforms == MetadataSignatureTransforms::AllowInclusiveCanonicalization
        && matches!(
            algorithm,
            INCLUSIVE_C14N_10
                | INCLUSIVE_C14N_10_WITH_COMMENTS
                | INCLUSIVE_C14N_11
                | INCLUSIVE_C14N_11_WITH_COMMENTS
        )
}

const INCLUSIVE_C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const INCLUSIVE_C14N_10_WITH_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
const INCLUSIVE_C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
const INCLUSIVE_C14N_11_WITH_COMMENTS: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";

fn signature_references(signature: &SamlElement) -> Vec<&SamlElement> {
    signature
        .children_named("SignedInfo")
        .flat_map(|signed_info| signed_info.children_named("Reference"))
        .collect()
}

fn transform_algorithms(reference: &SamlElement) -> Result<Vec<&str>, SamlError> {
    let mut algorithms = Vec::new();
    for transforms in reference.children_named("Transforms") {
        for transform in transforms.children_named("Transform") {
            match transform.attr("Algorithm") {
                Some(algorithm) if !algorithm.is_empty() => algorithms.push(algorithm),
                _ => return Err(SamlError::SignedReferenceMismatch),
            }
        }
    }
    Ok(algorithms)
}

fn contains_signature_object(element: &SamlElement) -> bool {
    element
        .descendants()
        .skip(1)
        .any(|descendant| descendant.is(namespace::DSIG, "Object"))
}
