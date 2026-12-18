use super::document::parse_document;
use super::keys::{load_certificate, load_hmac_secret};
use super::response_root::root_uses_protocol_response_rules;
use super::signature_profile::{
    allows_canonicalization, allows_digest_method, allows_signature_method, check_verification_key,
};
use crate::assertion_acceptance::consumed_assertion;
use crate::config::{HmacSecret, XmlSignatureProfile};
use crate::error::{ReferenceResolutionReason, SamlError, SignatureVerificationReason};
use crate::xml::dom::{self, Attribute, Element, Node, XmlLimits};
use crate::xml::signature_placement::saml_signature_candidates;
use bergshamra::core::ns as bergshamra_ns;
use bergshamra::dsig::verify::{verify_document, verify_document_with_source};
use bergshamra::xml::{Document as BergshamraDocument, NodeId as BergshamraNodeId};
use bergshamra::{DsigContext, KeysManager, VerifiedReference, VerifyResult};
use std::collections::HashSet;

mod processing;
#[cfg(test)]
use processing::enforce_profile_algorithms;
use processing::{
    authn_request_signature_result, document_signatures, enforce_hmac_truncation_minimum,
    enforce_message_signature_reference, enforce_profile_on_verified_signature,
    exactly_one_dsig_child, failed_signature, invalid_signature, preflight_signature_processing,
    verify_all_signatures, SignatureSelection,
};

fn wrapping_detected<N, A: Attribute>(root: &Element<N, A>) -> bool {
    for assertion in root.children_named("Assertion") {
        for subject in assertion.children_named("Subject") {
            for sc in subject.children_named("SubjectConfirmation") {
                for scd in sc.children_named("SubjectConfirmationData") {
                    if scd.descendants().skip(1).any(|element| {
                        matches!(element.local_name.as_str(), "Assertion" | "Signature")
                    }) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

const SAML_ID_ATTRIBUTES: [&str; 2] = ["ID", "AssertionID"];

fn saml_ids<N, A: Attribute>(root: &Element<N, A>) -> impl Iterator<Item = &str> {
    root.descendants()
        .flat_map(|element| element.attrs.iter())
        .map(Attribute::parts)
        .filter(|(_, name, _)| SAML_ID_ATTRIBUTES.contains(name))
        .map(|(_, _, value)| value)
}

fn duplicate_saml_id<'a>(ids: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut seen = HashSet::new();
    ids.into_iter()
        .filter(|id| !id.is_empty())
        .find(|id| !seen.insert(*id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedTarget {
    id: String,
    start: usize,
}

fn reference_resolution(reason: ReferenceResolutionReason) -> SamlError {
    SamlError::ReferenceResolution { reason }
}

fn reference_target(uri: &str) -> Result<&str, SamlError> {
    if is_external_reference(uri) {
        return Err(reference_resolution(
            ReferenceResolutionReason::ExternalReference,
        ));
    }
    match uri.strip_prefix('#') {
        Some(id) if !id.is_empty() && !id.starts_with("xpointer(") => Ok(id),
        Some(_) | None => Err(reference_resolution(
            ReferenceResolutionReason::UnsupportedReferenceUri,
        )),
    }
}

fn verified_targets(
    document: &BergshamraDocument<'_>,
    references: &[VerifiedReference],
) -> Result<Vec<VerifiedTarget>, SamlError> {
    if references.is_empty() {
        return Err(reference_resolution(
            ReferenceResolutionReason::MissingSignatureReference,
        ));
    }

    let mut targets = Vec::with_capacity(references.len());
    for reference in references {
        if is_external_reference(&reference.uri) {
            return Err(reference_resolution(
                ReferenceResolutionReason::ExternalReference,
            ));
        }
        if !reference.digest_verified {
            return Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::ReferenceDigest,
            });
        }
        let id = reference_target(&reference.uri)?;
        let start = reference
            .resolved_node
            .and_then(|node| document.node_range(node))
            .map(|range| range.start)
            .ok_or_else(|| reference_resolution(ReferenceResolutionReason::UnresolvedReference))?;
        targets.push(VerifiedTarget {
            id: id.to_string(),
            start,
        });
    }
    Ok(targets)
}

fn node_saml_id<N, A: Attribute>(node: &Element<N, A>) -> Option<&str> {
    node.attr("ID").or_else(|| node.attr("AssertionID"))
}

fn target_matches_node<N, A: Attribute>(targets: &[VerifiedTarget], node: &Element<N, A>) -> bool {
    targets
        .iter()
        .any(|target| target.start == node.start && node_saml_id(node) == Some(target.id.as_str()))
}

fn verified_content_not_covered() -> SamlError {
    SamlError::SignedReferenceMismatch
}

fn covered_root<'a, N, A: Attribute>(
    root: &'a Element<N, A>,
    targets: &[VerifiedTarget],
) -> Result<&'a Element<N, A>, SamlError> {
    if target_matches_node(targets, root) {
        return Ok(root);
    }
    Err(verified_content_not_covered())
}

fn direct_assertions_covered<N, A: Attribute>(
    root: &Element<N, A>,
    targets: &[VerifiedTarget],
) -> bool {
    let mut assertions = root.children_named("Assertion").peekable();
    assertions.peek().is_some()
        && assertions.all(|assertion| target_matches_node(targets, assertion))
}

fn covered_content<'a, N, A: Attribute>(
    root: &'a Element<N, A>,
    targets: &[VerifiedTarget],
    protocol_response: bool,
) -> Result<&'a Element<N, A>, SamlError> {
    if protocol_response && root.child_named("Assertion").is_some() {
        if !target_matches_node(targets, root) && !direct_assertions_covered(root, targets) {
            if root.children_named("Assertion").nth(1).is_some() {
                return Err(SamlError::PotentialWrappingAttack);
            }
            return Err(verified_content_not_covered());
        }
        return consumed_assertion(root).ok_or_else(verified_content_not_covered);
    }
    covered_root(root, targets)
}

fn assertion_is_directly_covered<N, A: Attribute>(
    root: &Element<N, A>,
    targets: &[VerifiedTarget],
    protocol_response: bool,
) -> bool {
    if root.local_name == "Assertion" {
        return target_matches_node(targets, root);
    }
    protocol_response && direct_assertions_covered(root, targets)
}

fn targets_cover_direct_assertion<N, A: Attribute>(
    document: &BergshamraDocument<'_>,
    root: &Element<N, A>,
    targets: &[VerifiedTarget],
) -> bool {
    let Some(root_id) = document.document_element() else {
        return false;
    };
    let Some(root_element) = document.element(root_id) else {
        return false;
    };
    if root_element.matches_name_ns(crate::constants::namespace::ASSERTION, "Assertion") {
        return target_matches_node(targets, root);
    }
    root_element.matches_name_ns(crate::constants::namespace::PROTOCOL, "Response")
        && root.children_named("Assertion").any(|assertion| {
            target_matches_node(targets, assertion)
                && child_assertion_at(document, root_id, assertion.start).is_some()
        })
}

fn verified_signature_algorithm(
    document: &BergshamraDocument<'_>,
    signature_node: BergshamraNodeId,
) -> Result<String, SamlError> {
    let signed_info = document
        .first_child_element_by_name_ns(
            signature_node,
            bergshamra_ns::DSIG,
            bergshamra_ns::node::SIGNED_INFO,
        )
        .ok_or_else(|| SamlError::crypto("verified signature is missing SignedInfo"))?;
    let signature_method = document
        .first_child_element_by_name_ns(
            signed_info,
            bergshamra_ns::DSIG,
            bergshamra_ns::node::SIGNATURE_METHOD,
        )
        .ok_or_else(|| SamlError::crypto("verified signature is missing SignatureMethod"))?;
    document
        .element(signature_method)
        .and_then(|element| element.get_attribute(bergshamra_ns::attr::ALGORITHM))
        .filter(|algorithm| !algorithm.is_empty())
        .map(str::to_string)
        .ok_or_else(|| SamlError::crypto("verified signature is missing SignatureMethod Algorithm"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedEmbeddedSignature {
    algorithm_uri: String,
    assertion_directly_covered: bool,
    response_covered: bool,
}

impl VerifiedEmbeddedSignature {
    pub(crate) fn algorithm_uri(&self) -> &str {
        &self.algorithm_uri
    }

    pub(crate) fn assertion_directly_covered(&self) -> bool {
        self.assertion_directly_covered
    }

    pub(crate) fn response_covered(&self) -> bool {
        self.response_covered
    }
}

fn child_assertion_at(
    document: &BergshamraDocument<'_>,
    response: BergshamraNodeId,
    start: usize,
) -> Option<BergshamraNodeId> {
    document.children_iter(response).find(|child| {
        document.element(*child).is_some_and(|element| {
            element.matches_name_ns(crate::constants::namespace::ASSERTION, "Assertion")
        }) && document
            .node_range(*child)
            .is_some_and(|range| range.start == start)
    })
}

fn verified_embedded_signature<N, A: Attribute>(
    document: &BergshamraDocument<'_>,
    signature_node: BergshamraNodeId,
    targets: &[VerifiedTarget],
    root: &Element<N, A>,
    consumed_assertion: Option<&Element<N, A>>,
) -> Result<Option<VerifiedEmbeddedSignature>, SamlError> {
    let Some(root_id) = document.document_element() else {
        return Ok(None);
    };
    let root_element = document
        .element(root_id)
        .ok_or_else(|| SamlError::crypto("verified document root is not an element"))?;

    let response_covered = root_element
        .matches_name_ns(crate::constants::namespace::PROTOCOL, "Response")
        && target_matches_node(targets, root);
    let assertion_directly_covered =
        if root_element.matches_name_ns(crate::constants::namespace::ASSERTION, "Assertion") {
            target_matches_node(targets, root)
        } else if root_element.matches_name_ns(crate::constants::namespace::PROTOCOL, "Response") {
            consumed_assertion.is_some_and(|consumed| {
                child_assertion_at(document, root_id, consumed.start).is_some()
                    && target_matches_node(targets, consumed)
            })
        } else {
            false
        };

    if !response_covered && !assertion_directly_covered {
        return Ok(None);
    }
    Ok(Some(VerifiedEmbeddedSignature {
        algorithm_uri: verified_signature_algorithm(document, signature_node)?,
        assertion_directly_covered,
        response_covered,
    }))
}

fn is_external_reference(uri: &str) -> bool {
    !uri.is_empty() && !uri.starts_with('#')
}

#[cfg(test)]
pub(crate) fn verify_signature(
    xml: &str,
    metadata_certs: &[String],
) -> Result<(bool, Option<String>), SamlError> {
    verify_signature_with_limits(xml, metadata_certs, XmlLimits::default())
}

struct PreparedSignatureVerification<'a, N, A> {
    root: &'a Element<N, A>,
    protocol_response: bool,
    context: DsigContext,
}

pub(crate) fn metadata_verification_context(
    metadata_certs: &[String],
    hmac_secret: Option<&HmacSecret>,
    profile: XmlSignatureProfile,
) -> Result<DsigContext, SamlError> {
    let mut manager = KeysManager::new();
    let mut key_load_error = None;
    for certificate in metadata_certs {
        let key = load_certificate(certificate)
            .and_then(|key| check_verification_key(profile, &key).map(|()| key));
        match key {
            Ok(key) => manager.add_key(key),
            Err(error) => {
                key_load_error.get_or_insert(error);
            }
        }
    }
    if let Some(secret) = hmac_secret {
        manager.add_key(load_hmac_secret(secret)?);
    }
    if manager.is_empty() {
        return Err(key_load_error.unwrap_or(SamlError::NoTrustedCertificate));
    }
    // Metadata keys are the only verification keys. Inline KeyInfo is not
    // imported; it only ranks which trusted key is tried first.
    // `with_insecure(true)` skips X.509 chain and time checks only; signature,
    // digest, reference, duplicate-ID, and XSW checks stay on. Do not replace
    // this with `DsigContext::new_permissive()`.
    Ok(DsigContext::new(manager)
        .with_trusted_keys_only(true)
        .with_strict_verification(true)
        .with_require_reference_digests(true)
        .with_hmac_min_out_len(160)
        .with_insecure(true))
}

fn prepare_signature_verification<'a, N, A: Attribute>(
    xml: &str,
    root: &'a Element<N, A>,
    metadata_certs: &[String],
    hmac_secret: Option<&HmacSecret>,
    profile: XmlSignatureProfile,
) -> Result<Option<PreparedSignatureVerification<'a, N, A>>, SamlError> {
    let protocol_response = root_uses_protocol_response_rules(xml)?;
    if protocol_response && wrapping_detected(root) {
        return Err(SamlError::PotentialWrappingAttack);
    }
    if duplicate_saml_id(saml_ids(root)).is_some() {
        return Err(SamlError::PotentialWrappingAttack);
    }

    if saml_signature_candidates(root).next().is_none() {
        return Ok(None);
    }

    super::provider::ensure_crypto_provider_initialized()?;
    let context = metadata_verification_context(metadata_certs, hmac_secret, profile)?;
    Ok(Some(PreparedSignatureVerification {
        root,
        protocol_response,
        context,
    }))
}

#[cfg(test)]
pub(crate) fn verify_signature_with_limits(
    xml: &str,
    metadata_certs: &[String],
    limits: XmlLimits,
) -> Result<(bool, Option<String>), SamlError> {
    verify_first_signature_in_document(
        xml,
        dom::parse_document(xml, limits)?,
        metadata_certs,
        XmlSignatureProfile::AllowWeakAlgorithms,
    )
}

fn verify_first_signature_in_document(
    xml: &str,
    document: dom::Document,
    metadata_certs: &[String],
    profile: XmlSignatureProfile,
) -> Result<(bool, Option<String>), SamlError> {
    let Some(prepared) =
        prepare_signature_verification(xml, &document.root, metadata_certs, None, profile)?
    else {
        return Ok((false, None));
    };
    let root = prepared.root;
    let document = parse_document(xml)?;
    preflight_signature_processing(&document, SignatureSelection::First, profile)?;
    let Some(signature) = document_signatures(&document).next() else {
        return Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::XmlSignature,
        });
    };
    let mut result = match verify_document_with_source(&prepared.context, &document, Some(xml)) {
        Ok(result) => result,
        Err(_) => return Err(failed_signature(&document, signature)?.into()),
    };
    enforce_hmac_truncation_minimum(&document, &mut result);
    match result {
        VerifyResult::Valid {
            signature_node,
            references,
            ..
        } => {
            enforce_profile_on_verified_signature(&document, signature_node, &references, profile)?;
            let targets = verified_targets(&document, &references)?;
            let node = covered_content(root, &targets, prepared.protocol_response)?;
            Ok((true, Some(xml[node.start..node.end].to_string())))
        }
        VerifyResult::Invalid { reason } => {
            Err(invalid_signature(&document, signature, &reason)?.into())
        }
    }
}

fn reject_present_signature_that_does_not_verify<N, A: Attribute>(
    prepared: &PreparedSignatureVerification<'_, N, A>,
    document: &BergshamraDocument<'_>,
    results: &[VerifyResult],
) -> Result<(), SamlError> {
    let root = prepared.root;
    let response_or_assertion = root.local_name == "Assertion" || root.local_name == "Response";
    if !response_or_assertion {
        return Ok(());
    }
    let placed: Vec<usize> = saml_signature_candidates(root)
        .map(|signature| signature.start)
        .collect();
    let signatures = document_signatures(document);
    let placed_signature_failure = signatures.zip(results).find_map(|(signature, result)| {
        let VerifyResult::Invalid { reason } = result else {
            return None;
        };
        document
            .node_range(signature)
            .is_some_and(|range| placed.contains(&range.start))
            .then_some((signature, reason))
    });
    if let Some((signature, reason)) = placed_signature_failure {
        return Err(invalid_signature(document, signature, reason)?.into());
    }
    Ok(())
}

pub(crate) fn verify_present_signatures<N, A: Attribute>(
    processed: &mut usize,
    xml: &str,
    metadata_certs: &[String],
    hmac_secret: Option<&HmacSecret>,
    root: &Element<N, A>,
    profile: XmlSignatureProfile,
) -> Result<Vec<VerifiedEmbeddedSignature>, SamlError> {
    if saml_signature_candidates(root).next().is_none() {
        return Ok(Vec::new());
    }
    let Some(prepared) =
        prepare_signature_verification(xml, root, metadata_certs, hmac_secret, profile)?
    else {
        return Ok(Vec::new());
    };
    let document = parse_document(xml)?;
    let results = verify_all_signatures(&prepared.context, &document, xml, profile, processed)?;
    let (_, signatures) = verified_coverage(&prepared, &document, &results, profile)?;
    Ok(signatures)
}

fn soap_document(
    envelope: &str,
    message_start: usize,
) -> Result<(BergshamraDocument<'_>, BergshamraNodeId), SamlError> {
    let mut document = parse_document(envelope)?;
    let root = document
        .document_element()
        .ok_or_else(verified_content_not_covered)?;
    let body = document
        .first_child_element_by_name_ns(root, crate::soap::SOAP_NAMESPACE, "Body")
        .ok_or_else(verified_content_not_covered)?;
    let message = document
        .children_iter(body)
        .find(|node| {
            document
                .node_range(*node)
                .is_some_and(|range| range.start == message_start)
        })
        .ok_or_else(verified_content_not_covered)?;
    // Bergshamra selects the first signature in document order. Detaching the
    // SOAP header preserves the signed message and its canonicalization context.
    if let Some(header) =
        document.first_child_element_by_name_ns(root, crate::soap::SOAP_NAMESPACE, "Header")
    {
        document.detach(header);
    }
    let ids = document
        .descendants(document.root())
        .into_iter()
        .filter_map(|node| document.element(node))
        .flat_map(|element| &element.attributes)
        .filter(|attribute| SAML_ID_ATTRIBUTES.contains(&attribute.name.local_name.as_ref()))
        .map(|attribute| attribute.value.as_ref());
    if duplicate_saml_id(ids).is_some() {
        return Err(SamlError::PotentialWrappingAttack);
    }
    Ok((document, message))
}

pub(crate) fn verify_query_signatures(
    envelope: &str,
    message_start: usize,
    response_id: Option<&str>,
    assertion_id: Option<&str>,
    keys: &[String],
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let (document, response) = soap_document(envelope, message_start)?;
    let mut expected = Vec::new();
    let mut require_signature = |parent, id| {
        let signature = exactly_one_dsig_child(&document, parent, bergshamra_ns::node::SIGNATURE)
            .ok_or_else(verified_content_not_covered)?;
        enforce_message_signature_reference(&document, signature, id)?;
        expected.push(signature);
        Ok::<_, SamlError>(())
    };
    if let Some(id) = response_id {
        require_signature(response, id)?;
    }
    if let Some(id) = assertion_id {
        let assertion = document
            .first_child_element_by_name_ns(
                response,
                crate::constants::namespace::ASSERTION,
                "Assertion",
            )
            .ok_or_else(verified_content_not_covered)?;
        require_signature(assertion, id)?;
    }
    if !document_signatures(&document).eq(expected.iter().copied()) {
        return Err(SamlError::SignedReferenceMismatch);
    }
    super::provider::ensure_crypto_provider_initialized()?;
    let context = metadata_verification_context(keys, None, profile)?;
    let results = verify_all_signatures(&context, &document, envelope, profile, &mut 0)?;
    if results.len() != expected.len() {
        return Err(SamlError::SignedReferenceMismatch);
    }
    for (signature, result) in expected.into_iter().zip(results) {
        check_soap_signature(&document, signature, result, profile)?;
    }
    Ok(())
}

pub(crate) fn verify_soap_body_signature(
    envelope: &str,
    message_start: usize,
    id: &str,
    metadata_certs: &[String],
    hmac_secret: Option<&HmacSecret>,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let (document, message) = soap_document(envelope, message_start)?;
    let signature = exactly_one_dsig_child(&document, message, bergshamra_ns::node::SIGNATURE)
        .filter(|&signature| document_signatures(&document).next() == Some(signature))
        .ok_or_else(verified_content_not_covered)?;
    enforce_message_signature_reference(&document, signature, id)?;
    preflight_signature_processing(&document, SignatureSelection::First, profile)?;

    super::provider::ensure_crypto_provider_initialized()?;
    let context = metadata_verification_context(metadata_certs, hmac_secret, profile)?;
    let mut result = match verify_document(&context, &document) {
        Ok(result) => result,
        Err(_) => return Err(failed_signature(&document, signature)?.into()),
    };
    enforce_hmac_truncation_minimum(&document, &mut result);
    check_soap_signature(&document, signature, result, profile)
}

fn check_soap_signature(
    document: &BergshamraDocument<'_>,
    signature: BergshamraNodeId,
    result: VerifyResult,
    profile: XmlSignatureProfile,
) -> Result<(), SamlError> {
    let references = match result {
        VerifyResult::Valid {
            signature_node,
            references,
            ..
        } => {
            if signature_node != signature {
                return Err(SamlError::SignedReferenceMismatch);
            }
            references
        }
        VerifyResult::Invalid { reason } => {
            return Err(invalid_signature(document, signature, &reason)?.into())
        }
    };
    if references
        .iter()
        .any(|reference| !reference.digest_verified)
    {
        return Err(SamlError::SignatureVerification {
            reason: SignatureVerificationReason::ReferenceDigest,
        });
    }
    enforce_profile_on_verified_signature(document, signature, &references, profile)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignatureVerification {
    Absent,
    Unverified(SignatureFailure),
    Verified(VerifiedSignedContent),
}

impl SignatureVerification {
    pub(crate) fn require_verified(self) -> Result<VerifiedSignedContent, SamlError> {
        match self {
            Self::Verified(verified) => Ok(verified),
            Self::Absent => Err(SamlError::SignatureMissing),
            Self::Unverified(failure) => Err(failure.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureFailure {
    Invalid(SignatureVerificationReason),
    AlgorithmUnsupported,
}

impl From<SignatureFailure> for SamlError {
    fn from(failure: SignatureFailure) -> Self {
        match failure {
            SignatureFailure::Invalid(reason) => Self::SignatureVerification { reason },
            SignatureFailure::AlgorithmUnsupported => Self::AlgorithmUnsupported,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedSignedContent {
    content: std::ops::Range<usize>,
    assertion_directly_covered: bool,
    response_covered: bool,
    signatures: Vec<VerifiedEmbeddedSignature>,
}

impl VerifiedSignedContent {
    pub(crate) fn into_content_range(self) -> std::ops::Range<usize> {
        self.content
    }

    pub(crate) fn assertion_directly_covered(&self) -> bool {
        self.assertion_directly_covered
    }

    pub(crate) fn response_covered(&self) -> bool {
        self.response_covered
    }

    pub(crate) fn signatures(&self) -> &[VerifiedEmbeddedSignature] {
        &self.signatures
    }
}

pub(crate) struct SignatureSource<'a> {
    xml: &'a str,
    parsed: Option<BergshamraDocument<'a>>,
}

impl<'a> SignatureSource<'a> {
    pub(crate) fn new(xml: &'a str) -> Self {
        Self { xml, parsed: None }
    }

    pub(crate) fn document(&mut self) -> Result<&BergshamraDocument<'a>, SamlError> {
        match &mut self.parsed {
            Some(document) => Ok(document),
            empty @ None => Ok(empty.insert(parse_document(self.xml)?)),
        }
    }
}

pub(crate) fn verify_signatures_detailed_with_profile(
    processed: &mut usize,
    xml: &str,
    metadata_certs: &[String],
    hmac_secret: Option<&HmacSecret>,
    limits: XmlLimits,
    profile: XmlSignatureProfile,
) -> Result<SignatureVerification, SamlError> {
    let document = dom::parse_document(xml, limits)?;
    verify_signatures_in_document(
        processed,
        &mut SignatureSource::new(xml),
        &document.root,
        metadata_certs,
        hmac_secret,
        profile,
    )
}

pub(crate) fn verify_signatures_in_document<N, A: Attribute>(
    processed: &mut usize,
    source: &mut SignatureSource<'_>,
    root: &Element<N, A>,
    metadata_certs: &[String],
    hmac_secret: Option<&HmacSecret>,
    profile: XmlSignatureProfile,
) -> Result<SignatureVerification, SamlError> {
    let xml = source.xml;
    let Some(prepared) =
        prepare_signature_verification(xml, root, metadata_certs, hmac_secret, profile)?
    else {
        return Ok(SignatureVerification::Absent);
    };
    let document = source.document()?;
    let results = verify_all_signatures(&prepared.context, document, xml, profile, processed)?;
    let xml_signature_failure =
        SignatureFailure::Invalid(SignatureVerificationReason::XmlSignature);
    let (results, first_signature_failure) = if root.local_name == "AuthnRequest" {
        match authn_request_signature_result(document, &results) {
            Some((_, signature @ VerifyResult::Valid { .. })) => {
                (std::slice::from_ref(signature), None)
            }
            Some((signature, VerifyResult::Invalid { reason })) => {
                return Ok(SignatureVerification::Unverified(invalid_signature(
                    document, signature, reason,
                )?));
            }
            None => return Ok(SignatureVerification::Unverified(xml_signature_failure)),
        }
    } else {
        let first_signature_failure = match document_signatures(document).zip(&results).next() {
            Some((_, VerifyResult::Valid { .. })) => None,
            Some((signature, VerifyResult::Invalid { reason })) => {
                Some(invalid_signature(document, signature, reason)?)
            }
            None => Some(xml_signature_failure),
        };
        (results.as_slice(), first_signature_failure)
    };
    let (targets, signatures) = verified_coverage(&prepared, document, results, profile)?;
    if let Some(failure) = first_signature_failure {
        return Ok(SignatureVerification::Unverified(failure));
    }
    if targets.is_empty() {
        return Ok(SignatureVerification::Unverified(xml_signature_failure));
    }
    let protocol_response = prepared.protocol_response;
    let assertion_directly_covered =
        assertion_is_directly_covered(root, &targets, protocol_response);
    let response_covered = protocol_response && target_matches_node(&targets, root);
    let node = covered_content(root, &targets, protocol_response)?;
    Ok(SignatureVerification::Verified(VerifiedSignedContent {
        content: node.start..node.end,
        assertion_directly_covered,
        response_covered,
        signatures,
    }))
}

fn verified_coverage<N, A: Attribute>(
    prepared: &PreparedSignatureVerification<'_, N, A>,
    document: &BergshamraDocument<'_>,
    results: &[VerifyResult],
    profile: XmlSignatureProfile,
) -> Result<(Vec<VerifiedTarget>, Vec<VerifiedEmbeddedSignature>), SamlError> {
    reject_present_signature_that_does_not_verify(prepared, document, results)?;
    let root = prepared.root;
    let protocol_response = prepared.protocol_response;
    let consumed = consumed_assertion(root);
    let mut targets = Vec::new();
    let mut verified_embedded_signatures = Vec::new();
    for result in results {
        match result {
            VerifyResult::Valid {
                signature_node,
                references,
                ..
            } => {
                let signature_targets = verified_targets(document, references)?;
                let signature = verified_embedded_signature(
                    document,
                    *signature_node,
                    &signature_targets,
                    root,
                    consumed,
                )?;
                if signature.is_some()
                    || targets_cover_direct_assertion(document, root, &signature_targets)
                    || covered_content(root, &signature_targets, protocol_response).is_ok()
                {
                    enforce_profile_on_verified_signature(
                        document,
                        *signature_node,
                        references,
                        profile,
                    )?;
                }
                verified_embedded_signatures.extend(signature);
                targets.extend(signature_targets);
            }
            VerifyResult::Invalid { .. } => {}
        }
    }
    Ok((targets, verified_embedded_signatures))
}

pub(crate) fn verify_aggregate_signatures(
    xml: &str,
    signatures: &[(&Node, &Node)],
    trusted_certificates: &[String],
    profile: XmlSignatureProfile,
) -> Result<Vec<usize>, SamlError> {
    let (root, _) = signatures.first().ok_or(SamlError::SignatureMissing)?;
    if duplicate_saml_id(saml_ids(root)).is_some() {
        return Err(SamlError::PotentialWrappingAttack);
    }
    super::provider::ensure_crypto_provider_initialized()?;
    let context = metadata_verification_context(trusted_certificates, None, profile)?;
    let document = parse_document(xml)?;
    let results = verify_all_signatures(&context, &document, xml, profile, &mut 0)?;
    if results.len() != signatures.len() {
        return Err(SamlError::SignedReferenceMismatch);
    }
    let mut excluded = Vec::new();
    let mut nodes = document_signatures(&document);
    for (&(owner, signature), result) in signatures.iter().zip(results) {
        let node = nodes.next().ok_or(SamlError::SignedReferenceMismatch)?;
        if document.node_range(node).map(|range| range.start) != Some(signature.start) {
            return Err(SamlError::SignedReferenceMismatch);
        }
        match result {
            VerifyResult::Valid {
                signature_node,
                references,
                ..
            } => {
                if signature_node != node {
                    return Err(SamlError::SignedReferenceMismatch);
                }
                covered_root(owner, &verified_targets(&document, &references)?)?;
                match enforce_profile_on_verified_signature(&document, node, &references, profile) {
                    Err(SamlError::AlgorithmUnsupported) if owner.start != root.start => {
                        excluded.push(owner.start);
                    }
                    result => result?,
                }
            }
            VerifyResult::Invalid { reason } if owner.start == root.start => {
                return Err(invalid_signature(&document, node, &reason)?.into());
            }
            VerifyResult::Invalid { .. } => excluded.push(owner.start),
        }
    }
    Ok(excluded)
}

pub(crate) fn verify_metadata_signature_coverage(
    xml: &str,
    document: dom::Document,
    trusted_certificates: &[String],
    profile: XmlSignatureProfile,
) -> Result<String, SamlError> {
    let is_metadata_root = matches!(
        document.root.local_name.as_str(),
        "EntityDescriptor" | "EntitiesDescriptor"
    );
    let (verified, signed_metadata_xml) =
        verify_first_signature_in_document(xml, document, trusted_certificates, profile)?;
    if !verified {
        return Err(SamlError::SignatureMissing);
    }
    let signed_metadata_xml = signed_metadata_xml.ok_or_else(verified_content_not_covered)?;
    if !is_metadata_root {
        return Err(verified_content_not_covered());
    }
    Ok(signed_metadata_xml)
}

#[cfg(test)]
mod tests;
