mod content;
mod reference;

use std::ops::Range;

use content::EncryptedElement;

use super::{
    assertion_children, assertion_elements, canonical_nodes, node_range, root_children,
    selected_kinds, splice, EncryptedElementKind, ENC, ENC11, ENCRYPTED_ASSERTION,
    ENCRYPTED_ATTRIBUTE, ENCRYPTED_ID, LOGOUT_REQUEST_ENCRYPTED_ID,
};
use super::{policy::encrypted_data_algorithm, work};
use crate::config::AssertionElementEncryption;
use crate::constants::{key_encryption_algorithm, namespace};
use crate::crypto::document::{parse_document, parse_error};
use crate::crypto::verify::SignatureSource;
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::flow::{FlowOptions, MessageAuthentication};
use crate::xml::dom::{self, XmlLimits};
use crate::xml::fragment::with_namespace_declarations;
use bergshamra::keys::Key;
use bergshamra::xml::uppsala::namespace::build_resolver_for_node;
use bergshamra::xml::{Document as XmlDocument, NodeId, NodeKind, NodeSet};
use bergshamra::{EncContext, KeysManager};
use uppsala::{PullEvent, PullParser};

const CBC_DECRYPTION_DISABLED: &str = "XML-Enc CBC data encryption is refused before decryption because CbcDecryptionPolicy::Reject is selected";
const RSA15_DECRYPTION_DISABLED: &str = "XML-Enc RSA-v1.5 key transport (http://www.w3.org/2001/04/xmlenc#rsa-1_5) is refused before decryption unless allow_rsa15_key_transport_decryption is selected";
const CIPHER_REFERENCE_REFUSED: &str =
    "XML-Enc CipherReference is refused before decryption: the ciphertext must be in CipherValue";
const CONCAT_KDF_PARAMETER_REFUSED: &str =
    "XML-Enc ConcatKDF AlgorithmID, PartyUInfo, and PartyVInfo are refused before decryption unless they are hexadecimal";

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub(crate) struct AssertionDecryptionOptions {
    /// Decrypt an `<EncryptedKey>` that uses RSA-v1.5 key transport.
    ///
    /// When this is `false`, an encrypted element whose XML names
    /// `http://www.w3.org/2001/04/xmlenc#rsa-1_5` in an `<EncryptionMethod>`
    /// is refused with [`SamlError::Unsupported`] before any key is
    /// decrypted. RSA-v1.5 is open to Bleichenbacher's chosen-ciphertext
    /// attack. Set it only for a peer that cannot send RSA-OAEP. It also
    /// needs `crypto-legacy-algorithms`.
    pub allow_rsa15_key_transport_decryption: bool,
    pub allow_cbc_decryption: bool,
    pub max_decryption_work: usize,
    pub accounted_work: usize,
    pub authentication: MessageAuthentication,
}

impl Default for AssertionDecryptionOptions {
    fn default() -> Self {
        Self {
            allow_rsa15_key_transport_decryption: false,
            allow_cbc_decryption: true,
            max_decryption_work: crate::constants::DEFAULT_MAX_DECRYPTION_WORK,
            accounted_work: 0,
            authentication: MessageAuthentication::Unauthenticated,
        }
    }
}

impl From<&EntitySetting> for AssertionDecryptionOptions {
    fn from(setting: &EntitySetting) -> Self {
        Self {
            allow_rsa15_key_transport_decryption: setting.allow_rsa15_key_transport_decryption,
            allow_cbc_decryption: setting.allow_cbc_decryption,
            max_decryption_work: setting.max_decryption_work,
            accounted_work: 0,
            authentication: MessageAuthentication::Unauthenticated,
        }
    }
}

impl From<&FlowOptions<'_>> for AssertionDecryptionOptions {
    fn from(options: &FlowOptions<'_>) -> Self {
        Self {
            allow_rsa15_key_transport_decryption: options.allow_rsa15_key_transport_decryption,
            allow_cbc_decryption: options.allow_cbc_decryption,
            max_decryption_work: options.max_decryption_work,
            accounted_work: 0,
            authentication: MessageAuthentication::Unauthenticated,
        }
    }
}

fn shared_key(
    document: &XmlDocument<'_>,
    element: NodeId,
    assertion: Option<NodeId>,
    options: AssertionDecryptionOptions,
    keys: usize,
    work: &mut usize,
) -> Result<Option<NodeId>, SamlError> {
    let coverage = match options.authentication {
        MessageAuthentication::Authenticated => document.document_element(),
        MessageAuthentication::Unauthenticated => assertion,
    };
    let shared = coverage.and_then(|root| reference::shared_key(document, element, root));
    if let Some(key) = shared {
        *work = work::add_revealed_work(
            (*work).max(options.accounted_work),
            work::element_count(document, key),
            keys,
            options.max_decryption_work,
        )?;
    }
    Ok(shared)
}

/// `wrapper`, the canonical form of an encrypted element, with its plaintext in
/// the place of its children. No parser has read the plaintext.
fn decrypt_with_keys(
    wrapper: &str,
    kind: EncryptedElementKind,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
) -> Result<String, SamlError> {
    refuse_before_decryption(wrapper, options)?;
    let encrypted = EncryptedElement::new(wrapper)?;
    let mut first_error = None;
    for enc_key in enc_keys {
        let mut manager = KeysManager::new();
        manager.add_key(enc_key.clone());
        // A cap of 0 makes bergshamra refuse every PBKDF2 key derivation.
        let context = EncContext::new(manager).with_max_pbkdf2_iterations(0);
        match encrypted.decrypt(&context) {
            Ok(_) if !encrypted.declares_xml => return Err(must_carry(kind)),
            Ok(decrypted) => return Ok(decrypted),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    Err(first_error.unwrap_or_else(|| SamlError::MissingKey("decryption_key".into())))
}

fn refuse_before_decryption(
    xml: &str,
    options: AssertionDecryptionOptions,
) -> Result<(), SamlError> {
    let mut refusal = None;
    for event in PullParser::new(xml) {
        let event = event.map_err(parse_error)?;
        if refusal.is_some() {
            continue;
        }
        let PullEvent::StartElement {
            name, attributes, ..
        } = event
        else {
            continue;
        };
        if name.matches(Some(ENC), "CipherReference") {
            refusal = Some(CIPHER_REFERENCE_REFUSED);
        } else if name.matches(Some(ENC), "EncryptionMethod") {
            refusal = attributes
                .iter()
                .filter(|attr| attr.name.local_name == "Algorithm")
                .find_map(|attr| refused_algorithm(&attr.value, options));
        } else if name.matches(Some(ENC11), "ConcatKDFParams") {
            refusal = attributes
                .iter()
                .any(|attr| {
                    matches!(
                        attr.name.local_name.as_ref(),
                        "AlgorithmID" | "PartyUInfo" | "PartyVInfo"
                    ) && !is_hexadecimal(&attr.value)
                })
                .then_some(CONCAT_KDF_PARAMETER_REFUSED);
        }
    }
    match refusal {
        Some(message) => Err(SamlError::Unsupported(message.into())),
        None => Ok(()),
    }
}

fn refused_algorithm(algorithm: &str, options: AssertionDecryptionOptions) -> Option<&'static str> {
    if !options.allow_rsa15_key_transport_decryption
        && algorithm == key_encryption_algorithm::RSA_1_5
    {
        Some(RSA15_DECRYPTION_DISABLED)
    } else if !options.allow_cbc_decryption
        && crate::constants::is_xml_encryption_cbc_algorithm(algorithm)
    {
        Some(CBC_DECRYPTION_DISABLED)
    } else {
        None
    }
}

/// Whether `value` is hexadecimal digits, with the surrounding whitespace, the
/// `0x` prefix, and the odd number of digits that bergshamra decodes.
/// bergshamra slices the value by byte offset, so a character outside ASCII
/// can panic.
fn is_hexadecimal(value: &str) -> bool {
    let value = value.trim();
    value
        .strip_prefix("0x")
        .unwrap_or(value)
        .bytes()
        .all(|digit| digit.is_ascii_hexdigit())
}

#[cfg(all(test, not(feature = "crypto-fips")))]
pub(crate) fn decrypt_assertion_with_limits(
    xml: &str,
    enc_key: &Key,
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
) -> Result<(String, String), SamlError> {
    dom::parse_document(xml, limits)?;
    let response = decrypt_assertions_with_limits(
        SignatureSource::new(xml),
        std::slice::from_ref(enc_key),
        options,
        limits,
    )?;
    let assertion = response
        .plaintext_ranges
        .into_iter()
        .next()
        .ok_or(SamlError::AssertionMissing)?;
    let assertion = response.xml[assertion].to_string();
    Ok((response.xml, assertion))
}

/// The response has already passed DOM validation with `limits`.
pub(crate) fn decrypt_assertions_with_limits(
    mut source: SignatureSource<'_>,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
) -> Result<DecryptedDocument, SamlError> {
    crate::crypto::provider::ensure_crypto_provider_initialized()?;
    let doc = source.document()?;
    decrypt_in_document(doc, limits, enc_keys.len(), options, |document, work| {
        let encrypted = root_children(document, namespace::ASSERTION, "EncryptedAssertion")?;
        if encrypted.is_empty() {
            return Err(if super::assertions(document)?.is_empty() {
                SamlError::AssertionMissing
            } else {
                SamlError::EncryptionRequired {
                    element: "Assertion",
                }
            });
        }
        let replacements = encrypted
            .into_iter()
            .map(|element| {
                decrypted_element(
                    document,
                    element,
                    ENCRYPTED_ASSERTION,
                    enc_keys,
                    options,
                    limits,
                    shared_key(document, element, None, options, enc_keys.len(), work)?,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(replacements))
    })?
    .ok_or(SamlError::AssertionMissing)
}

pub(crate) fn decrypt_root_child(
    xml: &str,
    kind: EncryptedElementKind,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
) -> Result<String, SamlError> {
    decrypt_selected(xml, limits, enc_keys.len(), options, |document, work| {
        let [element] = root_children(document, kind.namespace, kind.encrypted)?[..] else {
            return Ok(None);
        };
        let mut shared = None;
        for child in [super::MANAGED_NAME_ID, super::NEW_ID] {
            for node in root_children(document, child.namespace, child.encrypted)? {
                let key = shared_key(document, node, None, options, enc_keys.len(), work)?;
                if node == element {
                    shared = key;
                }
            }
        }
        let replacement =
            decrypted_element(document, element, kind, enc_keys, options, limits, shared)?;
        Ok(Some(vec![replacement]))
    })?
    .map(|decrypted| decrypted.xml)
    .ok_or_else(|| {
        SamlError::ProtocolProfile(format!("{} requires one {}", kind.parent, kind.encrypted))
    })
}

pub(crate) fn decrypt_authn_request_encrypted_id(
    xml: &str,
    keys: &[crate::entity::PrivateKey],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
) -> Result<Option<String>, SamlError> {
    let decrypted = decrypt_selected(xml, limits, keys.len(), options, |document, work| {
        let [subject] = root_children(document, namespace::ASSERTION, "Subject")?[..] else {
            return Ok(None);
        };
        let encrypted_ids: Vec<NodeId> =
            assertion_children(document, subject, "EncryptedID").collect();
        let [encrypted_id] = encrypted_ids[..] else {
            return Ok(None);
        };
        match options.authentication {
            MessageAuthentication::Authenticated => {}
            MessageAuthentication::Unauthenticated => {
                if !uses_gcm(document, encrypted_id) {
                    return Ok(None);
                }
            }
        }
        let enc_keys = crate::crypto::keys::load_decryption_keys(keys)?;
        let shared = shared_key(document, encrypted_id, None, options, enc_keys.len(), work)?;
        let Ok(
            replacement @ DecryptedElement {
                revealed_elements: 0,
                ..
            },
        ) = decrypted_element(
            document,
            encrypted_id,
            ENCRYPTED_ID,
            &enc_keys,
            options,
            limits,
            shared,
        )
        else {
            return Ok(None);
        };
        Ok(Some(vec![replacement]))
    })?;
    Ok(decrypted.map(|decrypted| decrypted.xml))
}

fn uses_gcm(document: &XmlDocument<'_>, encrypted: NodeId) -> bool {
    encrypted_data_algorithm(document, encrypted)
        .is_ok_and(crate::constants::is_xml_encryption_gcm_algorithm)
}

pub(crate) fn carries_encrypted_assertion_elements(
    document: &XmlDocument<'_>,
) -> Result<bool, SamlError> {
    for kind in [ENCRYPTED_ID, ENCRYPTED_ATTRIBUTE] {
        if !assertion_elements(document, kind.parent, kind.encrypted)?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn decrypt_assertion_elements(
    xml: &str,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
    required: AssertionElementEncryption,
) -> Result<String, SamlError> {
    let decrypted = decrypt_selected(xml, limits, enc_keys.len(), options, |document, work| {
        for kind in selected_kinds(required) {
            if !assertion_elements(document, kind.parent, kind.plaintext)?.is_empty() {
                return Err(SamlError::EncryptionRequired {
                    element: kind.plaintext,
                });
            }
        }
        let mut replacements = Vec::new();
        for kind in [ENCRYPTED_ID, ENCRYPTED_ATTRIBUTE] {
            for element in assertion_elements(document, kind.parent, kind.encrypted)? {
                let assertion = document
                    .parent(element)
                    .and_then(|parent| document.parent(parent));
                let shared =
                    shared_key(document, element, assertion, options, enc_keys.len(), work)?;
                replacements.push(decrypted_element(
                    document, element, kind, enc_keys, options, limits, shared,
                )?);
            }
        }
        Ok((!replacements.is_empty()).then_some(replacements))
    })?;
    Ok(decrypted.map_or_else(|| xml.to_owned(), |decrypted| decrypted.xml))
}

#[derive(Debug)]
pub(crate) enum LogoutRequestEncryptedId {
    Decrypted(String),
    /// No configured key decrypts it to one `NameID` with a value, or one
    /// `BaseID`.
    Unread,
    /// The `EncryptedID` breaks `EncryptedElementType`.
    Malformed(SamlError),
}

enum EncryptedIdContent {
    Decrypted(DecryptedElement),
    Unread,
    Malformed(SamlError),
}

pub(crate) fn decrypt_logout_request_encrypted_id(
    xml: &str,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
) -> Result<LogoutRequestEncryptedId, SamlError> {
    let mut malformed = None;
    let decrypted = decrypt_selected(xml, limits, enc_keys.len(), options, |document, work| {
        match logout_request_encrypted_id(document, enc_keys, options, limits, work)? {
            EncryptedIdContent::Decrypted(element) => Ok(Some(vec![element])),
            EncryptedIdContent::Unread => Ok(None),
            EncryptedIdContent::Malformed(error) => {
                malformed = Some(error);
                Ok(None)
            }
        }
    })?;
    Ok(match (decrypted, malformed) {
        (Some(decrypted), _) => LogoutRequestEncryptedId::Decrypted(decrypted.xml),
        (None, Some(error)) => LogoutRequestEncryptedId::Malformed(error),
        (None, None) => LogoutRequestEncryptedId::Unread,
    })
}

fn logout_request_encrypted_id(
    document: &XmlDocument<'_>,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
    work: &mut usize,
) -> Result<EncryptedIdContent, SamlError> {
    let kind = LOGOUT_REQUEST_ENCRYPTED_ID;
    let [encrypted_id] = root_children(document, kind.namespace, kind.encrypted)?[..] else {
        return Err(SamlError::ProtocolProfile(
            "LogoutRequest decryption requires one EncryptedID".into(),
        ));
    };
    if let Err(error) = require_encrypted_element_children(document, encrypted_id, kind) {
        return Ok(EncryptedIdContent::Malformed(error));
    }
    let shared = shared_key(document, encrypted_id, None, options, enc_keys.len(), work)?;
    let wrapper = wrapper_with_key(document, encrypted_id, kind, limits, shared)?;
    let Ok(decrypted) = decrypt_with_keys(&wrapper, kind, enc_keys, options) else {
        return Ok(EncryptedIdContent::Unread);
    };
    let Ok(Some(identifier)) = decrypted_identifier(&decrypted, limits) else {
        return Ok(EncryptedIdContent::Unread);
    };
    let Ok(plaintext) = with_namespace_declarations(
        &decrypted[identifier],
        changed_bindings(document, encrypted_id)?,
    ) else {
        return Ok(EncryptedIdContent::Unread);
    };
    let range = node_range(document, encrypted_id)?;
    let replaced_len = document.input_text().len() - range.len() + plaintext.len();
    if limits.check_input_bytes(replaced_len).is_err() {
        return Ok(EncryptedIdContent::Unread);
    }
    Ok(EncryptedIdContent::Decrypted(DecryptedElement {
        range,
        plaintext,
        revealed_elements: 0,
    }))
}

/// The range of the `NameID` or `BaseID` that `decrypted` carries, when it
/// holds no encrypted element of its own.
fn decrypted_identifier(
    decrypted: &str,
    limits: XmlLimits,
) -> Result<Option<Range<usize>>, SamlError> {
    let kind = LOGOUT_REQUEST_ENCRYPTED_ID;
    let plaintext = decrypted_child(decrypted, kind, limits)?;
    let readable = match plaintext.local_name.as_str() {
        "NameID" => true,
        "BaseID" => {
            !root_children(&parse_document(decrypted)?, kind.namespace, "BaseID")?.is_empty()
        }
        _ => false,
    };
    Ok((readable && work::revealed_elements(decrypted)? == 0)
        .then_some(plaintext.start..plaintext.end))
}

struct DecryptedElement {
    range: Range<usize>,
    plaintext: String,
    revealed_elements: usize,
}

pub(crate) struct DecryptedDocument {
    pub work: usize,
    pub xml: String,
    pub plaintext_ranges: Vec<Range<usize>>,
}

fn decrypt_selected(
    xml: &str,
    limits: XmlLimits,
    keys: usize,
    options: AssertionDecryptionOptions,
    decrypt: impl FnOnce(
        &XmlDocument<'_>,
        &mut usize,
    ) -> Result<Option<Vec<DecryptedElement>>, SamlError>,
) -> Result<Option<DecryptedDocument>, SamlError> {
    crate::crypto::provider::ensure_crypto_provider_initialized()?;
    dom::parse_document(xml, limits)?;
    decrypt_in_document(&parse_document(xml)?, limits, keys, options, decrypt)
}

fn decrypt_in_document(
    document: &XmlDocument<'_>,
    limits: XmlLimits,
    keys: usize,
    options: AssertionDecryptionOptions,
    decrypt: impl FnOnce(
        &XmlDocument<'_>,
        &mut usize,
    ) -> Result<Option<Vec<DecryptedElement>>, SamlError>,
) -> Result<Option<DecryptedDocument>, SamlError> {
    let mut work = work::document_work(document, keys, options.max_decryption_work)?;
    let Some(replacements) = decrypt(document, &mut work)? else {
        return Ok(None);
    };
    for replacement in &replacements {
        work = work::add_revealed_work(
            work,
            replacement.revealed_elements,
            keys,
            options.max_decryption_work,
        )?;
    }
    let replacements: Vec<_> = replacements
        .into_iter()
        .map(|replacement| (replacement.range, replacement.plaintext))
        .collect();
    let decrypted = splice(document.input_text(), &replacements);
    limits.check_input_bytes(decrypted.xml.len())?;
    Ok(Some(DecryptedDocument {
        work,
        xml: decrypted.xml,
        plaintext_ranges: decrypted.replacement_ranges,
    }))
}

const WRAPPER_HEADROOM: usize = 512;

fn wrapper_with_key(
    document: &XmlDocument<'_>,
    element: NodeId,
    kind: EncryptedElementKind,
    limits: XmlLimits,
    shared: Option<NodeId>,
) -> Result<String, SamlError> {
    let mut wrapper = encrypted_wrapper(document, element)?;
    if let Some(key) = shared {
        let key_xml = encrypted_wrapper(document, key)?;
        let key_xml = with_namespace_declarations(&key_xml, [("", "")])?;
        let root = dom::parse_shallow_document(&wrapper, limits)?;
        let end = root
            .children
            .first()
            .ok_or_else(|| encrypted_element_children_error(kind))?
            .end;
        wrapper.insert_str(end, &key_xml);
    }
    Ok(wrapper)
}

fn decrypted_element(
    document: &XmlDocument<'_>,
    element: NodeId,
    kind: EncryptedElementKind,
    enc_keys: &[Key],
    options: AssertionDecryptionOptions,
    limits: XmlLimits,
    shared: Option<NodeId>,
) -> Result<DecryptedElement, SamlError> {
    require_encrypted_element_children(document, element, kind)?;
    let wrapper = wrapper_with_key(document, element, kind, limits, shared)?;
    let mut decrypted = decrypt_with_keys(&wrapper, kind, enc_keys, options)?;
    let span = decrypted_plaintext(&decrypted, kind, limits)?;
    let range = node_range(document, element)?;
    let bindings = changed_bindings(document, element)?;
    let revealed_elements = work::revealed_elements(&decrypted);
    let plaintext = if bindings.is_empty() && decrypted.capacity() - span.len() <= WRAPPER_HEADROOM
    {
        decrypted.truncate(span.end);
        decrypted.drain(..span.start);
        decrypted
    } else {
        with_namespace_declarations(&decrypted[span], bindings)?
    };
    Ok(DecryptedElement {
        range,
        plaintext,
        revealed_elements: revealed_elements?,
    })
}

/// The namespace bindings `element` declares that differ from those in scope
/// at its parent.
///
/// XML Encryption 1.1 §4.5.1 reads decrypted content with the namespaces in
/// scope at the `EncryptedData` parent. The decrypted element that replaces
/// `element` declares these bindings to keep that reading.
pub(super) fn changed_bindings<'d>(
    document: &'d XmlDocument<'d>,
    element: NodeId,
) -> Result<Vec<(&'d str, &'d str)>, SamlError> {
    let declared = document
        .element(element)
        .ok_or_else(|| SamlError::xml("encrypted element is not an element"))?;
    let parent = document
        .parent(element)
        .ok_or_else(|| SamlError::xml("encrypted element has no parent"))?;
    let in_scope = build_resolver_for_node(document, parent);
    Ok(declared
        .namespace_declarations
        .iter()
        .map(|(prefix, uri)| (prefix.as_ref(), uri.as_ref()))
        .filter(|(prefix, uri)| in_scope.resolve(prefix).map_or("", |bound| bound.as_ref()) != *uri)
        .collect())
}

fn encrypted_wrapper(document: &XmlDocument<'_>, element: NodeId) -> Result<String, SamlError> {
    // The whole wrapper is decrypted so that an `EncryptedKey` beside
    // `EncryptedData`, named by a `RetrievalMethod`, resolves (E43).
    let nodes = NodeSet::tree_without_comments(element, document);
    let capacity = document.node_serialized_size_hint(element) + WRAPPER_HEADROOM;
    crate::xml::decode_utf8(canonical_nodes(document, &nodes, capacity)?)
}

fn require_encrypted_element_children(
    document: &XmlDocument<'_>,
    element: NodeId,
    kind: EncryptedElementKind,
) -> Result<(), SamlError> {
    let mut encrypted_data = 0;
    let mut peer_key = false;
    for child in document.children_iter(element) {
        match document.node_kind(child) {
            Some(NodeKind::Element(child))
                if child.matches_name_ns(ENC, "EncryptedData") && !peer_key =>
            {
                encrypted_data += 1;
            }
            Some(NodeKind::Element(child))
                if child.matches_name_ns(ENC, "EncryptedKey") && encrypted_data == 1 =>
            {
                peer_key = true;
            }
            Some(NodeKind::Text(text) | NodeKind::CData(text)) if is_xml_whitespace(text) => {}
            Some(NodeKind::Comment(_) | NodeKind::ProcessingInstruction(_)) => {}
            _ => return Err(encrypted_element_children_error(kind)),
        }
    }
    if encrypted_data != 1 {
        return Err(encrypted_element_children_error(kind));
    }
    Ok(())
}

fn encrypted_element_children_error(kind: EncryptedElementKind) -> SamlError {
    SamlError::ProtocolProfile(format!(
        "{} must contain one EncryptedData and only EncryptedKey after it",
        kind.encrypted
    ))
}

fn is_xml_whitespace(text: &str) -> bool {
    text.bytes()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

fn decrypted_plaintext(
    wrapper: &str,
    kind: EncryptedElementKind,
    limits: XmlLimits,
) -> Result<Range<usize>, SamlError> {
    let plaintext = decrypted_child(wrapper, kind, limits)?;
    if plaintext.local_name == kind.plaintext {
        return Ok(plaintext.start..plaintext.end);
    }
    if kind
        .unsupported_plaintext
        .contains(&plaintext.local_name.as_str())
    {
        return Err(SamlError::Unsupported(format!(
            "{} carrying {} is not supported",
            kind.encrypted, plaintext.local_name
        )));
    }
    Err(must_carry(kind))
}

fn decrypted_child(
    wrapper: &str,
    kind: EncryptedElementKind,
    limits: XmlLimits,
) -> Result<dom::Node, SamlError> {
    let mut root = dom::parse_shallow_document(wrapper, limits)?;
    let Some(plaintext) = root.children.pop() else {
        return Err(must_carry(kind));
    };
    if !root.children.is_empty()
        || !is_xml_whitespace(&root.text)
        || kind.requires_plaintext_value
            && plaintext.local_name == kind.plaintext
            && is_xml_whitespace(&plaintext.text)
    {
        return Err(must_carry(kind));
    }
    Ok(plaintext)
}

fn must_carry(kind: EncryptedElementKind) -> SamlError {
    SamlError::ProtocolProfile(format!(
        "{} must carry one {}",
        kind.encrypted, kind.plaintext
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_checks_every_algorithm_and_reports_the_first_refusal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = format!(
            r#"<wrapper xmlns="{ENC}" xmlns:p="urn:attributes">
                 <EncryptionMethod xmlns="urn:other" Algorithm="{ENC}aes256-cbc"/>
                 <EncryptionMethod Algorithm="{ENC}rsa-oaep-mgf1p" p:Algorithm="{ENC}rsa-1_5"/>
                 <CipherReference/>
               </wrapper>"#
        );
        let options = AssertionDecryptionOptions {
            allow_cbc_decryption: false,
            ..AssertionDecryptionOptions::default()
        };
        let error = refuse_before_decryption(&xml, options)
            .err()
            .ok_or("accepted RSA-v1.5")?;
        assert!(matches!(error, SamlError::Unsupported(message) if message.contains("RSA-v1.5")));
        Ok(())
    }

    #[test]
    fn preflight_reports_malformed_xml_before_a_policy_refusal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = format!(r#"<wrapper xmlns="{ENC}"><CipherReference/></wrong>"#);
        let error = refuse_before_decryption(&xml, AssertionDecryptionOptions::default())
            .err()
            .ok_or("accepted malformed XML")?;
        assert!(matches!(error, SamlError::Xml { .. }));
        Ok(())
    }
}
