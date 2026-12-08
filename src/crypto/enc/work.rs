use super::ENC;
use crate::crypto::document::parse_document;
use crate::error::{ResourceLimit, SamlError};
use bergshamra::xml::{Document as XmlDocument, NodeId};

pub(super) fn document_work(
    document: &XmlDocument<'_>,
    keys: usize,
    maximum: usize,
) -> Result<usize, SamlError> {
    add_revealed_work(0, element_count(document, document.root()), keys, maximum)
}

fn element_count(document: &XmlDocument<'_>, root: NodeId) -> usize {
    document
        .descendants(root)
        .into_iter()
        .filter(|node| {
            document.element(*node).is_some_and(|element| {
                element.matches_name_ns(ENC, "EncryptedData")
                    || element.matches_name_ns(ENC, "EncryptedKey")
                    || element.matches_name_ns("http://www.w3.org/2009/xmlenc11#", "DerivedKey")
            })
        })
        .count()
}

pub(super) fn revealed_elements(wrapper: &str) -> Result<usize, SamlError> {
    let document = parse_document(wrapper)?;
    let root = document
        .document_element()
        .ok_or_else(|| SamlError::xml("no document element"))?;
    let plaintext = document
        .children_iter(root)
        .find(|node| document.element(*node).is_some())
        .ok_or_else(|| SamlError::xml("no decrypted element"))?;
    Ok(element_count(&document, plaintext))
}

pub(super) fn add_revealed_work(
    current: usize,
    elements: usize,
    keys: usize,
    maximum: usize,
) -> Result<usize, SamlError> {
    elements
        .checked_mul(keys)
        .and_then(|work| current.checked_add(work))
        .filter(|work| *work <= maximum)
        .ok_or(SamlError::LimitExceeded {
            limit: ResourceLimit::DecryptionWork,
            maximum,
        })
}
