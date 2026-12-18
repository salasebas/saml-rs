use super::{root_children, ENC};
use crate::constants::{self, namespace};
use crate::error::SamlError;
use bergshamra::xml::{Document as XmlDocument, NodeId};

pub(crate) fn response_uses_cbc_encrypted_assertion(
    document: &XmlDocument<'_>,
) -> Result<bool, SamlError> {
    let mut uses_cbc = false;
    for assertion in root_children(document, namespace::ASSERTION, "EncryptedAssertion")? {
        let algorithm = encrypted_data_algorithm(document, assertion)?;
        if constants::is_xml_encryption_cbc_algorithm(algorithm) {
            uses_cbc = true;
        } else if !constants::is_xml_encryption_gcm_algorithm(algorithm) {
            return Err(SamlError::Unsupported(format!(
                "unsupported encrypted assertion data algorithm: {algorithm}"
            )));
        }
    }
    Ok(uses_cbc)
}

// Bergshamra reads the canonicalized wrapper, whose attributes may be reordered.
// It selects the first xenc method and reads Algorithm by local name.
pub(super) fn encrypted_data_algorithm<'doc>(
    document: &'doc XmlDocument<'_>,
    element: NodeId,
) -> Result<&'doc str, SamlError> {
    let data = document
        .descendants(element)
        .into_iter()
        .find(|node| {
            document
                .element(*node)
                .is_some_and(|element| element.matches_name_ns(ENC, "EncryptedData"))
        })
        .ok_or_else(|| SamlError::crypto("missing EncryptedData"))?;
    document
        .first_child_element_by_name_ns(data, ENC, "EncryptionMethod")
        .and_then(|method| document.element(method))
        .and_then(|method| {
            method
                .attributes
                .iter()
                .filter(|attr| attr.name.local_name == "Algorithm")
                .min_by_key(|attr| attr.name.namespace_uri.as_deref().unwrap_or(""))
        })
        .map(|attr| attr.value.as_ref())
        .ok_or_else(|| SamlError::crypto("missing EncryptionMethod Algorithm"))
}

#[cfg(test)]
mod tests {
    use super::super::CANONICALIZATIONS;
    use super::*;

    #[test]
    fn cbc_policy_checks_later_assertions_in_canonical_attribute_order(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let xml = format!(
            r#"<Response xmlns:s="{assertion}" xmlns:x="{ENC}" xmlns:a="urn:z" xmlns:b="urn:a">
                <s:EncryptedAssertion>
                    <x:EncryptedData>
                        <x:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
                    </x:EncryptedData>
                </s:EncryptedAssertion>
                <s:EncryptedAssertion>
                    <x:EncryptedData>
                        <x:EncryptionMethod a:Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"
                                            b:Algorithm="{ENC}aes256-cbc"/>
                    </x:EncryptedData>
                </s:EncryptedAssertion>
            </Response>"#,
            assertion = namespace::ASSERTION,
        );
        CANONICALIZATIONS.set(0);
        let document = crate::crypto::document::parse_document(&xml)?;
        assert!(response_uses_cbc_encrypted_assertion(&document)?);
        assert_eq!(CANONICALIZATIONS.get(), 0);
        Ok(())
    }
}
