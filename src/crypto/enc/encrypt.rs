use std::ops::Range;

use super::{
    assertion_elements, namespace_complete, node_range, root_children, selected_kinds, splice,
    EncryptedElementKind, ENC, LOGOUT_REQUEST_ENCRYPTED_ID,
};
use crate::binding::xml_escape;
use crate::config::AssertionElementEncryption;
use crate::constants::{digest_algorithm, key_encryption_algorithm, namespace};
use crate::crypto::document::parse_document;
use crate::crypto::keys::load_certificate;
use crate::entity::EntitySetting;
use crate::error::{crypto_err, SamlError};
use crate::xml::dom;
use crate::xml::fragment::standalone_element;
use crate::xml::name::validate_namespace_prefix;
use bergshamra::keys::build_x509_key_info_from_der;
use bergshamra::xml::{Document as XmlDocument, NodeId};
use bergshamra::{encrypt, EncContext, Key, KeysManager};

#[derive(Clone, Copy)]
pub(crate) struct KeyTransport<'a> {
    uri: &'a str,
    parameters: Option<(&'a str, &'a str)>,
}

impl<'a> KeyTransport<'a> {
    pub(crate) fn from_setting(setting: &'a EntitySetting) -> Self {
        Self {
            uri: &setting.key_encryption_algorithm,
            parameters: setting
                .rsa_oaep_parameters
                .as_ref()
                .filter(|_| setting.key_encryption_algorithm == key_encryption_algorithm::RSA_OAEP)
                .map(|(digest, mgf)| (digest.as_uri(), mgf.as_uri())),
        }
    }
}

impl<'a> From<&'a str> for KeyTransport<'a> {
    fn from(uri: &'a str) -> Self {
        Self {
            uri,
            parameters: None,
        }
    }
}

pub(crate) struct EncryptionRecipient<'a> {
    certificates: Vec<&'a str>,
    incompatible: bool,
    data_algorithm: &'a str,
    key_transport: KeyTransport<'a>,
}

impl<'a> EncryptionRecipient<'a> {
    #[cfg(test)]
    pub(crate) fn new(
        certificates: impl IntoIterator<Item = &'a str>,
        data_algorithm: &'a str,
        key_transport: KeyTransport<'a>,
    ) -> Self {
        Self {
            certificates: certificates.into_iter().collect(),
            incompatible: false,
            data_algorithm,
            key_transport,
        }
    }

    pub(crate) fn from_setting(
        keys: &'a [crate::metadata::key_certificates::EncryptionDescriptor],
        setting: &'a EntitySetting,
    ) -> Self {
        let certificates: Vec<_> = keys
            .iter()
            .filter(|descriptor| {
                setting.peer_encryption_methods == crate::PeerEncryptionMethods::Ignore
                    || descriptor.supports(
                        &setting.data_encryption_algorithm,
                        &setting.key_encryption_algorithm,
                    )
            })
            .flat_map(|descriptor| descriptor.keys.iter().map(String::as_str))
            .collect();
        Self {
            incompatible: !keys.is_empty() && certificates.is_empty(),
            certificates,
            data_algorithm: &setting.data_encryption_algorithm,
            key_transport: KeyTransport::from_setting(setting),
        }
    }

    pub(super) fn encrypt_first(
        &self,
        plaintext: &[u8],
    ) -> Result<(EncryptionKey<'a>, String), SamlError> {
        if self.incompatible {
            return Err(SamlError::crypto(
                "no peer encryption key supports the configured algorithms",
            ));
        }
        let mut first_error = None;
        for certificate in &self.certificates {
            let attempt = load_certificate(certificate).and_then(|key| {
                let [certificate] = &key.x509_chain[..] else {
                    return Err(SamlError::crypto(
                        "encryption certificate did not load as one X.509 certificate",
                    ));
                };
                let key = EncryptionKey {
                    key_info: build_x509_key_info_from_der(&[certificate]),
                    key,
                    data_algorithm: self.data_algorithm,
                    key_transport: self.key_transport,
                };
                encrypted_data_xml(plaintext, &key).map(|encrypted_data| (key, encrypted_data))
            });
            match attempt {
                Ok(encrypted) => return Ok(encrypted),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Err(first_error
            .unwrap_or_else(|| SamlError::MissingMetadata("encryption certificate".into())))
    }
}

pub(super) struct EncryptionKey<'a> {
    key: Key,
    key_info: String,
    data_algorithm: &'a str,
    key_transport: KeyTransport<'a>,
}

fn encrypted_data_xml(
    plaintext: &[u8],
    recipient: &EncryptionKey<'_>,
) -> Result<String, SamlError> {
    let key_alg = recipient.key_transport;
    let data_alg = xml_escape(recipient.data_algorithm);
    let digest_method = |digest: &str| {
        format!(
            "<ds:DigestMethod xmlns:ds=\"{}\" Algorithm=\"{}\"/>",
            namespace::DSIG,
            xml_escape(digest)
        )
    };
    let parameters = match (key_alg.uri, key_alg.parameters) {
        (_, Some((digest, mgf))) => format!(
            "{}<xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"{}\"/>",
            digest_method(digest),
            xml_escape(mgf),
        ),
        (key_encryption_algorithm::RSA_OAEP_MGF1P | key_encryption_algorithm::RSA_OAEP, None) => {
            digest_method(digest_algorithm::SHA1)
        }
        (_, None) => String::new(),
    };
    let key_alg = xml_escape(key_alg.uri);
    let key_info = &recipient.key_info;
    let template = format!(
        "<xenc:EncryptedData xmlns:xenc=\"{enc}\" Type=\"{enc}Element\"><xenc:EncryptionMethod Algorithm=\"{data_alg}\"/><ds:KeyInfo xmlns:ds=\"{dsig}\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"{key_alg}\">{parameters}</xenc:EncryptionMethod>{key_info}<xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>",
        enc = ENC,
        dsig = namespace::DSIG,
    );

    let mut manager = KeysManager::new();
    manager.add_key(recipient.key.clone());
    let ctx = EncContext::new(manager);
    encrypt(&ctx, &template, plaintext).map_err(crypto_err)
}

#[cfg(test)]
pub(crate) fn encrypt_assertion(
    xml: &str,
    encrypt_cert: &str,
    data_alg: &str,
    key_alg: &str,
    tag_prefix: &str,
) -> Result<String, SamlError> {
    encrypt_assertion_with_key_transport(
        xml.to_owned(),
        &EncryptionRecipient::new([encrypt_cert], data_alg, key_alg.into()),
        tag_prefix,
    )
}

pub(crate) fn encrypt_assertion_with_key_transport(
    xml: String,
    recipient: &EncryptionRecipient<'_>,
    tag_prefix: &str,
) -> Result<String, SamlError> {
    crate::crypto::provider::ensure_crypto_provider_initialized()?;
    validate_namespace_prefix("EncryptedAssertion XML prefix", tag_prefix)?;
    let doc = dom::parse_document(&xml, crate::XmlLimits::default())?;
    let assertion = doc
        .root
        .child_named("Assertion")
        .ok_or_else(|| SamlError::MissingMetadata("Assertion to encrypt".into()))?;
    let (start, end) = (assertion.start, assertion.end);
    drop(doc);
    let assertion_xml = standalone_element(&xml, start, end)?;
    let before = format!(
        r#"{}<{tag_prefix}:EncryptedAssertion xmlns:{tag_prefix}="{}">"#,
        &xml[..start],
        namespace::ASSERTION,
    );
    let after = format!("</{tag_prefix}:EncryptedAssertion>{}", &xml[end..]);
    drop(xml);

    let (_, mut encrypted_data) = recipient.encrypt_first(assertion_xml.as_bytes())?;
    drop(assertion_xml);
    encrypted_data.insert_str(0, &before);
    encrypted_data.push_str(&after);
    Ok(encrypted_data)
}

fn qualified_name(document: &XmlDocument<'_>, node: NodeId, local_name: &str) -> String {
    match document
        .element(node)
        .and_then(|element| element.name.prefix.as_deref())
    {
        Some(prefix) => format!("{prefix}:{local_name}"),
        None => local_name.to_string(),
    }
}

pub(crate) fn encrypt_assertion_elements(
    xml: &str,
    recipient: &EncryptionRecipient<'_>,
    selection: AssertionElementEncryption,
) -> Result<String, SamlError> {
    encrypt_selected(xml, recipient, |document| {
        let mut selected = Vec::new();
        for kind in selected_kinds(selection) {
            for element in assertion_elements(document, kind.parent, kind.plaintext)? {
                selected.push((element, kind));
            }
        }
        Ok(selected)
    })
}

pub(crate) fn encrypt_logout_request_name_id(
    xml: &str,
    recipient: &EncryptionRecipient<'_>,
) -> Result<String, SamlError> {
    encrypt_selected(xml, recipient, |document| {
        let [name_id] = root_children(document, namespace::ASSERTION, "NameID")?[..] else {
            return Err(SamlError::ProtocolProfile(
                "LogoutRequest must carry one NameID to encrypt".into(),
            ));
        };
        Ok(vec![(name_id, LOGOUT_REQUEST_ENCRYPTED_ID)])
    })
}

fn encrypt_selected(
    xml: &str,
    recipient: &EncryptionRecipient<'_>,
    select: impl FnOnce(&XmlDocument<'_>) -> Result<Vec<(NodeId, EncryptedElementKind)>, SamlError>,
) -> Result<String, SamlError> {
    crate::crypto::provider::ensure_crypto_provider_initialized()?;
    let document = parse_document(xml)?;
    let mut key = None;
    let mut replacements = Vec::new();
    for (element, kind) in select(&document)? {
        let plaintext = namespace_complete(&document, element)?;
        let encrypted_data = match &key {
            Some(key) => encrypted_data_xml(&plaintext, key)?,
            None => {
                let (selected, encrypted_data) = recipient.encrypt_first(&plaintext)?;
                key = Some(selected);
                encrypted_data
            }
        };
        replacements.push(encrypted_element(
            &document,
            element,
            kind,
            &encrypted_data,
        )?);
    }
    Ok(splice(xml, &replacements).xml)
}

fn encrypted_element(
    document: &XmlDocument<'_>,
    element: NodeId,
    kind: EncryptedElementKind,
    encrypted_data: &str,
) -> Result<(Range<usize>, String), SamlError> {
    let wrapper = qualified_name(document, element, kind.encrypted);
    let declaration = match own_prefix_declaration(document, element) {
        Some("") => format!(" xmlns=\"{}\"", kind.namespace),
        Some(prefix) => format!(" xmlns:{prefix}=\"{}\"", kind.namespace),
        None => String::new(),
    };
    Ok((
        node_range(document, element)?,
        format!("<{wrapper}{declaration}>{encrypted_data}</{wrapper}>"),
    ))
}

fn own_prefix_declaration<'d>(document: &'d XmlDocument<'_>, element: NodeId) -> Option<&'d str> {
    let element = document.element(element)?;
    let prefix = element.name.prefix.as_deref().unwrap_or("");
    element
        .namespace_declarations
        .iter()
        .any(|(declared, _)| declared == prefix)
        .then_some(prefix)
}

pub(crate) fn encrypt_root_children(
    xml: &str,
    kinds: &[EncryptedElementKind],
    recipient: &EncryptionRecipient<'_>,
) -> Result<String, SamlError> {
    encrypt_selected(xml, recipient, |document| {
        let mut selected = Vec::new();
        for kind in kinds {
            for element in root_children(document, kind.namespace, kind.plaintext)? {
                selected.push((element, *kind));
            }
        }
        Ok(selected)
    })
}
