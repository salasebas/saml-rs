use bergshamra::{decrypt, EncContext};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::error::{crypto_err, xml_err, SamlError};

const OCTETS: &str = " MimeType=\"application/octet-stream\">";

/// An encrypted element whose content decrypts to octets.
///
/// bergshamra parses XML content without a DOCTYPE refusal or resource limits
/// before it returns it. It returns the content of an `EncryptedData` that
/// declares octets without parsing it.
pub(super) struct EncryptedElement<'w> {
    start_tag: &'w str,
    name: &'w str,
    octets: String,
    pub(super) declares_xml: bool,
}

impl<'w> EncryptedElement<'w> {
    /// `wrapper` is the canonical form of an element whose first child element
    /// is `EncryptedData`.
    pub(super) fn new(wrapper: &'w str) -> Result<Self, SamlError> {
        let mut reader = Reader::from_str(wrapper);
        let element = next_start_tag(&mut reader)?;
        let start_tag = &wrapper[..reader.buffer_position() as usize];
        let name = &start_tag[1..][..element.name().into_inner().len()];

        let data = next_start_tag(&mut reader)?;
        let data_end = reader.buffer_position() as usize;
        let data_start = data_end - data.len() - "<>".len();
        let mut octets = String::with_capacity(wrapper.len() + OCTETS.len());
        octets.push_str(&wrapper[..data_start]);
        octets.push('<');
        octets.push_str(data.name().into_inner());
        let (mut content_type, mut mime_type) = (None, None);
        for attribute in data.attributes() {
            let attribute = attribute.map_err(xml_err)?;
            if attribute.key.as_namespace_binding().is_none() {
                // bergshamra reads the first attribute with the local name.
                let first = match attribute.key.local_name().into_inner() {
                    "Type" => Some(&mut content_type),
                    "MimeType" => Some(&mut mime_type),
                    _ => None,
                };
                if let Some(first) = first {
                    first.get_or_insert(attribute.value);
                    continue;
                }
            }
            octets.extend([
                " ",
                attribute.key.into_inner(),
                "=\"",
                &attribute.value,
                "\"",
            ]);
        }
        octets.push_str(OCTETS);
        octets.push_str(&wrapper[data_end..]);
        Ok(Self {
            start_tag,
            name,
            octets,
            declares_xml: declares_xml(
                content_type.as_deref().unwrap_or_default(),
                mime_type.as_deref().unwrap_or_default(),
            ),
        })
    }

    /// The element with its decrypted content in the place of its children.
    /// The content is not parsed.
    pub(super) fn decrypt(&self, context: &EncContext) -> Result<String, SamlError> {
        let content = decrypt(context, &self.octets).map_err(crypto_err)?;
        if may_be_converted_to_latin1(&content) {
            return Err(SamlError::crypto(
                "decrypted content names the ISO-8859-1 encoding",
            ));
        }
        Ok([self.start_tag, &content, "</", self.name, ">"].concat())
    }
}

fn next_start_tag<'w>(reader: &mut Reader<&'w [u8]>) -> Result<BytesStart<'w>, SamlError> {
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(tag) => return Ok(tag),
            Event::Eof => return Err(SamlError::xml("encrypted element has no EncryptedData")),
            Event::End(_)
            | Event::Empty(_)
            | Event::Text(_)
            | Event::CData(_)
            | Event::Comment(_)
            | Event::Decl(_)
            | Event::PI(_)
            | Event::DocType(_)
            | Event::GeneralRef(_) => {}
        }
    }
}

fn declares_xml(content_type: &str, mime_type: &str) -> bool {
    if content_type.is_empty() {
        mime_type.is_empty() || mime_type.contains("xml")
    } else {
        content_type.ends_with("#Element") || content_type.ends_with("#Content")
    }
}

/// Whether bergshamra may have changed `content`.
///
/// It writes each character from U+0080 to U+00FF as one byte when the first
/// 200 bytes of the content name ISO-8859-1. That keeps ASCII and moves no
/// character to a later offset, so the name is still in the first 200 bytes.
fn may_be_converted_to_latin1(content: &str) -> bool {
    if content.is_ascii() {
        return false;
    }
    let head = content.as_bytes()[..content.len().min(200)].to_ascii_lowercase();
    [
        br#"encoding="iso-8859-1""#.as_slice(),
        br"encoding='iso-8859-1'".as_slice(),
    ]
    .iter()
    .any(|name| head.windows(name.len()).any(|part| part == *name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bergshamra_receives_encrypted_data_that_declares_octets(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let wrapper = r##"<a:EncryptedID xmlns:a="urn:a" xmlns:n="&lt;x>'"><x:EncryptedData xmlns:x="urn:x" xmlns:Type="urn:t" Id="&quot;d&quot;" MimeType="text/xml" Type="urn:x#Element" Type:MimeType="text/xml"><x:CipherData></x:CipherData></x:EncryptedData><x:EncryptedKey xmlns:x="urn:x" Type="urn:key"></x:EncryptedKey></a:EncryptedID>"##;
        assert_eq!(
            EncryptedElement::new(wrapper)?.octets,
            r##"<a:EncryptedID xmlns:a="urn:a" xmlns:n="&lt;x>'"><x:EncryptedData xmlns:x="urn:x" xmlns:Type="urn:t" Id="&quot;d&quot;" MimeType="application/octet-stream"><x:CipherData></x:CipherData></x:EncryptedData><x:EncryptedKey xmlns:x="urn:x" Type="urn:key"></x:EncryptedKey></a:EncryptedID>"##
        );
        Ok(())
    }

    /// A parser in bergshamra would rewrite the empty element in each plaintext.
    #[cfg(not(feature = "crypto-fips"))]
    #[test]
    fn a_plaintext_that_needs_costly_xml_work_is_returned_unparsed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::constants::{data_encryption_algorithm, key_encryption_algorithm};
        use crate::crypto::enc::encrypt::EncryptionRecipient;

        const KEY: &str =
            include_str!("../../../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
        const CERT: &str =
            include_str!("../../../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
        let attributes: String = (0..100).map(|index| format!(" a{index}=\"\"")).collect();
        for plaintext in [
            r#"<!DOCTYPE x [<!ENTITY a ""><!ENTITY b "&a;&a;">]><x>&b;<y></y ></x>"#.to_owned(),
            format!("<x{attributes}></x >"),
        ] {
            let (_, data) = EncryptionRecipient::new(
                [CERT],
                data_encryption_algorithm::AES_256_GCM,
                key_encryption_algorithm::RSA_OAEP_MGF1P.into(),
            )
            .encrypt_first(plaintext.as_bytes())?;
            let mut manager = bergshamra::KeysManager::new();
            manager.add_key(crate::crypto::keys::read_private_key(KEY, None)?);
            assert_eq!(
                EncryptedElement::new(&format!("<w>{data}</w>"))?
                    .decrypt(&EncContext::new(manager))?,
                format!("<w>{plaintext}</w>")
            );
        }
        Ok(())
    }
}
