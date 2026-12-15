use std::borrow::Cow;

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::error::{xml_err, SamlError};

/// Decode a received document from bytes that carry no information about
/// their encoding, such as a browser binding payload, as XML 1.0 §4.3.3
/// reads an entity.
///
/// A byte order mark fixes the encoding: bytes that start with a UTF-16 mark
/// are UTF-16, big-endian or little-endian as the mark says, and bytes that
/// start with a UTF-8 mark are UTF-8. The encoding declaration of such a
/// document may name only that encoding. Bytes without a mark are in the
/// encoding that the declaration names, `UTF-8`, `ISO-8859-1`, or
/// `US-ASCII`, and in UTF-8 when the declaration names none. Encoding names
/// are compared without regard to case, and a document that names any other
/// encoding is refused. The returned document keeps a byte order mark as its
/// first character.
pub(crate) fn decode_received_bytes(bytes: Vec<u8>) -> Result<String, SamlError> {
    match bytes.as_slice() {
        [0xFE, 0xFF, ..] => decode_utf16(&bytes, u16::from_be_bytes),
        [0xFF, 0xFE, ..] => decode_utf16(&bytes, u16::from_le_bytes),
        [0xEF, 0xBB, 0xBF, ..] => {
            let xml = utf8(bytes)?;
            require_declared_encoding(&xml, "UTF-8")?;
            Ok(xml)
        }
        _ => decode_declared_encoding(bytes),
    }
}

fn decode_utf16(bytes: &[u8], code_unit: fn([u8; 2]) -> u16) -> Result<String, SamlError> {
    let (code_units, []) = bytes.as_chunks::<2>() else {
        return Err(SamlError::xml("UTF-16 input has an odd number of bytes"));
    };
    let xml = char::decode_utf16(code_units.iter().copied().map(code_unit))
        .collect::<Result<String, _>>()
        .map_err(xml_err)?;
    require_declared_encoding(&xml, "UTF-16")?;
    Ok(xml)
}

fn decode_declared_encoding(bytes: Vec<u8>) -> Result<String, SamlError> {
    let Some(declared) = declared_encoding(&bytes)? else {
        return utf8(bytes);
    };
    if declared.eq_ignore_ascii_case("UTF-8") {
        utf8(bytes)
    } else if declared.eq_ignore_ascii_case("ISO-8859-1") {
        Ok(bytes.into_iter().map(char::from).collect())
    } else if declared.eq_ignore_ascii_case("US-ASCII") {
        if bytes.is_ascii() {
            utf8(bytes)
        } else {
            Err(SamlError::xml(format!(
                "the XML declaration names encoding `{declared}`, but the document has a byte outside US-ASCII"
            )))
        }
    } else {
        Err(SamlError::xml(format!(
            "the XML declaration names encoding `{declared}`; without a byte order mark, saml-rs reads only UTF-8, ISO-8859-1, and US-ASCII"
        )))
    }
}

fn require_declared_encoding(xml: &str, read_as: &str) -> Result<(), SamlError> {
    match declared_encoding(xml.as_bytes())? {
        Some(declared) if !declared.eq_ignore_ascii_case(read_as) => Err(SamlError::xml(format!(
            "the XML declaration names encoding `{declared}`, but the document is in {read_as}"
        ))),
        _ => Ok(()),
    }
}

fn utf8(bytes: Vec<u8>) -> Result<String, SamlError> {
    String::from_utf8(bytes).map_err(|error| xml_err(error.utf8_error()))
}

fn declared_encoding(document: &[u8]) -> Result<Option<String>, SamlError> {
    let Event::Decl(declaration) = Reader::from_reader(document)
        .read_event()
        .map_err(xml_err)?
    else {
        return Ok(None);
    };
    declaration
        .encoding()
        .map(|declared| declared.map(Cow::into_owned).map_err(xml_err))
        .transpose()
}
