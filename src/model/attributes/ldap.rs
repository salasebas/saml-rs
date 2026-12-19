use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use super::{Attribute, AttributeNameFormat, SamlElement, SamlError};
use crate::xml::dom::is_xml_whitespace_char;

const X500: &str = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500";
const SCHEMA: &str = "http://www.w3.org/2001/XMLSchema";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Encoding {
    Other,
    ReceivedLdap,
    IssueText,
    IssueBinary,
}

impl Encoding {
    pub(super) fn read(previous: Option<Self>, element: &SamlElement) -> Self {
        if previous != Some(Self::Other) && element.attr_ns(X500, "Encoding") == Some("LDAP") {
            Self::ReceivedLdap
        } else {
            Self::Other
        }
    }
}

impl Attribute {
    /// Issue UTF-8 LDAP representations under an OID URN, with URI name
    /// format, `x500:Encoding="LDAP"` and `xs:string` values.
    /// Supply the directory's lexical form. XML normalizes carriage returns,
    /// so the writer refuses them. Nonempty text must contain a non-space character.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an invalid OID URN or unwritable text.
    ///
    /// ```
    /// use saml_rs::Attribute;
    /// let given = Attribute::ldap_text("urn:oid:2.5.4.42", ["Steven"])?;
    /// assert_eq!(given.ldap_text_values()?, ["Steven"]);
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    pub fn ldap_text(
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, SamlError> {
        Self::text(name, values).issue_ldap(Encoding::IssueText)
    }

    /// Issue LDAP octets as `xs:base64Binary` under an OID URN.
    /// Pass the bytes inside the LDAP OCTET STRING, without its tag or length.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an invalid OID URN.
    ///
    /// ```
    /// use saml_rs::Attribute;
    /// let photo = Attribute::ldap_binary("urn:oid:0.9.2342.19200300.100.1.60", [b"abc"])?;
    /// assert_eq!(photo.text_values()?, ["YWJj"]);
    /// assert_eq!(photo.ldap_binary_values()?, [b"abc"]);
    /// # Ok::<(), saml_rs::SamlError>(())
    /// ```
    pub fn ldap_binary(
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<Self, SamlError> {
        Self::text(name, values.into_iter().map(|value| STANDARD.encode(value)))
            .issue_ldap(Encoding::IssueBinary)
    }

    fn issue_ldap(mut self, encoding: Encoding) -> Result<Self, SamlError> {
        if self
            .values
            .iter()
            .filter_map(super::AttributeValue::as_str)
            .any(|text| text.contains('\r') || !text.chars().all(crate::xml::is_xml_char))
        {
            return Err(SamlError::Invalid(format!(
                "LDAP attribute `{}` contains text XML cannot preserve",
                self.name
            )));
        }
        self.name_format = Some(AttributeNameFormat::Uri);
        self.encoding = Some(encoding);
        self.check_writable(false)?;
        Ok(self)
    }

    /// Whether every occurrence carries `x500:Encoding="LDAP"` on the attribute.
    /// Use [`Self::ldap_text_values`] or [`Self::ldap_binary_values`] to check
    /// the name, format and value types before using the values.
    pub fn has_ldap_encoding(&self) -> bool {
        matches!(
            self.encoding,
            Some(Encoding::ReceivedLdap | Encoding::IssueText | Encoding::IssueBinary)
        )
    }

    /// Read LDAP string values. Select the syntax from your directory schema.
    /// The [declared type](Self::declared_type) cannot establish authorization.
    /// To reissue received values, pass them to [`Self::ldap_text`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an invalid name, format, missing or
    /// inconsistent LDAP encoding, or a value other than an XML Schema string.
    pub fn ldap_text_values(&self) -> Result<Vec<&str>, SamlError> {
        self.check_ldap(Encoding::IssueText, "string")?;
        self.text_values()
    }

    /// Read LDAP octets. Select this syntax from your directory schema.
    /// To reissue received values, pass them to [`Self::ldap_binary`].
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] for an invalid name, format, missing or
    /// inconsistent LDAP encoding, or an invalid `xs:base64Binary` value.
    pub fn ldap_binary_values(&self) -> Result<Vec<Vec<u8>>, SamlError> {
        self.check_ldap(Encoding::IssueBinary, "base64Binary")?;
        self.text_values()?
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                STANDARD
                    .decode(value.replace(is_xml_whitespace_char, ""))
                    .map_err(|_| {
                        SamlError::Invalid(format!(
                            "attribute `{}` value at index {index} is not base64Binary",
                            self.name
                        ))
                    })
            })
            .collect()
    }

    fn check_ldap(&self, local: Encoding, datatype: &str) -> Result<(), SamlError> {
        self.check_ldap_name()?;
        if self.encoding == Some(local) {
            return Ok(());
        }
        if self.encoding != Some(Encoding::ReceivedLdap) {
            return Err(SamlError::Invalid(format!(
                "attribute `{}` requires LDAP encoding on every Attribute",
                self.name
            )));
        }
        for (index, (_, declared)) in self.values_with_types().enumerate() {
            if declared != Some((Some(SCHEMA), datatype)) {
                return Err(SamlError::Invalid(format!(
                    "attribute `{}` value at index {index} requires xs:{datatype}",
                    self.name
                )));
            }
        }
        Ok(())
    }

    pub(super) fn check_ldap_name(&self) -> Result<(), SamlError> {
        if self.name_format() != Some(&AttributeNameFormat::Uri) || !is_oid_urn(self.name()) {
            return Err(SamlError::Invalid(format!(
                "LDAP attribute `{}` requires an OID URN and URI name format",
                self.name
            )));
        }
        Ok(())
    }

    pub(crate) fn write_ldap_encoding(&self, prefix: &str, attrs: &mut Vec<(&str, &str)>) {
        if self.ldap_type().is_some() {
            if prefix == "x500" {
                attrs.extend([("xmlns:x500a", X500), ("x500a:Encoding", "LDAP")]);
            } else {
                attrs.extend([("xmlns:x500", X500), ("x500:Encoding", "LDAP")]);
            }
        }
    }

    pub(crate) fn ldap_type(&self) -> Option<&'static str> {
        match self.encoding {
            Some(Encoding::IssueText) => Some("xs:string"),
            Some(Encoding::IssueBinary) => Some("xs:base64Binary"),
            _ => None,
        }
    }
}

fn is_oid_urn(name: &str) -> bool {
    let Some((prefix, oid)) = name.split_at_checked(8) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("urn:oid:") {
        return false;
    }
    let mut arcs = oid.split('.');
    let (Some(first @ ("0" | "1" | "2")), Some(second)) = (arcs.next(), arcs.next()) else {
        return false;
    };
    (first == "2" || second.parse::<u8>().is_ok_and(|n| n < 40))
        && std::iter::once(second).chain(arcs).all(|arc| {
            !arc.is_empty()
                && (arc == "0" || !arc.starts_with('0'))
                && arc.bytes().all(|b| b.is_ascii_digit())
        })
}
