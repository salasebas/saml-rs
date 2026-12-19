use crate::constants::{namespace, CertUse};
#[cfg(crypto)]
use crate::crypto::keys::CertificateChains;
use crate::error::SamlError;
use crate::xml::protocol_element::SamlElement;

/// An encryption-capable X.509 `KeyDescriptor` in imported metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncryptionKeyDescriptor<'a> {
    /// All certificates in document order, including any issuers in a chain.
    pub certificates: &'a [String],
    /// Unqualified `Algorithm` values of direct metadata `EncryptionMethod`
    /// children, in document order. Missing attributes are skipped. The
    /// values are declarations, without validation or algorithm parameters.
    pub algorithms: &'a [String],
}

#[derive(Debug, Clone)]
pub(crate) struct EncryptionDescriptor {
    certificates: std::ops::Range<usize>,
    algorithms: Vec<String>,
    #[cfg(crypto)]
    parameterized: Vec<bool>,
    #[cfg(crypto)]
    pub(crate) keys: Vec<String>,
}

#[cfg(crypto)]
impl EncryptionDescriptor {
    pub(crate) fn supports(&self, data: &str, transport: &str) -> bool {
        use crate::constants::{
            is_xml_encryption_cbc_algorithm, is_xml_encryption_gcm_algorithm,
            key_encryption_algorithm as key,
        };

        if self.parameterized.len() != self.algorithms.len() {
            return false;
        }
        let mut declares_data = false;
        let mut declares_transport = false;
        let mut matches_data = false;
        let mut matches_transport = false;
        for (uri, parameterized) in self.algorithms.iter().zip(&self.parameterized) {
            if uri == data
                || is_xml_encryption_cbc_algorithm(uri)
                || is_xml_encryption_gcm_algorithm(uri)
            {
                declares_data = true;
                matches_data |= uri == data && !parameterized;
            } else if uri == transport
                || matches!(
                    uri.as_str(),
                    key::RSA_OAEP | key::RSA_OAEP_MGF1P | key::RSA_1_5
                )
            {
                declares_transport = true;
                matches_transport |= uri == transport && !parameterized;
            } else {
                declares_data = true;
                declares_transport = true;
            }
        }
        (!declares_data || matches_data) && (!declares_transport || matches_transport)
    }
}

impl super::Metadata {
    /// X.509 descriptors with `use="encryption"` or omitted `use`, in
    /// document order. See [`crate::PeerEncryptionMethods`] for key selection.
    pub fn encryption_key_descriptors(&self) -> impl Iterator<Item = EncryptionKeyDescriptor<'_>> {
        let keys = &self.key_certificates;
        keys.descriptors.iter().map(|key| EncryptionKeyDescriptor {
            certificates: &keys.encryption[key.certificates.clone()],
            algorithms: &key.algorithms,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct KeyCertificates {
    signing: Vec<String>,
    encryption: Vec<String>,
    descriptors: Vec<EncryptionDescriptor>,
    #[cfg(crypto)]
    signing_keys: Vec<crate::CertificatePem>,
    #[cfg(crypto)]
    role_descriptors: Vec<std::ops::Range<usize>>,
}

impl KeyCertificates {
    pub(super) fn from_descriptors(descriptors: &[&SamlElement]) -> Result<Self, SamlError> {
        let mut certificates = Self::default();
        #[cfg(crypto)]
        let mut chains = CertificateChains::default();
        for role in descriptors {
            #[cfg(crypto)]
            let role_start = certificates.descriptors.len();
            for key_descriptor in key_descriptors(role) {
                let uses: &[CertUse] = match key_descriptor.attr("use") {
                    None => &[CertUse::Signing, CertUse::Encryption],
                    Some(use_) if use_ == CertUse::Signing.as_str() => &[CertUse::Signing],
                    Some(use_) if use_ == CertUse::Encryption.as_str() => &[CertUse::Encryption],
                    Some(_) => continue,
                };
                #[cfg(crypto)]
                let mut keys = Vec::new();
                let start = certificates.encryption.len();
                for x509_data in key_infos(key_descriptor).flat_map(x509_data) {
                    let x509_certificates: Vec<&str> = x509_certificates(x509_data)
                        .map(|certificate| certificate.text.as_str())
                        .collect();
                    if x509_certificates.is_empty() {
                        continue;
                    }
                    #[cfg(crypto)]
                    let key = chains.select(&x509_certificates)?;
                    for use_ in uses {
                        let all = x509_certificates.iter().map(ToString::to_string);
                        match use_ {
                            CertUse::Signing => {
                                certificates.signing.extend(all);
                                #[cfg(crypto)]
                                certificates
                                    .signing_keys
                                    .push(crate::CertificatePem::new(key));
                            }
                            CertUse::Encryption => {
                                certificates.encryption.extend(all);
                                #[cfg(crypto)]
                                keys.push(key.to_owned());
                            }
                        }
                    }
                }
                let end = certificates.encryption.len();
                if start != end {
                    let methods = key_descriptor
                        .children
                        .iter()
                        .filter(|child| child.is(namespace::METADATA, "EncryptionMethod"));
                    #[cfg(crypto)]
                    let parameterized = methods
                        .clone()
                        .map(|method| !method.children.is_empty() || !method.text.trim().is_empty())
                        .collect();
                    let algorithms = methods
                        .filter_map(|child| child.attr("Algorithm"))
                        .map(crate::xml::any_uri::collapse_whitespace)
                        .collect();
                    certificates.descriptors.push(EncryptionDescriptor {
                        certificates: start..end,
                        algorithms,
                        #[cfg(crypto)]
                        parameterized,
                        #[cfg(crypto)]
                        keys,
                    });
                }
            }
            #[cfg(crypto)]
            certificates
                .role_descriptors
                .push(role_start..certificates.descriptors.len());
        }
        Ok(certificates)
    }

    pub(super) fn signing_keys(&self) -> &[crate::CertificatePem] {
        #[cfg(crypto)]
        {
            &self.signing_keys
        }
        #[cfg(not(crypto))]
        {
            &[]
        }
    }

    #[cfg(crypto)]
    pub(super) fn role_encryption_keys(&self, role: usize) -> &[EncryptionDescriptor] {
        self.role_descriptors
            .get(role)
            .map_or(&[], |range| &self.descriptors[range.clone()])
    }

    pub(super) fn for_use(&self, use_: CertUse) -> &[String] {
        match use_ {
            CertUse::Signing => &self.signing,
            CertUse::Encryption => &self.encryption,
        }
    }
}

#[cfg(crypto)]
pub(super) fn authority_signing_chains(role: &SamlElement) -> std::sync::Arc<[Vec<String>]> {
    key_descriptors(role)
        .filter(|descriptor| matches!(descriptor.attr("use"), None | Some("signing")))
        .flat_map(key_infos)
        .flat_map(x509_data)
        .map(|data| {
            x509_certificates(data)
                .map(|cert| cert.text.to_string())
                .collect::<Vec<_>>()
        })
        .filter(|certs| !certs.is_empty())
        .collect()
}

fn key_descriptors(role: &SamlElement) -> impl Iterator<Item = &SamlElement> {
    role.children
        .iter()
        .filter(|child| child.is(namespace::METADATA, "KeyDescriptor"))
}

fn key_infos(key_descriptor: &SamlElement) -> impl Iterator<Item = &SamlElement> {
    key_descriptor
        .children
        .iter()
        .filter(|child| child.is(namespace::DSIG, "KeyInfo"))
}

fn x509_data(key_info: &SamlElement) -> impl Iterator<Item = &SamlElement> {
    key_info
        .children
        .iter()
        .filter(|child| child.is(namespace::DSIG, "X509Data"))
}

fn x509_certificates(x509_data: &SamlElement) -> impl Iterator<Item = &SamlElement> {
    x509_data
        .children
        .iter()
        .filter(|child| child.is(namespace::DSIG, "X509Certificate"))
}

#[cfg(test)]
mod tests {
    use crate::constants::CertUse;
    use crate::error::SamlError;
    use crate::metadata::{Metadata, SpMetadata};

    #[test]
    fn reads_key_descriptor_certificates_only_in_the_xml_signature_namespace(
    ) -> Result<(), SamlError> {
        const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
        const OTHER: &str = "urn:example:other";
        let certificate = "MIIBkey";
        let key_descriptor = |key_descriptor: &str, key_info: &str, x509_data: &str, x509: &str| {
            format!(
                r#"<{key_descriptor} xmlns:ds="{DS}" xmlns:o="{OTHER}"><{key_info}><{x509_data}><{x509}>{certificate}</{x509}></{x509_data}></{key_info}></{key_descriptor}>"#
            )
        };
        let read = key_descriptor(
            "KeyDescriptor",
            "ds:KeyInfo",
            "ds:X509Data",
            "ds:X509Certificate",
        );
        let ignored = [
            key_descriptor(
                "o:KeyDescriptor",
                "ds:KeyInfo",
                "ds:X509Data",
                "ds:X509Certificate",
            ),
            key_descriptor(
                "KeyDescriptor",
                "KeyInfo",
                "ds:X509Data",
                "ds:X509Certificate",
            ),
            key_descriptor(
                "KeyDescriptor",
                "ds:KeyInfo",
                "o:X509Data",
                "ds:X509Certificate",
            ),
            key_descriptor(
                "KeyDescriptor",
                "ds:KeyInfo",
                "ds:X509Data",
                "o:X509Certificate",
            ),
        ];
        let metadata = |key_descriptor: &str| {
            format!(
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com/metadata"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{key_descriptor}<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0"/></SPSSODescriptor></EntityDescriptor>"#
            )
        };
        let certificates = |xml: &str| -> Result<Vec<Vec<String>>, SamlError> {
            let typed = SpMetadata::from_xml(xml)?;
            let any_role = Metadata::parse(xml)?;
            Ok([typed.as_metadata(), &any_role]
                .iter()
                .flat_map(|metadata| {
                    [
                        metadata.x509_certificates(CertUse::Signing).to_vec(),
                        metadata.x509_certificates(CertUse::Encryption).to_vec(),
                        #[cfg(crypto)]
                        metadata
                            .role_encryption_descriptors(0)
                            .iter()
                            .flat_map(|descriptor| descriptor.keys.iter().cloned())
                            .collect(),
                    ]
                })
                .collect())
        };
        for certificates in certificates(&metadata(&read))? {
            assert_eq!(certificates, [certificate]);
        }
        let qualified_use = format!(
            r#"<KeyDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" md:use="encryption"><ds:KeyInfo xmlns:ds="{DS}"><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>"#
        );
        for certificates in certificates(&metadata(&qualified_use))? {
            assert_eq!(certificates, [certificate]);
        }
        for key_descriptor in ignored {
            for certificates in certificates(&metadata(&key_descriptor))? {
                assert!(certificates.is_empty(), "{key_descriptor}");
            }
        }
        Ok(())
    }
}
