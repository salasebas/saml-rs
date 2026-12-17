use super::{IdpDescriptor, SpDescriptor};
use crate::constants::CertUse;
use crate::metadata::EncryptionKeyDescriptor;

impl IdpDescriptor {
    /// Encryption and shared X.509 keys of the peer's SAML 2.0 IdP roles,
    /// with their advertised algorithm URIs in document order.
    pub fn encryption_key_descriptors(&self) -> impl Iterator<Item = EncryptionKeyDescriptor<'_>> {
        self.raw_metadata().encryption_key_descriptors()
    }

    /// All certificates declared for this use by the peer's SAML 2.0 IdP roles.
    ///
    /// Like [`Metadata::x509_certificates`](crate::metadata::Metadata::x509_certificates),
    /// this returns the original certificate text in document order, including chain issuers.
    pub fn x509_certificates(&self, use_: CertUse) -> &[String] {
        self.raw_metadata().x509_certificates(use_)
    }
}

impl SpDescriptor {
    /// Encryption and shared X.509 keys of the peer's SAML 2.0 SP roles,
    /// with their advertised algorithm URIs in document order.
    pub fn encryption_key_descriptors(&self) -> impl Iterator<Item = EncryptionKeyDescriptor<'_>> {
        self.raw_metadata().encryption_key_descriptors()
    }

    /// All certificates declared for this use by the peer's SAML 2.0 SP roles.
    ///
    /// Like [`Metadata::x509_certificates`](crate::metadata::Metadata::x509_certificates),
    /// this returns the original certificate text in document order, including chain issuers.
    pub fn x509_certificates(&self, use_: CertUse) -> &[String] {
        self.raw_metadata().x509_certificates(use_)
    }
}
