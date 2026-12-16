use super::{IdpDescriptor, SpDescriptor};
use crate::constants::CertUse;

impl IdpDescriptor {
    /// All certificates declared for this use by the peer's SAML 2.0 IdP roles.
    ///
    /// Like [`Metadata::x509_certificates`](crate::metadata::Metadata::x509_certificates),
    /// this returns the original certificate text in document order, including chain issuers.
    pub fn x509_certificates(&self, use_: CertUse) -> &[String] {
        self.raw_metadata().x509_certificates(use_)
    }
}

impl SpDescriptor {
    /// All certificates declared for this use by the peer's SAML 2.0 SP roles.
    ///
    /// Like [`Metadata::x509_certificates`](crate::metadata::Metadata::x509_certificates),
    /// this returns the original certificate text in document order, including chain issuers.
    pub fn x509_certificates(&self, use_: CertUse) -> &[String] {
        self.raw_metadata().x509_certificates(use_)
    }
}
