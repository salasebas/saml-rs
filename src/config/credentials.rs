use core::fmt;
use std::sync::Arc;

#[cfg(crypto)]
use crate::crypto::signature_profile::VerificationKey;

use crate::error::SamlError;

/// PEM-encoded private key material.
///
/// `Debug` is intentionally redacted so key material is not dumped through
/// public config structs.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKeyPem(String);

impl PrivateKeyPem {
    /// Wrap PEM-encoded private key material.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[cfg(crypto)]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PrivateKeyPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKeyPem(<redacted>)")
    }
}

/// X.509 certificate text for credentials or metadata trust.
///
/// Clones share the certificate text and any public key loaded for signature
/// verification. Verification applies the caller's policy on each use.
///
/// `Debug` avoids printing the certificate body by default because certificate
/// fields often travel beside private key configuration.
#[derive(Clone)]
pub struct CertificatePem(Arc<Certificate>);

struct Certificate {
    text: String,
    #[cfg(crypto)]
    verification_key: std::sync::OnceLock<Box<VerificationKey>>,
}

impl CertificatePem {
    /// Read the X.509 `notAfter` date for rotation planning, without verifying trust.
    /// Returns `None` for an unreadable certificate or unrepresentable date.
    pub fn not_after(&self) -> Option<std::time::SystemTime> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use x509_cert::der::Decode as _;

        let der = STANDARD
            .decode(crate::util::normalize_cert_string(self.as_str()))
            .ok()?;
        let cert = x509_cert::Certificate::from_der(&der).ok()?;
        std::time::UNIX_EPOCH.checked_add(
            cert.tbs_certificate()
                .validity()
                .not_after
                .to_unix_duration(),
        )
    }

    /// Store X.509 certificate text as supplied.
    ///
    /// Local [`Credentials`] and pinned metadata signature verification
    /// accept either a PEM certificate or bare base64-encoded DER. For pinned
    /// certificates, see [`crate::MetadataTrustPolicy::RequireSignature`].
    pub fn new(value: impl Into<String>) -> Self {
        Self(Arc::new(Certificate {
            text: value.into(),
            #[cfg(crypto)]
            verification_key: std::sync::OnceLock::new(),
        }))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0.text
    }

    #[cfg(crypto)]
    pub(crate) fn verification_key(
        &self,
        profile: crate::XmlSignatureProfile,
    ) -> Result<&bergshamra::keys::Key, SamlError> {
        let cell = &self.0.verification_key;
        let key = match cell.get() {
            Some(key) => key,
            None => {
                let loaded = VerificationKey::load(self.as_str())?;
                cell.get_or_init(|| Box::new(loaded))
            }
        };
        key.for_profile(profile)
    }
}

impl PartialEq for CertificatePem {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for CertificatePem {}

impl fmt::Debug for CertificatePem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertificatePem(<redacted>)")
    }
}

/// Passphrase used to decrypt private key material.
///
/// `Debug` is intentionally redacted so passphrases are not exposed through
/// logs or failing assertions.
#[derive(Clone, PartialEq, Eq)]
pub struct Passphrase(String);

impl Passphrase {
    /// Wrap passphrase text.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[cfg(crypto)]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<redacted>)")
    }
}
/// Shared secret for an HMAC XML signature or detached signature.
///
/// The signer puts it in [`Credentials::with_hmac_secret`], and the verifier puts
/// the same secret on the signer's peer descriptor. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct HmacSecret(Vec<u8>);

impl HmacSecret {
    /// Smallest accepted secret, in bytes: the SHA-1 output length.
    pub const MIN_LEN: usize = 20;

    /// Wrap secret bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::Invalid`] when the secret is shorter than
    /// [`Self::MIN_LEN`] bytes.
    pub fn try_new(value: impl Into<Vec<u8>>) -> Result<Self, SamlError> {
        let value = value.into();
        if value.len() < Self::MIN_LEN {
            return Err(SamlError::Invalid(format!(
                "HMAC secret must be at least {} bytes",
                Self::MIN_LEN
            )));
        }
        Ok(Self(value))
    }

    #[cfg(crypto)]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for HmacSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSecret(<redacted>)")
    }
}

/// Secret-bearing and certificate material for local SAML operations.
///
/// Use [`Credentials::signing`] for an unencrypted PEM key. With a crypto
/// provider, use `Credentials::rsa_sha256_signer` for an external signing key.
/// You can also add credentials to [`Credentials::default`] with the `with_*` methods.
///
/// # Examples
///
/// ```
/// use saml_rs::{CertificatePem, Credentials, PrivateKeyPem, X509Credential};
///
/// let credentials = Credentials::signing(
///     CertificatePem::new("signing certificate PEM"),
///     PrivateKeyPem::new("signing key PEM"),
/// )
/// .with_decryption_credential(X509Credential::new(
///     CertificatePem::new("encryption certificate PEM"),
///     PrivateKeyPem::new("decryption key PEM"),
/// ));
/// # let _ = credentials;
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    signing: Option<MessageSigningKey>,
    additional_signing_certificates: Vec<CertificatePem>,
    hmac_secret: Option<HmacSecret>,
    decryption: Vec<X509Credential>,
    published_decryption_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MessageSigningKey {
    Pem(X509Credential),
    #[cfg(crypto)]
    External(crate::crypto::sign::ExternalSigner),
}

impl Credentials {
    /// Create credentials for message signing with an external RSA-SHA256 key.
    ///
    /// Pass the key's certificate and a synchronous callback that returns the
    /// raw RSA PKCS#1 v1.5 signature over the supplied bytes using SHA-256.
    /// Metadata signing and decryption require separate PEM credentials.
    ///
    /// See [`Self::with_rsa_sha256_signer`] for the callback requirements
    /// and how to replace the signer on existing credentials.
    #[cfg(crypto)]
    pub fn rsa_sha256_signer<E: std::error::Error + Send + Sync + 'static>(
        certificate: CertificatePem,
        sign: impl Fn(&[u8]) -> Result<Vec<u8>, E> + Send + Sync + std::panic::RefUnwindSafe + 'static,
    ) -> Self {
        Self::default().with_rsa_sha256_signer(certificate, sign)
    }

    /// Replace the message signing key with an external RSA-SHA256 signer.
    ///
    /// Sign the supplied bytes with RSASSA-PKCS1-v1_5 and SHA-256. Return raw
    /// signature bytes or an error. The callback runs synchronously and can
    /// run concurrently across provider clones. Clones share the callback.
    /// Credentials compare callbacks by identity.
    ///
    /// The builder checks the algorithm and RSA certificate (at least 2048
    /// bits). Metadata publishes that certificate before the first signature.
    /// Each signature must verify with it or sending fails without fallback.
    /// Callback errors remain in the source chain of [`SamlError::Crypto`].
    /// Do not include secrets in those errors.
    /// The caller is responsible for the external provider's compliance.
    /// Metadata signing and decryption still require separate PEM credentials.
    #[cfg(crypto)]
    pub fn with_rsa_sha256_signer<E: std::error::Error + Send + Sync + 'static>(
        mut self,
        certificate: CertificatePem,
        sign: impl Fn(&[u8]) -> Result<Vec<u8>, E> + Send + Sync + std::panic::RefUnwindSafe + 'static,
    ) -> Self {
        self.signing = Some(MessageSigningKey::External(
            crate::crypto::sign::ExternalSigner::new(certificate, sign),
        ));
        self
    }

    #[cfg(crypto)]
    pub(crate) fn external_signer(&self) -> Option<&crate::crypto::sign::ExternalSigner> {
        match &self.signing {
            Some(MessageSigningKey::External(signer)) => Some(signer),
            _ => None,
        }
    }

    /// Certificate configured for asymmetric message signing, including an external signer.
    ///
    /// Returns `None` without a signing key, even when
    /// [`Self::additional_signing_certificates`] are published. HMAC uses
    /// [`Self::hmac_secret`]. Metadata document signing uses a separate credential.
    pub fn signing_certificate(&self) -> Option<&CertificatePem> {
        match self.signing.as_ref()? {
            MessageSigningKey::Pem(key) => Some(key.certificate()),
            #[cfg(crypto)]
            MessageSigningKey::External(signer) => Some(&signer.certificate),
        }
    }

    /// Configure a signing certificate and its unencrypted private key.
    ///
    /// For an encrypted key, pass a credential with a
    /// [passphrase](X509Credential::with_passphrase) to [`Self::with_signing_credential`].
    pub fn signing(certificate: CertificatePem, key: PrivateKeyPem) -> Self {
        Self::default().with_signing_credential(X509Credential::new(certificate, key))
    }

    /// Replace the signing key and the signing certificate published for it
    /// in metadata and in signatures.
    pub fn with_signing_credential(mut self, credential: X509Credential) -> Self {
        self.signing = Some(MessageSigningKey::Pem(credential));
        self
    }

    /// Append a signing certificate published in metadata after the signing
    /// credential's certificate and any added before.
    ///
    /// Each certificate gets its own signing `KeyDescriptor`, in the order
    /// added. Signing still uses only the signing credential. To roll over
    /// the signing key, publish the next certificate here and wait until
    /// every peer has refreshed this entity's metadata. Then switch the
    /// signing credential to the new pair and keep the old certificate here
    /// during the overlap. Drop the old certificate when peers no longer need
    /// to verify messages signed with it.
    pub fn with_additional_signing_certificate(mut self, certificate: CertificatePem) -> Self {
        self.additional_signing_certificates.push(certificate);
        self
    }

    /// Replace the secret used to sign messages with an HMAC algorithm.
    pub fn with_hmac_secret(mut self, secret: HmacSecret) -> Self {
        self.hmac_secret = Some(secret);
        self
    }

    /// Append a decryption key and publish its certificate for encryption.
    ///
    /// Decryption tries the keys in the order added and keeps the first that
    /// decrypts. When none decrypts, the error comes from the first key.
    ///
    /// Metadata lists the certificates added here in order, each in its own
    /// encryption `KeyDescriptor`. Peers may encrypt for any advertised key.
    /// To keep an old key local, use
    /// [`Self::with_local_decryption_credential`] instead.
    pub fn with_decryption_credential(mut self, credential: X509Credential) -> Self {
        self.published_decryption_indices
            .push(self.decryption.len());
        self.decryption.push(credential);
        self
    }

    /// Append a decryption credential without publishing its certificate
    /// for encryption in SP or IdP metadata.
    ///
    /// During rollover, configure the new pair with
    /// [`Self::with_decryption_credential`] and the old pair here. Peers
    /// with cached metadata can still send messages encrypted for the old
    /// key. Once all peers have refreshed and messages in flight have
    /// expired, rebuild the provider without the old pair.
    ///
    /// Local keys participate in the same attempt order and count toward
    /// [`crate::XmlEncryptionPolicy::max_decryption_work`].
    pub fn with_local_decryption_credential(mut self, credential: X509Credential) -> Self {
        self.decryption.push(credential);
        self
    }

    /// Append decryption credentials, in iteration order, as
    /// [`Self::with_decryption_credential`] appends one.
    pub fn with_decryption_credentials(
        self,
        credentials: impl IntoIterator<Item = X509Credential>,
    ) -> Self {
        credentials
            .into_iter()
            .fold(self, Self::with_decryption_credential)
    }

    /// The PEM signing credential. Returns `None` for an external signer.
    /// Use [`Self::signing_certificate`] for either kind of signer.
    pub fn signing_credential(&self) -> Option<&X509Credential> {
        match self.signing.as_ref()? {
            MessageSigningKey::Pem(key) => Some(key),
            #[cfg(crypto)]
            MessageSigningKey::External(_) => None,
        }
    }

    /// Whether these credentials contain the kind of key the signer selects.
    ///
    /// HMAC algorithms require a shared secret. For other algorithms this
    /// checks for a signing credential, including an external RSA signer.
    /// It does not load the key, call the signer, check the key type against
    /// the algorithm, or establish provider support for a custom URI.
    /// Returns `false` when built without a crypto provider.
    #[must_use]
    pub fn has_signing_key_for(&self, algorithm: &crate::SignatureAlgorithm) -> bool {
        #[cfg(crypto)]
        {
            super::builders::missing_signing_key(self, algorithm.as_uri()).is_none()
        }
        #[cfg(not(crypto))]
        {
            let _ = algorithm;
            false
        }
    }

    /// The signing certificates in metadata order, including duplicates.
    ///
    /// The [active certificate](Self::signing_certificate), if present, comes
    /// first. Additional certificates follow even when there is no signer.
    pub fn signing_certificates(&self) -> impl Iterator<Item = &CertificatePem> {
        self.signing_certificate()
            .into_iter()
            .chain(self.additional_signing_certificates())
    }

    /// The additional signing certificates, in publication order.
    pub fn additional_signing_certificates(&self) -> &[CertificatePem] {
        &self.additional_signing_certificates
    }

    /// The secret used to sign messages with an HMAC algorithm.
    pub fn hmac_secret(&self) -> Option<&HmacSecret> {
        self.hmac_secret.as_ref()
    }

    /// All decryption credentials, including local ones, in attempt order.
    pub fn decryption_credentials(&self) -> &[X509Credential] {
        &self.decryption
    }

    /// The certificates published for encryption, in metadata order.
    pub fn encryption_certificates(&self) -> impl Iterator<Item = &CertificatePem> {
        self.published_decryption_credentials()
            .map(X509Credential::certificate)
    }

    pub(super) fn published_decryption_credentials(&self) -> impl Iterator<Item = &X509Credential> {
        self.published_decryption_indices
            .iter()
            .map(|&index| &self.decryption[index])
    }
}

/// A private key and the X.509 certificate of its public key.
///
/// [`Credentials::with_signing_credential`] signs with it and
/// [`Credentials::with_decryption_credential`] decrypts with it. Metadata
/// publishes the certificate for that use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Credential {
    certificate: CertificatePem,
    key: PrivateKeyPem,
    passphrase: Option<Passphrase>,
    encryption_methods: Vec<String>,
}

impl X509Credential {
    /// Pair `key` with `certificate`, the certificate of its public key.
    pub fn new(certificate: CertificatePem, key: PrivateKeyPem) -> Self {
        Self {
            certificate,
            key,
            passphrase: None,
            encryption_methods: Vec::new(),
        }
    }

    /// Append one algorithm URI to this key's advertised encryption preferences.
    ///
    /// Use [`Self::with_encryption_methods`] to replace the whole list.
    /// Neither operation changes which algorithms the provider accepts or selects.
    pub fn with_encryption_method(mut self, algorithm: impl Into<String>) -> Self {
        self.encryption_methods.push(algorithm.into());
        self
    }

    /// Replace the algorithm URIs advertised when this certificate is
    /// published for encryption. List compatible data and key transport
    /// or agreement algorithms in preference order. This does not change
    /// the algorithms the provider accepts or selects.
    pub fn with_encryption_methods(mut self, algorithms: Vec<String>) -> Self {
        self.encryption_methods = algorithms;
        self
    }

    /// Algorithm URIs to publish in preference order.
    pub fn encryption_methods(&self) -> &[String] {
        &self.encryption_methods
    }

    /// Set the passphrase that unlocks the key, when the key is encrypted.
    pub fn with_passphrase(mut self, passphrase: Passphrase) -> Self {
        self.passphrase = Some(passphrase);
        self
    }

    /// The certificate of the key's public key.
    pub fn certificate(&self) -> &CertificatePem {
        &self.certificate
    }

    /// The private key.
    pub fn key(&self) -> &PrivateKeyPem {
        &self.key
    }

    /// The passphrase that unlocks the key, when it is encrypted.
    pub fn passphrase(&self) -> Option<&Passphrase> {
        self.passphrase.as_ref()
    }
}
