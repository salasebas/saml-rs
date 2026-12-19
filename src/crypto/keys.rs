use crate::config::{
    CertificatePem, Credentials, HmacSecret, Passphrase, SignatureAlgorithm, X509Credential,
};
use crate::entity::PrivateKey;
use crate::error::{crypto_err, ResourceLimit, SamlError};
use crate::util::normalize_cert_string;
use bergshamra::crypto::sign::{
    canonical_signature_uri, is_hmac_algorithm, key_algorithm_matches_signature_uri,
};
#[cfg(test)]
use bergshamra::keys::keyinfo::build_x509_key_info;
use bergshamra::keys::loader::{load_hmac_key, load_pem_auto, load_x509_cert_pem};
use bergshamra::keys::x509::{validate_cert_chain, CertValidationConfig};
use bergshamra::keys::{Key, KeyUsage};
use kryptering::KeyAlgorithm;
use std::borrow::Cow;

pub(crate) fn read_private_key(pem: &str, password: Option<&str>) -> Result<Key, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    load_pem_auto(pem.as_bytes(), password).map_err(crypto_err)
}

impl PrivateKey {
    fn validated(credential: &X509Credential, key: Key, usage: KeyUsage) -> Self {
        if credential.passphrase().is_none()
            && matches!(
                (key.data.algorithm(), usage),
                (KeyAlgorithm::Rsa, _) | (KeyAlgorithm::Ec(_), KeyUsage::Sign)
            )
        {
            Self::Prepared(key)
        } else {
            Self::pem(credential)
        }
    }

    fn load(&self) -> Result<Key, SamlError> {
        match self {
            Self::Prepared(key) => Ok(key.clone()),
            Self::Pem(pem, pass) => {
                read_private_key(pem.as_str(), pass.as_ref().map(Passphrase::as_str))
            }
        }
    }
}

impl crate::entity::EntitySetting {
    pub(crate) fn signing_key(&self) -> Result<Key, SamlError> {
        self.private_key
            .as_ref()
            .ok_or_else(|| SamlError::MissingKey("private_key".into()))?
            .load()
    }
}

pub(crate) fn check_credentials(
    credentials: &Credentials,
    signature: &SignatureAlgorithm,
) -> Result<(Option<PrivateKey>, Vec<PrivateKey>), SamlError> {
    if cfg!(feature = "crypto-fips") && *signature == SignatureAlgorithm::Ed25519 {
        return Err(SamlError::Unsupported(
            "Ed25519 signing is unavailable with crypto-fips".into(),
        ));
    }
    if let Some(signer) = credentials.external_signer() {
        let key = load_published_certificate(&signer.certificate, "external signing credential")?;
        if signature.as_uri() != crate::constants::signature_algorithm::RSA_SHA256
            || key.algorithm_name() != "RSA"
        {
            return Err(SamlError::Invalid(
                "external signing requires RSA-SHA256 and an RSA certificate".into(),
            ));
        }
        super::signature_profile::check_rsa_key_size(&key, "external signing requires")?;
    }
    let signing = if let Some(credential) = credentials.signing_credential() {
        let key = check_credential(credential, "signing credential")?;
        let method = signature.as_uri();
        if !is_hmac_algorithm(method)
            && canonical_signature_uri(method).is_some()
            && !key_algorithm_matches_signature_uri(method, key.data.algorithm())
        {
            return Err(SamlError::Invalid(format!(
                "signing algorithm {method} does not match the {} signing key",
                key.algorithm_name()
            )));
        }
        Some(PrivateKey::validated(credential, key, KeyUsage::Sign))
    } else {
        None
    };
    for (index, certificate) in credentials
        .additional_signing_certificates()
        .iter()
        .enumerate()
    {
        load_published_certificate(
            certificate,
            &format!("additional signing certificate at index {index}"),
        )?;
    }
    let mut decryption = Vec::with_capacity(credentials.decryption_credentials().len());
    for (index, credential) in credentials.decryption_credentials().iter().enumerate() {
        let key = check_credential(
            credential,
            &format!("decryption credential at index {index}"),
        )?;
        decryption.push(PrivateKey::validated(credential, key, KeyUsage::Decrypt));
    }
    Ok((signing, decryption))
}

pub(super) fn check_credential(credential: &X509Credential, name: &str) -> Result<Key, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    let key = load_pem_auto(
        credential.key().as_str().as_bytes(),
        credential.passphrase().map(Passphrase::as_str),
    )
    .map_err(|error| credential_error(name, "the private key does not load", error))?;
    if !key.has_private_key() {
        return Err(SamlError::crypto(format!(
            "{name}: the private key PEM holds only a public key"
        )));
    }
    let certificate = load_published_certificate(credential.certificate(), name)?;
    if public_key(&key, name)? != public_key(&certificate, name)? {
        return Err(SamlError::crypto(format!(
            "{name}: the private key does not match the certificate"
        )));
    }
    Ok(key)
}

fn load_published_certificate(certificate: &CertificatePem, name: &str) -> Result<Key, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    let published = normalize_cert_string(certificate.as_str());
    let pem = to_cert_pem(&published)
        .ok_or_else(|| SamlError::crypto(format!("{name}: the certificate does not load")))?;
    load_x509_cert_pem(pem.as_bytes())
        .map_err(|error| credential_error(name, "the certificate does not load", error))
}

fn public_key(key: &Key, name: &str) -> Result<Vec<u8>, SamlError> {
    key.data
        .export_public()
        .map_err(|error| credential_error(name, "the public key does not export", error))
}

fn credential_error(
    name: &str,
    problem: &str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> SamlError {
    SamlError::Crypto {
        message: format!("{name}: {problem}"),
        source: Some(Box::new(source)),
    }
}

pub(crate) fn load_decryption_keys(keys: &[PrivateKey]) -> Result<Vec<Key>, SamlError> {
    if keys.is_empty() {
        return Err(SamlError::MissingKey("decryption_key".into()));
    }
    keys.iter().map(PrivateKey::load).collect()
}

pub(crate) fn load_hmac_secret(secret: &HmacSecret) -> Result<Key, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    load_hmac_key(secret.as_bytes()).map_err(crypto_err)
}

fn to_cert_pem(cert: &str) -> Option<Cow<'_, str>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----\n";
    const END: &str = "-----END CERTIFICATE-----\n";
    if cert.contains("BEGIN CERTIFICATE") {
        return Some(Cow::Borrowed(cert));
    }
    let b64 = if cert.contains(['\n', '\r', ' ', '\t']) {
        Cow::Owned(normalize_cert_string(cert))
    } else {
        Cow::Borrowed(cert)
    };
    if !b64.is_ascii() {
        return None;
    }
    let mut pem =
        String::with_capacity(BEGIN.len() + b64.len() + b64.len().div_ceil(64) + END.len());
    pem.push_str(BEGIN);
    for start in (0..b64.len()).step_by(64) {
        pem.push_str(&b64[start..(start + 64).min(b64.len())]);
        pem.push('\n');
    }
    pem.push_str(END);
    Some(Cow::Owned(pem))
}

pub(crate) fn load_certificate(cert: &str) -> Result<Key, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    let pem =
        to_cert_pem(cert).ok_or_else(|| SamlError::crypto("certificate is not base64 text"))?;
    load_x509_cert_pem(pem.as_bytes()).map_err(crypto_err)
}

struct ChainCertificate<'a> {
    text: &'a str,
    der: Vec<u8>,
    public_key: Vec<u8>,
}

const MAX_X509_DATA_CERTIFICATES: usize = 8;

#[derive(Default)]
pub(crate) struct CertificateChains<'a> {
    selected: std::collections::HashMap<Vec<&'a str>, &'a str>,
    certificate_count: usize,
}

impl<'a> CertificateChains<'a> {
    /// Select the end-entity key of one X509Data, reusing the decision within this import.
    pub(crate) fn select(&mut self, certificates: &[&'a str]) -> Result<&'a str, SamlError> {
        const MAX_CHAIN_CERTIFICATES: usize = 32;

        if let [sole] = certificates {
            return Ok(sole);
        }
        if certificates.len() > MAX_X509_DATA_CERTIFICATES {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::X509DataCertificates,
                maximum: MAX_X509_DATA_CERTIFICATES,
            });
        }
        if let Some(key) = self.selected.get(certificates) {
            return Ok(key);
        }
        if self.certificate_count + certificates.len() > MAX_CHAIN_CERTIFICATES {
            return Err(SamlError::LimitExceeded {
                limit: ResourceLimit::X509ChainCertificates,
                maximum: MAX_CHAIN_CERTIFICATES,
            });
        }
        let key = chain_key_certificate(certificates)?;
        self.certificate_count += certificates.len();
        self.selected.insert(certificates.to_vec(), key);
        Ok(key)
    }
}

fn chain_key_certificate<'a>(certificates: &[&'a str]) -> Result<&'a str, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    let chain = certificates
        .iter()
        .map(|text| chain_certificate(text))
        .collect::<Result<Vec<_>, _>>()?;
    let mut keys: Vec<&ChainCertificate<'a>> = Vec::new();
    let mut key_index = Vec::with_capacity(chain.len());
    for certificate in &chain {
        let index = match keys
            .iter()
            .position(|key| key.public_key == certificate.public_key)
        {
            Some(index) => index,
            None => {
                keys.push(certificate);
                keys.len() - 1
            }
        };
        key_index.push(index);
    }
    let mut issued_keys: Vec<Vec<usize>> = vec![Vec::new(); keys.len()];
    for (issuer, &issuer_key) in chain.iter().zip(&key_index) {
        for (subject, &subject_key) in chain.iter().zip(&key_index) {
            if issuer_key != subject_key
                && !issued_keys[issuer_key].contains(&subject_key)
                && issued_by(&subject.der, &issuer.der)
            {
                issued_keys[issuer_key].push(subject_key);
            }
        }
    }
    let not_one_key = || {
        SamlError::Invalid(
            "the certificates of a KeyDescriptor X509Data do not identify one key".into(),
        )
    };
    let ends: Vec<usize> = (0..keys.len())
        .filter(|&key| issued_keys[key].is_empty())
        .collect();
    let [end] = ends[..] else {
        return Err(not_one_key());
    };
    let mut reaching_end = vec![end];
    while let Some(key) = (0..keys.len()).find(|key| {
        !reaching_end.contains(key)
            && issued_keys[*key]
                .iter()
                .any(|subject_key| reaching_end.contains(subject_key))
    }) {
        reaching_end.push(key);
    }
    if reaching_end.len() != keys.len() {
        return Err(not_one_key());
    }
    Ok(keys[end].text)
}

fn chain_certificate(text: &str) -> Result<ChainCertificate<'_>, SamlError> {
    let does_not_load = |source: SamlError| SamlError::Crypto {
        message:
            "a certificate of a KeyDescriptor X509Data with several certificates does not load"
                .into(),
        source: Some(Box::new(source)),
    };
    let key = load_certificate(text).map_err(does_not_load)?;
    match (key.x509_chain.first(), key.to_spki_der()) {
        (Some(der), Some(public_key)) => Ok(ChainCertificate {
            text,
            der: der.clone(),
            public_key,
        }),
        (None, _) | (_, None) => Err(does_not_load(SamlError::crypto(
            "certificate did not load as one X.509 certificate with a public key",
        ))),
    }
}

fn issued_by(subject: &[u8], issuer: &[u8]) -> bool {
    validate_cert_chain(
        subject,
        &[],
        &CertValidationConfig {
            trusted_certs: &[issuer.to_vec()],
            untrusted_certs: &[],
            crls: &[],
            verification_time: None,
            skip_time_checks: true,
        },
    )
    .is_ok()
}

#[cfg(test)]
fn build_key_info(cert: &str) -> String {
    let b64 = normalize_cert_string(cert);
    build_x509_key_info(&[b64.as_str()])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP_PRIVKEY: &str =
        include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    // RustCrypto decrypts this PEM. AWS-LC and FIPS reject it.
    #[cfg(crypto)]
    const SP_PRIVKEY_ENC: &str =
        include_str!("../../tests/fixtures/key/sp/privkey.encrypted.pkcs8.pem");
    const SP_CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.cer");
    const IDP_CERT: &str = include_str!("../../tests/fixtures/key/idp/cert.cer");
    #[cfg(feature = "crypto-rustcrypto")]
    const SP_PASS: &str = "VHOSp5RUiBcrsjrcAuXFwU1NKCkGA8px";

    #[test]
    fn loads_unencrypted_private_key() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        assert!(key.has_private_key());
        assert_eq!(key.algorithm_name(), "RSA");
        Ok(())
    }

    #[test]
    #[cfg(feature = "crypto-rustcrypto")]
    fn loads_each_additional_decryption_key_with_its_own_passphrase(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::config::{CertificatePem, Passphrase, PrivateKeyPem};

        let protected = X509Credential::new(
            CertificatePem::new(SP_CERT),
            PrivateKeyPem::new(SP_PRIVKEY_ENC),
        )
        .with_passphrase(Passphrase::new(SP_PASS));
        let keys = load_decryption_keys(&[SP_PRIVKEY.into(), PrivateKey::pem(&protected)])?;
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(Key::has_private_key));
        Ok(())
    }

    #[test]
    #[cfg(feature = "crypto-rustcrypto")]
    fn loads_encrypted_private_key_with_passphrase() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY_ENC, Some(SP_PASS))?;
        assert!(key.has_private_key());
        Ok(())
    }

    #[test]
    #[cfg(all(
        any(feature = "crypto-aws-lc", feature = "crypto-fips"),
        not(feature = "crypto-rustcrypto")
    ))]
    fn rejects_encrypted_private_key_when_provider_does_not_support_it() {
        assert!(matches!(
            read_private_key(SP_PRIVKEY_ENC, Some("unused")),
            Err(SamlError::Crypto {
                source: Some(_),
                ..
            })
        ));
    }

    #[test]
    fn loads_certificate_and_builds_key_info() -> Result<(), Box<dyn std::error::Error>> {
        let key = load_certificate(IDP_CERT)?;
        assert_eq!(key.algorithm_name(), "RSA");
        let spki = key.to_spki_der().ok_or("missing public key")?;
        let bare = normalize_cert_string(IDP_CERT);
        let wrapped = format!(" \t{}\r\n{} ", &bare[..63], &bare[63..]);
        for text in [&bare, &wrapped] {
            let loaded = load_certificate(text)?;
            assert_eq!(loaded.to_spki_der().as_deref(), Some(spki.as_slice()));
        }

        let key_info = build_key_info(SP_CERT);
        assert!(key_info.contains("<ds:X509Certificate>"));
        assert!(key_info.contains("xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\""));
        Ok(())
    }

    #[test]
    fn rejects_non_ascii_bare_certificate_across_pem_line_boundary() {
        let cert = format!("{}\u{a0}AAAA", "A".repeat(63));
        assert!(matches!(
            load_certificate(&cert),
            Err(SamlError::Crypto { message, .. }) if message == "certificate is not base64 text"
        ));
    }
}
