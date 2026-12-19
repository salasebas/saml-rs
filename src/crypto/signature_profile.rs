use crate::binding::decode_base64;
use crate::config::XmlSignatureProfile;
use crate::constants::{digest_algorithm, signature_algorithm, transform_algorithm};
use crate::error::{crypto_err, SamlError};
use crate::xml::dom;
use bergshamra::c14n::C14nMode;
use bergshamra::core::algorithm as weak;
use bergshamra::crypto::sign::uri_matches_algorithm;
use bergshamra::keys::Key;
use bergshamra::Operation;
use std::sync::OnceLock;

const MIN_RSA_KEY_BITS: usize = 2048;

// kryptering refuses to verify with an RSA key shorter than 2048 bits on every
// build except RustCrypto with `legacy`. Outside FIPS, it checks only when the
// key verifies, not when it loads.
const PROVIDER_VERIFIES_SHORT_RSA_KEYS: bool = cfg!(all(
    feature = "crypto-rustcrypto",
    feature = "crypto-legacy-algorithms"
));

pub(crate) fn allows_canonicalization(profile: XmlSignatureProfile, uri: &str) -> bool {
    match profile {
        XmlSignatureProfile::StrictRsaSha2 => matches!(
            uri,
            transform_algorithm::EXC_C14N | transform_algorithm::EXC_C14N_WITH_COMMENTS
        ),
        XmlSignatureProfile::ExcludeWeakAlgorithms | XmlSignatureProfile::AllowWeakAlgorithms => {
            C14nMode::from_uri(uri).is_some()
        }
    }
}

pub(crate) fn allows_signature_method(profile: XmlSignatureProfile, uri: &str) -> bool {
    match profile {
        XmlSignatureProfile::StrictRsaSha2 => matches!(
            uri,
            signature_algorithm::RSA_SHA256
                | signature_algorithm::RSA_SHA384
                | signature_algorithm::RSA_SHA512
        ),
        XmlSignatureProfile::ExcludeWeakAlgorithms => !matches!(
            uri,
            weak::RSA_MD5
                | weak::RSA_RIPEMD160
                | weak::ECDSA_RIPEMD160
                | weak::HMAC_MD5
                | weak::HMAC_RIPEMD160
        ),
        XmlSignatureProfile::AllowWeakAlgorithms => true,
    }
}

pub(crate) fn allows_digest_method(profile: XmlSignatureProfile, uri: &str) -> bool {
    match profile {
        XmlSignatureProfile::StrictRsaSha2 => matches!(
            uri,
            digest_algorithm::SHA256 | digest_algorithm::SHA384 | digest_algorithm::SHA512
        ),
        XmlSignatureProfile::ExcludeWeakAlgorithms => !matches!(uri, weak::MD5 | weak::RIPEMD160),
        XmlSignatureProfile::AllowWeakAlgorithms => true,
    }
}

pub(crate) fn provider_verifies_signature_method(uri: &str) -> Result<bool, SamlError> {
    Ok(bergshamra::capabilities()
        .map_err(crypto_err)?
        .into_iter()
        .any(|capability| {
            matches!(capability.operation,
                Operation::Verify(algorithm) if uri_matches_algorithm(uri, algorithm))
        }))
}

pub(crate) fn provider_computes_digest(uri: &str) -> Result<bool, SamlError> {
    match bergshamra::crypto::digest::from_uri(uri) {
        Ok(_) => Ok(true),
        Err(bergshamra::Error::UnsupportedAlgorithm(_)) => Ok(false),
        Err(error) => Err(crypto_err(error)),
    }
}

pub(crate) struct VerificationKey {
    key: Key,
    rsa_bits: OnceLock<Option<usize>>,
}

impl VerificationKey {
    pub(crate) fn load(certificate: &str) -> Result<Self, SamlError> {
        Ok(Self {
            key: super::keys::load_certificate(certificate)?,
            rsa_bits: OnceLock::new(),
        })
    }

    pub(crate) fn for_profile(&self, profile: XmlSignatureProfile) -> Result<&Key, SamlError> {
        let required_by = match profile {
            XmlSignatureProfile::StrictRsaSha2 | XmlSignatureProfile::ExcludeWeakAlgorithms => {
                "the XML signature profile requires"
            }
            XmlSignatureProfile::AllowWeakAlgorithms if PROVIDER_VERIFIES_SHORT_RSA_KEYS => {
                return Ok(&self.key)
            }
            XmlSignatureProfile::AllowWeakAlgorithms => "the crypto provider verifies with",
        };
        let bits = match self.rsa_bits.get() {
            Some(&bits) => bits,
            None => {
                let bits = rsa_modulus_bits(&self.key)?;
                *self.rsa_bits.get_or_init(|| bits)
            }
        };
        require_rsa_size(bits, required_by)?;
        Ok(&self.key)
    }
}

pub(super) fn check_rsa_key_size(key: &Key, required_by: &str) -> Result<(), SamlError> {
    checked_rsa_bits(key, required_by).map(|_| ())
}

pub(crate) fn checked_rsa_bits(key: &Key, required_by: &str) -> Result<Option<usize>, SamlError> {
    require_rsa_size(rsa_modulus_bits(key)?, required_by)
}

fn require_rsa_size(bits: Option<usize>, required_by: &str) -> Result<Option<usize>, SamlError> {
    match bits {
        Some(bits) if bits < MIN_RSA_KEY_BITS => Err(SamlError::crypto(format!(
            "{bits}-bit RSA key is shorter than the {MIN_RSA_KEY_BITS} bits {required_by}"
        ))),
        bits => Ok(bits),
    }
}

fn rsa_modulus_bits(key: &Key) -> Result<Option<usize>, SamlError> {
    if key.algorithm_name() != "RSA" {
        return Ok(None);
    }
    let unreadable = || SamlError::crypto("RSA key modulus could not be read");
    let key_value = key.to_key_value_xml("").ok_or_else(unreadable)?;
    let document = dom::parse_document(&key_value, crate::XmlLimits::default())?;
    let modulus = document
        .root
        .children
        .iter()
        .find(|child| child.local_name == bergshamra::core::ns::node::RSA_MODULUS)
        .ok_or_else(unreadable)?;
    let modulus = decode_base64(&modulus.text)?;
    let Some(first) = modulus.iter().position(|byte| *byte != 0) else {
        return Ok(Some(0));
    };
    let leading_zero_bits =
        usize::try_from(modulus[first].leading_zeros()).map_err(|_| unreadable())?;
    Ok(Some((modulus.len() - first) * 8 - leading_zero_bits))
}
