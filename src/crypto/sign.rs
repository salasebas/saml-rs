use super::keys::{load_certificate, load_hmac_secret, read_private_key};
use super::signature_profile::check_verification_key;
use crate::binding::{encode_base64, xml_escape};
use crate::config::{HmacSecret, XmlSignatureProfile};
use crate::constants::{digest_algorithm, namespace, signature_algorithm, transform_algorithm};
use crate::entity::EntitySetting;
use crate::error::{crypto_err, xml_err, SamlError};
use crate::util::normalize_cert_string;
use crate::xml::dom::{self, is_xml_whitespace_char, Node, QualifiedElement, XmlLimits};
use crate::xml::name::{is_ncname, validate_namespace_prefix};
use bergshamra::keys::Key;
use bergshamra::{sign, DsigContext, KeysManager};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::BTreeSet;

const XML_SCHEMA_INSTANCE_NAMESPACE: &str = "http://www.w3.org/2001/XMLSchema-instance";
const DEFAULT_NAMESPACE_TOKEN: &str = "#default";

fn reference_digest_for_signature(sig_alg: &str) -> &'static str {
    match sig_alg {
        signature_algorithm::RSA_SHA1
        | signature_algorithm::DSA_SHA1
        | signature_algorithm::HMAC_SHA1 => digest_algorithm::SHA1,
        signature_algorithm::RSA_SHA384 => digest_algorithm::SHA384,
        signature_algorithm::RSA_SHA512 => digest_algorithm::SHA512,
        _ => digest_algorithm::SHA256,
    }
}

fn require_operation_key<T>(
    key: Result<Option<T>, impl std::error::Error + Send + Sync + 'static>,
    missing: &'static str,
) -> Result<T, SamlError> {
    key.map_err(crypto_err)?
        .ok_or_else(|| SamlError::MissingKey(missing.into()))
}

fn find_assertion(root: &Node) -> Option<&Node> {
    if root.local_name == "Assertion" {
        return Some(root);
    }
    root.children.iter().find(|c| c.local_name == "Assertion")
}

enum SignatureSlot {
    At(usize),
    ExpandEmpty { name: String, end: usize },
}

fn signature_slot(xml: &str, target: &Node) -> Result<SignatureSlot, SamlError> {
    if let Some(issuer) = target
        .children
        .first()
        .filter(|child| child.local_name == "Issuer")
    {
        return Ok(SignatureSlot::At(issuer.end));
    }
    let element = &xml[target.start..target.end];
    let mut reader = Reader::from_str(element);
    match reader.read_event().map_err(xml_err)? {
        Event::Empty(tag) => Ok(SignatureSlot::ExpandEmpty {
            name: tag.name().into_inner().to_owned(),
            end: target.end,
        }),
        Event::Start(_) => Ok(SignatureSlot::At(
            target.start + usize::try_from(reader.buffer_position()).map_err(xml_err)?,
        )),
        other @ (Event::End(_)
        | Event::Text(_)
        | Event::CData(_)
        | Event::Comment(_)
        | Event::Decl(_)
        | Event::PI(_)
        | Event::DocType(_)
        | Event::GeneralRef(_)
        | Event::Eof) => Err(SamlError::xml(format!(
            "signing target does not start with an element tag: {other:?}"
        ))),
    }
}

/// Prefixes of the `xsi:type` values in the signed element and its
/// descendants, with `#default` for an unprefixed value.
///
/// Exclusive canonicalization renders a namespace declaration only where an
/// element or attribute name uses its prefix, so a declaration that only a
/// QName value uses is in the digest only when the `PrefixList` names it.
fn xsi_type_prefixes(xml: &str, target: &Node) -> Result<BTreeSet<String>, SamlError> {
    let root = dom::parse_qualified_document(xml, XmlLimits::default())?;
    let mut signed = &root;
    while signed.start != target.start {
        signed = signed
            .children
            .iter()
            .find(|child| child.start <= target.start && target.start < child.end)
            .ok_or_else(|| SamlError::xml("signing target is not an element of the document"))?;
    }
    let mut prefixes = BTreeSet::new();
    let mut pending: Vec<&QualifiedElement> = vec![signed];
    while let Some(element) = pending.pop() {
        let xsi_types = element.attrs.iter().filter(|(namespace, name, _)| {
            namespace.as_deref() == Some(XML_SCHEMA_INSTANCE_NAMESPACE) && name == "type"
        });
        for prefix in xsi_types.filter_map(|(_, _, value)| qname_prefix(value)) {
            // Bergshamra splits a `PrefixList` at every Unicode whitespace
            // character, and U+1680 is also an XML name character.
            if prefix.chars().any(char::is_whitespace) {
                return Err(SamlError::Invalid(format!(
                    "the xsi:type prefix `{prefix}` holds a character that the signature provider reads as a PrefixList separator"
                )));
            }
            prefixes.insert(prefix.to_owned());
        }
        pending.extend(&element.children);
    }
    Ok(prefixes)
}

/// The `PrefixList` entry for the namespace a QName value resolves its prefix
/// with: `#default` without a prefix. A value that is not a QName resolves
/// through no declaration, and the reserved `xml` and `xmlns` prefixes
/// cannot be redeclared.
fn qname_prefix(value: &str) -> Option<&str> {
    let value = value.trim_matches(is_xml_whitespace_char);
    match value.split_once(':') {
        None => is_ncname(value).then_some(DEFAULT_NAMESPACE_TOKEN),
        Some((prefix, local_name)) => {
            (is_ncname(prefix) && is_ncname(local_name) && !matches!(prefix, "xml" | "xmlns"))
                .then_some(prefix)
        }
    }
}

fn is_exclusive_canonicalization(algorithm: &str) -> bool {
    matches!(
        algorithm,
        transform_algorithm::EXC_C14N | transform_algorithm::EXC_C14N_WITH_COMMENTS
    )
}

fn transform_xml(prefix: &str, algorithm: &str, inclusive_prefixes: &BTreeSet<String>) -> String {
    let algorithm_attribute = xml_escape(algorithm);
    if !is_exclusive_canonicalization(algorithm) || inclusive_prefixes.is_empty() {
        return format!("<{prefix}:Transform Algorithm=\"{algorithm_attribute}\"/>");
    }
    let prefix_list = inclusive_prefixes
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "<{prefix}:Transform Algorithm=\"{algorithm_attribute}\"><ec:InclusiveNamespaces xmlns:ec=\"{exc}\" PrefixList=\"{prefix_list}\"/></{prefix}:Transform>",
        exc = transform_algorithm::EXC_C14N,
    )
}

fn insert_signature(xml: &str, slot: SignatureSlot, signature: &str) -> Result<String, SamlError> {
    match slot {
        SignatureSlot::At(position) => Ok(format!(
            "{}{signature}{}",
            &xml[..position],
            &xml[position..]
        )),
        SignatureSlot::ExpandEmpty { name, end } => {
            let open = xml[..end]
                .strip_suffix("/>")
                .ok_or_else(|| SamlError::xml("empty-element tag does not end with '/>'"))?;
            Ok(format!("{open}>{signature}</{name}>{}", &xml[end..]))
        }
    }
}

#[cfg(test)]
pub(crate) fn sign_saml_xml(
    xml: &str,
    sign_message: bool,
    key: &Key,
    cert: &str,
    sig_alg: &str,
    transforms: &[String],
    prefix: Option<&str>,
) -> Result<String, SamlError> {
    embed_signature(
        xml,
        sign_message,
        signing_context(key),
        Some(cert),
        (sig_alg, None),
        transforms,
        prefix.unwrap_or("ds"),
    )
}

pub(crate) fn sign_metadata(
    xml: &str,
    publisher: &crate::X509Credential,
) -> Result<String, SamlError> {
    let key = super::keys::check_credential(publisher, "metadata signing credential")?;
    super::signature_profile::check_rsa_key_size(&key, "metadata signing requires")?;
    embed_signature(
        xml,
        true,
        signing_context(&key),
        Some(publisher.certificate().as_str()),
        (crate::constants::signature_algorithm::RSA_SHA256, None),
        &[],
        "ds",
    )
}

fn embed_signature(
    xml: &str,
    sign_message: bool,
    ctx: DsigContext,
    cert: Option<&str>,
    methods: (&str, Option<&str>),
    transforms: &[String],
    prefix: &str,
) -> Result<String, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    let limits = crate::XmlLimits {
        max_depth: super::document::MAX_DEPTH,
        ..crate::XmlLimits::default()
    };
    let doc = dom::parse_document(xml, limits)?;
    let target = if sign_message {
        &doc.root
    } else {
        find_assertion(&doc.root)
            .ok_or_else(|| SamlError::MissingMetadata("Assertion to sign".into()))?
    };
    let id = target
        .attr("ID")
        .or_else(|| target.attr("AssertionID"))
        .ok_or_else(|| SamlError::Invalid("signing target has no ID".into()))?;
    let (sig_alg, digest) = methods;
    let digest = digest.unwrap_or_else(|| reference_digest_for_signature(sig_alg));

    validate_namespace_prefix("signature prefix", prefix)?;
    let key_info = cert
        .map(|cert| {
            let cert_b64 = xml_escape(&normalize_cert_string(cert));
            format!("<{prefix}:KeyInfo><{prefix}:X509Data><{prefix}:X509Certificate>{cert_b64}</{prefix}:X509Certificate></{prefix}:X509Data></{prefix}:KeyInfo>")
        })
        .unwrap_or_default();
    let id = xml_escape(id);
    let sig_alg = xml_escape(sig_alg);
    let default_transforms = [
        transform_algorithm::ENVELOPED_SIGNATURE.to_string(),
        transform_algorithm::EXC_C14N.to_string(),
    ];
    let effective = if transforms.is_empty() {
        &default_transforms[..]
    } else {
        transforms
    };
    let inclusive_prefixes = if effective
        .iter()
        .any(|algorithm| is_exclusive_canonicalization(algorithm))
    {
        xsi_type_prefixes(xml, target)?
    } else {
        BTreeSet::new()
    };
    let transforms_xml: String = effective
        .iter()
        .map(|algorithm| transform_xml(prefix, algorithm, &inclusive_prefixes))
        .collect();
    let signature = format!(
        "<{p}:Signature xmlns:{p}=\"{dsig}\"><{p}:SignedInfo><{p}:CanonicalizationMethod Algorithm=\"{exc}\"/><{p}:SignatureMethod Algorithm=\"{sig_alg}\"/><{p}:Reference URI=\"#{id}\"><{p}:Transforms>{transforms_xml}</{p}:Transforms><{p}:DigestMethod Algorithm=\"{digest}\"/><{p}:DigestValue></{p}:DigestValue></{p}:Reference></{p}:SignedInfo><{p}:SignatureValue></{p}:SignatureValue>{key_info}</{p}:Signature>",
        p = prefix,
        dsig = namespace::DSIG,
        exc = transform_algorithm::EXC_C14N,
    );

    let templated = insert_signature(xml, signature_slot(xml, target)?, &signature)?;

    sign(&ctx, &templated).map_err(crypto_err)
}

fn signing_context(key: &Key) -> DsigContext {
    let mut manager = KeysManager::new();
    manager.add_key(key.clone());
    DsigContext::new(manager).with_insecure(true)
}

type SignCallback =
    dyn Fn(&[u8]) -> kryptering::Result<Vec<u8>> + Send + Sync + std::panic::RefUnwindSafe;

#[derive(Clone)]
pub(crate) struct ExternalSigner {
    pub(crate) certificate: crate::CertificatePem,
    callback: std::sync::Arc<SignCallback>,
}

#[derive(thiserror::Error)]
#[error("external signing failed")]
struct SigningFailure(#[source] Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Debug for SigningFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl ExternalSigner {
    pub(crate) fn new<E: std::error::Error + Send + Sync + 'static>(
        certificate: crate::CertificatePem,
        sign: impl Fn(&[u8]) -> Result<Vec<u8>, E> + Send + Sync + std::panic::RefUnwindSafe + 'static,
    ) -> Self {
        Self {
            certificate,
            callback: std::sync::Arc::new(move |data| {
                sign(data).map_err(|error| {
                    kryptering::Error::Io(std::io::Error::other(SigningFailure(Box::new(error))))
                })
            }),
        }
    }
}

impl std::fmt::Debug for ExternalSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalSigner(<redacted>)")
    }
}

impl PartialEq for ExternalSigner {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.callback, &other.callback)
            && self.certificate == other.certificate
    }
}

impl Eq for ExternalSigner {}

impl kryptering::Signer for ExternalSigner {
    fn algorithm(&self) -> kryptering::SignatureAlgorithm {
        kryptering::SignatureAlgorithm::RsaPkcs1v15(kryptering::HashAlgorithm::Sha256)
    }

    fn sign(&self, data: &[u8]) -> kryptering::Result<Vec<u8>> {
        let signature = (self.callback)(data)?;
        let invalid = || {
            kryptering::Error::Crypto(
                "external signature does not verify with the signing certificate".into(),
            )
        };
        let key = load_certificate(self.certificate.as_str()).map_err(|_| invalid())?;
        if !verify_with_key(data, &signature, &key, signature_algorithm::RSA_SHA256)
            .map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        Ok(signature)
    }
}

pub(crate) enum SigningCredential<'a> {
    PrivateKey {
        key: Key,
        certificate: Option<&'a str>,
        digest: Option<&'a str>,
    },
    External(&'a ExternalSigner, Option<&'a str>),
    HmacSecret(Key),
}

impl<'a> SigningCredential<'a> {
    pub(crate) fn from_setting(setting: &'a EntitySetting) -> Result<Self, SamlError> {
        if bergshamra::crypto::sign::is_hmac_algorithm(&setting.request_signature_algorithm) {
            let secret = setting
                .hmac_secret
                .as_ref()
                .ok_or_else(|| SamlError::MissingKey("hmac_secret".into()))?;
            return Ok(Self::HmacSecret(load_hmac_secret(secret)?));
        }
        let digest = setting
            .reference_digest
            .as_ref()
            .map(crate::DigestAlgorithm::as_uri);
        if let Some(signer) = &setting.external_signer {
            return Ok(Self::External(signer, digest));
        }
        let pem = setting
            .private_key
            .as_deref()
            .ok_or_else(|| SamlError::MissingKey("private_key".into()))?;
        Ok(Self::PrivateKey {
            key: read_private_key(pem, setting.private_key_pass.as_deref())?,
            certificate: setting.signing_cert.as_deref(),
            digest,
        })
    }

    pub(crate) fn require_certificate(&self) -> Result<(), SamlError> {
        match self {
            Self::PrivateKey {
                certificate: None, ..
            } => Err(SamlError::MissingKey("signing_cert".into())),
            Self::PrivateKey {
                certificate: Some(_),
                ..
            }
            | Self::External(..)
            | Self::HmacSecret(_) => Ok(()),
        }
    }

    pub(crate) fn sign_detached(
        &self,
        octet_string: &str,
        sig_alg: &str,
    ) -> Result<String, SamlError> {
        let key = match self {
            Self::External(signer, _) => {
                if sig_alg != signature_algorithm::RSA_SHA256 {
                    return Err(SamlError::Invalid(
                        "external signing requires RSA-SHA256".into(),
                    ));
                }
                return kryptering::Signer::sign(*signer, octet_string.as_bytes())
                    .map(|bytes| encode_base64(&bytes))
                    .map_err(crypto_err);
            }
            Self::PrivateKey { key, .. } | Self::HmacSecret(key) => key,
        };
        sign_octet_string(octet_string, key, sig_alg)
    }

    pub(crate) fn sign_xml(
        &self,
        xml: &str,
        sign_message: bool,
        sig_alg: &str,
        transforms: &[String],
        prefix: &str,
    ) -> Result<String, SamlError> {
        match self {
            Self::PrivateKey {
                key,
                certificate,
                digest,
            } => {
                let certificate =
                    certificate.ok_or_else(|| SamlError::MissingKey("signing_cert".into()))?;
                embed_signature(
                    xml,
                    sign_message,
                    signing_context(key),
                    Some(certificate),
                    (sig_alg, *digest),
                    transforms,
                    prefix,
                )
            }
            Self::External(signer, digest) => embed_signature(
                xml,
                sign_message,
                DsigContext::new(KeysManager::new()).with_hsm_signer(Box::new((*signer).clone())),
                Some(signer.certificate.as_str()),
                (sig_alg, *digest),
                transforms,
                prefix,
            ),
            Self::HmacSecret(key) => embed_signature(
                xml,
                sign_message,
                signing_context(key),
                None,
                (sig_alg, None),
                transforms,
                prefix,
            ),
        }
    }
}

pub(crate) fn sign_octet_string(
    octet_string: &str,
    key: &Key,
    sig_alg: &str,
) -> Result<String, SamlError> {
    super::provider::ensure_crypto_provider_initialized()?;
    let signing = require_operation_key(key.to_signing_key(), "no signing key")?;
    let alg = bergshamra::crypto::sign::from_uri(sig_alg).map_err(crypto_err)?;
    let signature = alg
        .sign(&signing, octet_string.as_bytes())
        .map_err(crypto_err)?;
    Ok(encode_base64(&signature))
}

#[cfg(test)]
pub(crate) fn verify_octet_string_signature(
    octet_string: &str,
    signature_b64: &str,
    cert: &str,
    sig_alg: &str,
) -> Result<bool, SamlError> {
    verify_message_signature_under_profile(
        octet_string,
        &crate::binding::decode_base64(signature_b64)?,
        cert,
        sig_alg,
        XmlSignatureProfile::AllowWeakAlgorithms,
    )
}

pub(crate) fn verify_message_signature_under_profile(
    octet_string: &str,
    signature: &[u8],
    cert: &str,
    sig_alg: &str,
    profile: XmlSignatureProfile,
) -> Result<bool, SamlError> {
    let key = load_certificate(cert)?;
    check_verification_key(profile, &key)?;
    verify_with_key(octet_string.as_bytes(), signature, &key, sig_alg)
}

pub(crate) fn verify_hmac_message_signature(
    octet_string: &str,
    signature: &[u8],
    secret: &HmacSecret,
    sig_alg: &str,
) -> Result<bool, SamlError> {
    verify_with_key(
        octet_string.as_bytes(),
        signature,
        &load_hmac_secret(secret)?,
        sig_alg,
    )
}

fn verify_with_key(
    data: &[u8],
    signature: &[u8],
    key: &Key,
    sig_alg: &str,
) -> Result<bool, SamlError> {
    let verifying = require_operation_key(key.to_signing_key(), "no verification key")?;
    // Bergshamra errors on unsupported SigAlg, mismatched key type or malformed signature.
    let Ok(algorithm) = bergshamra::crypto::sign::from_uri(sig_alg) else {
        return Ok(false);
    };
    Ok(matches!(
        algorithm.verify(&verifying, data, signature),
        Ok(true)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "crypto-rustcrypto")]
    use crate::constants::signature_algorithm::RSA_SHA1;
    use crate::constants::signature_algorithm::{RSA_SHA256, RSA_SHA256_MGF1, RSA_SHA512};
    use crate::crypto::keys::read_private_key;
    use crate::crypto::verify::verify_signature;
    use crate::entity::EntitySetting;

    const SP_PRIVKEY: &str =
        include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
    const SP_CERT: &str = include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");
    const RESPONSE: &str = include_str!("../../tests/fixtures/misc/response.xml");

    const AUTHN_REQUEST: &str = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer></samlp:AuthnRequest>";

    #[test]
    fn digest_mapping_matches_xmlsig_values() {
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::RSA_SHA1),
            "http://www.w3.org/2000/09/xmldsig#sha1"
        );
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::DSA_SHA1),
            digest_algorithm::SHA1
        );
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::HMAC_SHA1),
            digest_algorithm::SHA1
        );
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::RSA_SHA256),
            digest_algorithm::SHA256
        );
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::RSA_SHA256_MGF1),
            digest_algorithm::SHA256
        );
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::RSA_SHA384),
            digest_algorithm::SHA384
        );
        assert_eq!(
            reference_digest_for_signature(signature_algorithm::RSA_SHA512),
            digest_algorithm::SHA512
        );
        for alg in [
            signature_algorithm::ECDSA_SHA256,
            signature_algorithm::ECDSA_SHA384,
            signature_algorithm::ECDSA_SHA512,
            signature_algorithm::EDDSA_ED25519,
            "unknown",
        ] {
            assert_eq!(
                reference_digest_for_signature(alg),
                digest_algorithm::SHA256,
                "{alg}"
            );
        }
    }

    #[test]
    fn operation_key_maps_provider_failure_to_crypto() {
        let result = require_operation_key::<()>(
            Err(std::io::Error::other("provider import failed")),
            "missing",
        );

        assert!(matches!(
            result,
            Err(SamlError::Crypto { source: Some(source), .. })
                if source.to_string() == "provider import failed"
        ));
    }

    #[test]
    fn operation_key_preserves_missing_key_error() {
        let result =
            require_operation_key::<()>(Ok::<Option<()>, std::io::Error>(None), "no signing key");

        assert!(matches!(
            result,
            Err(SamlError::MissingKey(message)) if message == "no signing key"
        ));
    }

    #[test]
    fn sign_message_then_verify_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        #[cfg(feature = "crypto-rustcrypto")]
        let algorithms = [RSA_SHA1, RSA_SHA256, RSA_SHA512];
        #[cfg(not(feature = "crypto-rustcrypto"))]
        let algorithms = [RSA_SHA256, RSA_SHA512];
        for alg in algorithms {
            let signed = sign_saml_xml(AUTHN_REQUEST, true, &key, SP_CERT, alg, &[], None)?;
            assert!(signed.contains("<ds:Signature"));
            assert!(!signed.contains("<ds:SignatureValue></ds:SignatureValue>"));
            let (verified, _) = verify_signature(&signed, &[SP_CERT.to_string()])?;
            assert!(verified, "self-signed AuthnRequest should verify ({alg})");
        }
        Ok(())
    }

    #[test]
    fn sign_message_with_rsa_pss_sha256_then_verify() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let signed = sign_saml_xml(
            AUTHN_REQUEST,
            true,
            &key,
            SP_CERT,
            RSA_SHA256_MGF1,
            &[],
            None,
        )?;
        assert!(signed.contains("<ds:Signature"));
        assert!(signed.contains(RSA_SHA256_MGF1));
        assert!(!signed.contains("<ds:SignatureValue></ds:SignatureValue>"));
        let (verified, _) = verify_signature(&signed, &[SP_CERT.to_string()])?;
        assert!(verified, "self-signed PSS AuthnRequest should verify");
        Ok(())
    }

    #[test]
    fn sign_assertion_then_verify_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let signed = sign_saml_xml(RESPONSE, false, &key, SP_CERT, RSA_SHA256, &[], None)?;
        let (verified, content) = verify_signature(&signed, &[SP_CERT.to_string()])?;
        assert!(verified, "signed assertion should verify");
        assert!(content.ok_or("expected assertion")?.contains("Assertion"));
        Ok(())
    }

    #[test]
    fn signature_goes_after_issuer_or_first() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let with_issuer = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\" ProviderName=\"SP > portal\"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer><samlp:Extensions/><samlp:NameIDPolicy/></samlp:AuthnRequest>";
        let without_issuer = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\" ProviderName=\"SP > portal\"><samlp:Extensions/><samlp:NameIDPolicy/></samlp:AuthnRequest>";
        let empty = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\" ProviderName=\"SP > portal\" />";
        let cases: [(&str, &[&str]); 3] = [
            (
                with_issuer,
                &["Issuer", "Signature", "Extensions", "NameIDPolicy"],
            ),
            (without_issuer, &["Signature", "Extensions", "NameIDPolicy"]),
            (empty, &["Signature"]),
        ];
        for (request, expected_children) in cases {
            let signed = sign_saml_xml(request, true, &key, SP_CERT, RSA_SHA256, &[], None)?;
            let root = dom::parse_document(&signed, crate::XmlLimits::default())?.root;
            let children: Vec<&str> = root
                .children
                .iter()
                .map(|c| c.local_name.as_str())
                .collect();
            assert_eq!(children, expected_children, "{request}");
            assert_eq!(root.attr("ProviderName"), Some("SP > portal"));
            let (verified, _) = verify_signature(&signed, &[SP_CERT.to_string()])?;
            assert!(verified, "{request} signature should verify");
        }
        Ok(())
    }

    #[test]
    fn explicit_transformation_algorithms_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        use crate::constants::transform_algorithm::{ENVELOPED_SIGNATURE, EXC_C14N};
        let key = read_private_key(SP_PRIVKEY, None)?;
        let transforms = [ENVELOPED_SIGNATURE.to_string(), EXC_C14N.to_string()];
        let signed = sign_saml_xml(
            AUTHN_REQUEST,
            true,
            &key,
            SP_CERT,
            RSA_SHA256,
            &transforms,
            None,
        )?;
        let (verified, _) = verify_signature(&signed, &[SP_CERT.to_string()])?;
        assert!(verified, "explicit transforms should verify");
        Ok(())
    }

    #[test]
    fn inclusive_namespaces_name_the_xsi_type_prefixes_on_exclusive_transforms(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::constants::transform_algorithm::{C14N, ENVELOPED_SIGNATURE, EXC_C14N};
        let key = read_private_key(SP_PRIVKEY, None)?;
        let typed = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer><samlp:Extensions><t:A xmlns:t=\"urn:t\" xsi:type=\" t:Kind \"/><B xmlns=\"urn:b\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xsi:type=\"Kind\"><C xsi:type=\"xs:string\"/></B></samlp:Extensions></samlp:AuthnRequest>";
        let exclusive = [ENVELOPED_SIGNATURE.to_string(), EXC_C14N.to_string()];
        let inclusive = [ENVELOPED_SIGNATURE.to_string(), C14N.to_string()];
        let written = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"#default t xs\"/></ds:Transform>";
        let cases: [(&str, &[String], bool); 3] = [
            (typed, &exclusive, true),
            (typed, &inclusive, false),
            (AUTHN_REQUEST, &exclusive, false),
        ];
        for (request, transforms, listed) in cases {
            let signed = sign_saml_xml(request, true, &key, SP_CERT, RSA_SHA256, transforms, None)?;
            assert_eq!(signed.contains(written), listed, "{signed}");
            assert_eq!(
                signed.matches("InclusiveNamespaces").count(),
                usize::from(listed)
            );
            let (verified, _) = verify_signature(&signed, &[SP_CERT.to_string()])?;
            assert!(verified, "{signed}");
        }
        Ok(())
    }

    #[test]
    fn an_xsi_type_prefix_the_provider_would_split_is_not_signed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let request = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2024-01-01T00:00:00Z\"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer><samlp:Extensions><t:A xmlns:t=\"urn:t\" xmlns:a\u{1680}b=\"urn:x\" xsi:type=\"a\u{1680}b:Kind\"/></samlp:Extensions></samlp:AuthnRequest>";
        let signed = sign_saml_xml(request, true, &key, SP_CERT, RSA_SHA256, &[], None);
        assert!(matches!(signed, Err(SamlError::Invalid(_))), "{signed:?}");

        let canonical_xml = [
            transform_algorithm::ENVELOPED_SIGNATURE.to_string(),
            transform_algorithm::C14N.to_string(),
        ];
        let signed = sign_saml_xml(
            request,
            true,
            &key,
            SP_CERT,
            RSA_SHA256,
            &canonical_xml,
            None,
        )?;
        let (verified, _) = verify_signature(&signed, &[SP_CERT.to_string()])?;
        assert!(verified, "{signed}");
        Ok(())
    }

    #[test]
    fn a_prefix_list_entry_is_the_prefix_a_qname_value_resolves() {
        for (value, entry) in [
            (" xs:string\n", Some("xs")),
            ("string", Some("#default")),
            ("xml:lang", None),
            ("xmlns:p", None),
            ("a:b:c", None),
            ("1a:b", None),
            ("", None),
        ] {
            assert_eq!(qname_prefix(value), entry, "{value:?}");
        }
    }

    #[test]
    fn detached_message_signature_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let octet = "SAMLRequest=abc&RelayState=xyz&SigAlg=http%3A%2F%2Fexample";
        let sig = sign_octet_string(octet, &key, RSA_SHA256)?;
        assert!(verify_octet_string_signature(
            octet, &sig, SP_CERT, RSA_SHA256
        )?);
        assert!(matches!(
            verify_octet_string_signature(octet, &format!("{sig}\u{a0}"), SP_CERT, RSA_SHA256),
            Err(SamlError::Base64 { .. })
        ));
        assert!(!verify_octet_string_signature(
            "SAMLRequest=TAMPERED",
            &sig,
            SP_CERT,
            RSA_SHA256
        )?);
        Ok(())
    }

    #[test]
    fn detached_message_signature_with_rsa_pss_sha256_round_trip(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let octet = "SAMLRequest=abc&RelayState=xyz&SigAlg=http%3A%2F%2Fwww.w3.org%2F2007%2F05%2Fxmldsig-more%23sha256-rsa-MGF1";
        let sig = sign_octet_string(octet, &key, RSA_SHA256_MGF1)?;
        assert!(verify_octet_string_signature(
            octet,
            &sig,
            SP_CERT,
            RSA_SHA256_MGF1
        )?);
        Ok(())
    }

    #[test]
    fn default_rsa_sha256_detached_signature_does_not_verify_as_rsa_pss(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let octet =
            "SAMLRequest=abc&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256";
        let sig = sign_octet_string(octet, &key, RSA_SHA256)?;
        assert!(
            !verify_octet_string_signature(octet, &sig, SP_CERT, RSA_SHA256_MGF1)?,
            "RSA-SHA256 signature must not verify under PSS"
        );
        Ok(())
    }

    #[test]
    fn unknown_signature_algorithm_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let key = read_private_key(SP_PRIVKEY, None)?;
        let alg = "http://example.com/signature#unknown";
        assert!(!verify_octet_string_signature(
            "SAMLRequest=abc",
            "c2lnbmF0dXJl",
            SP_CERT,
            alg
        )?);
        for refused in [
            sign_octet_string("SAMLRequest=abc", &key, alg).map(drop),
            sign_saml_xml(AUTHN_REQUEST, true, &key, SP_CERT, alg, &[], None).map(drop),
        ] {
            assert!(
                matches!(
                    refused,
                    Err(SamlError::Crypto {
                        source: Some(_),
                        ..
                    })
                ),
                "{refused:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn default_request_signature_algorithm_remains_rsa_sha256() {
        assert_eq!(
            EntitySetting::default().request_signature_algorithm,
            RSA_SHA256
        );
        assert_ne!(
            EntitySetting::default().request_signature_algorithm,
            RSA_SHA256_MGF1
        );
    }
}
