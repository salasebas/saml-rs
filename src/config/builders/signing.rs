use super::super::policies::signs_authn_request_when_idp_wants;
use super::{IdpConfig, SpConfig};
use crate::crypto::{
    keys::{load_certificate, read_private_key},
    signature_profile::checked_rsa_bits,
};
use crate::entity::EntitySetting;
use crate::metadata::AlgorithmSupport;
use crate::{DigestAlgorithm, IdpDescriptor, SamlError, SignatureAlgorithm, SpDescriptor};

impl SpConfig {
    /// Select signing algorithms for one trusted IdP. Use this config only with that peer.
    /// For login on a shared SP, use [`crate::IdentityProviderPeer::signing_for_role`].
    ///
    /// The lists replace the fixed signature choice and its derived reference digest.
    /// Each list follows the peer's order, or local order if the peer omits it.
    /// The zero-based role index refers to [`AlgorithmSupport::roles`].
    /// Only named RSA SHA-2 signatures and SHA-2 digests participate.
    /// An external RSA-SHA256 signer permits only that signature method.
    /// The reference digest remains independent.
    /// Selection requires both methods even if a detached signature uses only the signature method.
    /// The configured signing policy still decides when to sign.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid declarations, a missing role, an absent or
    /// unsuitable RSA key (minimum 2048 bits), or no permitted match for either list.
    pub fn with_peer_signing(
        mut self,
        peer: &IdpDescriptor,
        role: usize,
        signatures: &[SignatureAlgorithm],
        digests: &[DigestAlgorithm],
    ) -> Result<Self, SamlError> {
        self.algorithms.signature = select(
            &mut self.engine.setting,
            peer.algorithm_support()?,
            role,
            signatures,
            digests,
        )?;
        self.engine.setting.sign_authn_request_when_idp_wants =
            signs_authn_request_when_idp_wants(self.validation.authn_request_signing);
        Ok(self)
    }
}

impl IdpConfig {
    /// Select signing algorithms for one trusted SP. Use this config only with that peer.
    /// For login on a shared IdP, use [`crate::ServiceProviderPeer::signing_for_role`].
    ///
    /// See [`SpConfig::with_peer_signing`] for role indexing, local policy and digest selection.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`SpConfig::with_peer_signing`].
    pub fn with_peer_signing(
        mut self,
        peer: &SpDescriptor,
        role: usize,
        signatures: &[SignatureAlgorithm],
        digests: &[DigestAlgorithm],
    ) -> Result<Self, SamlError> {
        self.algorithms.signature = select(
            &mut self.engine.setting,
            peer.algorithm_support()?,
            role,
            signatures,
            digests,
        )?;
        Ok(self)
    }
}

fn select(
    setting: &mut EntitySetting,
    support: &AlgorithmSupport,
    role: usize,
    signatures: &[SignatureAlgorithm],
    digests: &[DigestAlgorithm],
) -> Result<SignatureAlgorithm, SamlError> {
    let role = support
        .roles
        .get(role)
        .ok_or_else(|| SamlError::Invalid("unknown peer role index".into()))?;
    let key = if let Some(signer) = &setting.external_signer {
        load_certificate(signer.certificate.as_str())?
    } else {
        let pem = setting
            .private_key
            .as_deref()
            .ok_or_else(|| SamlError::MissingKey("private_key".into()))?;
        read_private_key(pem, setting.private_key_pass.as_deref())?
    };
    let bits = checked_rsa_bits(&key, "peer signing requires")?
        .ok_or_else(|| SamlError::Unsupported("peer signing requires an RSA key".into()))?;

    let methods = if role.signing_methods.is_empty() {
        &support.entity.signing_methods
    } else {
        &role.signing_methods
    };
    let mut allowed = signatures.iter().filter(|s| {
        matches!(s, SignatureAlgorithm::RsaSha256)
            || (setting.external_signer.is_none()
                && matches!(
                    s,
                    SignatureAlgorithm::RsaSha384 | SignatureAlgorithm::RsaSha512
                ))
    });
    let signature = if methods.is_empty() {
        allowed.next()
    } else {
        methods
            .iter()
            .filter(|m| {
                m.min_key_size.is_none_or(|min| bits >= min as usize)
                    && m.max_key_size.is_none_or(|max| bits <= max as usize)
            })
            .find_map(|m| allowed.clone().find(|s| s.as_uri() == m.algorithm))
    }
    .ok_or_else(|| SamlError::Unsupported("no permitted peer signature method".into()))?;

    let methods = if role.digest_methods.is_empty() {
        &support.entity.digest_methods
    } else {
        &role.digest_methods
    };
    let mut allowed = digests.iter().filter(|d| {
        matches!(
            d,
            DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512
        )
    });
    let digest = if methods.is_empty() {
        allowed.next()
    } else {
        methods
            .iter()
            .find_map(|uri| allowed.clone().find(|d| d.as_uri() == uri))
    }
    .ok_or_else(|| SamlError::Unsupported("no permitted peer digest method".into()))?;

    setting.request_signature_algorithm = signature.as_uri().to_owned();
    setting.reference_digest = Some(digest.clone());
    Ok(signature.clone())
}
