use std::ops::Range;

use crate::error::SamlError;
use crate::metadata::{MetadataDocument, ParsedMetadata, SsoDescriptorRole};
use crate::xml::protocol_element::SamlElement;

use super::credentials::CertificatePem;
use super::descriptors::EntityId;
use super::metadata_signature_shape::{
    import_signatures, MetadataSignatureScope, MetadataSignatureTransforms,
};
use super::policies::XmlSignatureProfile;

/// Explicit trust policy for imported SAML metadata.
///
/// This is a caller argument on descriptor import, not a field of
/// [`crate::SpValidationPolicy`] or [`crate::IdpValidationPolicy`]. The classification is
/// `docs/conformance/metadata-and-replay.md`.
///
/// For signed metadata, obtain the publisher's signing certificate independently
/// of the document and pin it as shown below. When the application authenticates
/// the metadata through another trusted channel, such as a file provisioned by
/// the operator, it can explicitly select [`Self::Unverified`].
/// When the policy requires a signature, import verifies it before
/// processing the `ds:X509Data` of any role's `KeyDescriptor`.
///
/// # Examples
///
/// ```no_run
/// use saml_rs::{CertificatePem, EntityId, IdpDescriptor, MetadataTrustPolicy};
///
/// # fn load_metadata() -> String { unimplemented!() }
/// # fn load_metadata_signing_cert() -> String { unimplemented!() }
/// # fn run() -> Result<(), saml_rs::SamlError> {
/// let cert = CertificatePem::new(load_metadata_signing_cert());
/// let certificates = [cert];
/// let idp = IdpDescriptor::from_metadata_xml(
///     EntityId::try_new("https://idp.example.com/metadata")?,
///     &load_metadata(),
///     MetadataTrustPolicy::RequireSignature {
///         trusted_certificates: &certificates,
///     },
/// )?;
/// assert!(idp.signed_metadata_xml().is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum MetadataTrustPolicy<'a> {
    /// Import metadata without verifying a signature, even when one is present.
    ///
    /// The caller establishes the document's origin and integrity.
    Unverified,
    /// Require a valid metadata signature from one of the pinned certificates.
    ///
    /// The signature must be an enveloped `#id` signature over the metadata
    /// root. Only [`crate::MetadataAggregate`] also accepts signatures on
    /// member `EntityDescriptor` elements. Each signature's reference takes
    /// the enveloped-signature transform followed by at most one exclusive
    /// canonicalization transform, with or without comments. An element named
    /// `Signature` or `Object` in another namespace, such as extension
    /// content, is not an XML signature element. Metadata without a signature
    /// is rejected with [`SamlError::SignatureMissing`], and a root signature that
    /// no pinned certificate verifies with
    /// [`SamlError::SignatureVerification`]. A root signature that uses MD5,
    /// RIPEMD-160, or an algorithm the provider does not implement returns
    /// [`SamlError::AlgorithmUnsupported`]. For a member signature, an
    /// unsupported signature or digest algorithm excludes that member.
    /// See [`crate::MetadataAggregate::excluded_entity_ids`].
    /// A pinned RSA certificate
    /// shorter than 2048 bits is not used to verify.
    /// See `docs/conformance/metadata-and-replay.md`.
    RequireSignature {
        /// Caller-pinned certificates trusted to sign the metadata.
        trusted_certificates: &'a [CertificatePem],
    },
    /// Require a metadata signature from a trusted third-party registration
    /// authority that independently authorizes the scopes of the listed IdP.
    ///
    /// The signature requirements are the same as [`Self::RequireSignature`].
    /// Pin only certificates of authorities the SP trusts to authorize scope
    /// claims for this entity. A peer's own certificate cannot serve this role.
    /// The policy does not read `mdrpi:RegistrationInfo`.
    /// [`crate::metadata::Metadata::registration_authority`] returns the
    /// registrar that element names.
    RequireRegistrationAuthoritySignature {
        /// Independently obtained certificates of the registration authority.
        trusted_certificates: &'a [CertificatePem],
    },
    /// Require a pinned metadata signature and also accept inclusive
    /// Canonical XML 1.0 or 1.1, with or without comments, as the
    /// canonicalization transform.
    ///
    /// The identifier, single `#id` reference, algorithm, and key-size checks
    /// of [`Self::RequireSignature`] stay on. See
    /// `docs/conformance/metadata-and-replay.md`.
    RequireSignatureAllowingInclusiveCanonicalization {
        /// Caller-pinned certificates trusted to sign the metadata.
        trusted_certificates: &'a [CertificatePem],
    },
    /// Require a pinned metadata signature, and also accept MD5 and RIPEMD-160
    /// signature and digest algorithms and RSA certificates shorter than 2048
    /// bits where the crypto provider verifies them.
    ///
    /// The signature shape and transform checks of [`Self::RequireSignature`]
    /// stay on. See `docs/conformance/metadata-and-replay.md`.
    RequireSignatureAllowingWeakAlgorithms {
        /// Caller-pinned certificates trusted to sign the metadata.
        trusted_certificates: &'a [CertificatePem],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(crypto), allow(dead_code))]
pub(crate) enum AppliedMetadataTrust {
    Unverified,
    SignedByPinnedCertificates {
        signed_root: Range<usize>,
        registration_authority: bool,
    },
}

pub(super) fn select_peer_metadata<'a>(
    expected: &EntityId,
    document: &'a MetadataDocument,
    role: SsoDescriptorRole,
    trust: MetadataTrustPolicy<'_>,
) -> Result<(ParsedMetadata<'a>, AppliedMetadataTrust), SamlError> {
    let parsed = document.select(role)?;
    let actual = parsed.entity_id()?;
    if expected.as_str() != actual {
        return Err(SamlError::Invalid(format!(
            "metadata entityID `{actual}` did not match expected `{}`",
            expected.as_str()
        )));
    }
    let (trust, _) = ensure_metadata_trust(
        &document.xml,
        &document.root,
        trust,
        MetadataSignatureScope::Root,
    )?;
    Ok((parsed, trust))
}

pub(crate) fn ensure_metadata_trust(
    xml: &str,
    root: &SamlElement,
    trust: MetadataTrustPolicy<'_>,
    scope: MetadataSignatureScope,
) -> Result<(AppliedMetadataTrust, Vec<usize>), SamlError> {
    let (certificates, transforms, algorithms) = match trust {
        MetadataTrustPolicy::Unverified => {
            return Ok((AppliedMetadataTrust::Unverified, Vec::new()))
        }
        MetadataTrustPolicy::RequireSignature {
            trusted_certificates,
        }
        | MetadataTrustPolicy::RequireRegistrationAuthoritySignature {
            trusted_certificates,
        } => (
            trusted_certificates,
            MetadataSignatureTransforms::Profile,
            XmlSignatureProfile::ExcludeWeakAlgorithms,
        ),
        MetadataTrustPolicy::RequireSignatureAllowingInclusiveCanonicalization {
            trusted_certificates,
        } => (
            trusted_certificates,
            MetadataSignatureTransforms::AllowInclusiveCanonicalization,
            XmlSignatureProfile::ExcludeWeakAlgorithms,
        ),
        MetadataTrustPolicy::RequireSignatureAllowingWeakAlgorithms {
            trusted_certificates,
        } => (
            trusted_certificates,
            MetadataSignatureTransforms::Profile,
            XmlSignatureProfile::AllowWeakAlgorithms,
        ),
    };
    let signatures = import_signatures(root, transforms, scope)?;
    #[cfg(not(crypto))]
    {
        let _ = (xml, signatures, certificates, algorithms);
        Err(SamlError::Unsupported(
            "signed metadata verification requires a crypto provider feature".into(),
        ))
    }
    #[cfg(crypto)]
    {
        use crate::crypto::verify::{
            verify_aggregate_signatures, verify_metadata_signature_coverage,
        };
        let (signed_root, excluded) = if signatures.len() > 1 {
            let excluded = verify_aggregate_signatures(xml, &signatures, certificates, algorithms)?;
            (root.start..root.end, excluded)
        } else {
            let signed = verify_metadata_signature_coverage(xml, root, certificates, algorithms)?;
            (signed, Vec::new())
        };
        Ok((
            AppliedMetadataTrust::SignedByPinnedCertificates {
                signed_root,
                registration_authority: matches!(
                    trust,
                    MetadataTrustPolicy::RequireRegistrationAuthoritySignature { .. }
                ),
            },
            excluded,
        ))
    }
}
