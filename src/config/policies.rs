use crate::binding::MAX_DEFLATE_RAW_DECODE_BYTES;
use crate::constants::MessageSignatureOrder;
use crate::entity::SignatureConfig;
use crate::template::LoginResponseTemplate;
use crate::xml::XmlLimits;

use super::algorithms::{
    DataEncryptionAlgorithm, KeyEncryptionAlgorithm, SignatureAlgorithm, TransformAlgorithm,
};

/// Whether an accepting service provider requires a signature on the Assertion
/// itself.
///
/// [`Self::RequireSigned`] is library hardening and stays off unless the caller
/// sets it. A response signed only on the `<Response>` remains acceptable
/// until then. The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AssertionSignaturePolicy {
    /// Reject an assertion that is not directly signed.
    ///
    /// Library hardening for the accepting service provider.
    RequireSigned,
    /// Do not require a signature directly on the Assertion.
    ///
    /// HTTP POST still requires the assertion to be protected by an Assertion
    /// signature or a Response signature.
    #[default]
    AllowUnsignedForCompatibility,
}

/// Whether an accepting service provider requires a signature on the
/// `<Response>`.
///
/// [`Self::RequireForEncryptedCbc`] follows the recommendation for a
/// CBC-encrypted assertion. [`Self::AllowUnsignedEncryptedCbc`] relaxes that
/// recommendation alone and is not the legacy permissive preset.
/// [`Self::RequireSigned`] requires a signature on every response and is
/// library hardening. The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ResponseSignaturePolicy {
    /// Accept a CBC `EncryptedAssertion` without a Response signature.
    #[default]
    AllowUnsignedEncryptedCbc,
    /// Require a signed Response when an `<EncryptedAssertion>` uses CBC.
    ///
    /// Covers AES-128-CBC, AES-192-CBC, AES-256-CBC, and Triple DES. The
    /// algorithm is read from the same XML representation as decryption.
    /// Missing methods return [`SamlError::Crypto`](crate::SamlError::Crypto);
    /// unknown data algorithms return [`SamlError::Unsupported`](crate::SamlError::Unsupported).
    /// Plaintext and AES-GCM responses do not require an outer signature.
    RequireForEncryptedCbc,
    /// Require a Response signature on every response.
    ///
    /// Library hardening. Also rejects a response signed only on the Assertion.
    RequireSigned,
}

/// Inbound signature algorithm profile for the messages a typed service
/// provider or identity provider accepts.
///
/// It applies to an embedded XML signature that authenticates the accepted
/// message and to the detached `SigAlg` of an HTTP-Redirect or
/// HTTP-POST-SimpleSign message. A signature outside the profile is rejected
/// with [`SamlError::AlgorithmUnsupported`](crate::SamlError::AlgorithmUnsupported).
///
/// Under every profile, the verifier checks each embedded signature it
/// processes before it resolves a reference or verifies a signature value.
/// The signature must have one `Reference` whose `URI` is `#` followed by an
/// ID, the enveloped-signature transform followed by at most one
/// canonicalization transform, no `ds:Object`, no second `SignedInfo`,
/// `SignatureValue`, `KeyInfo`, method, `Transforms`, or `DigestValue`, and no
/// comment in a `SignedInfo` canonicalized with comments. A signature that
/// authenticates the message must also reference the element that contains
/// it.
///
/// Another transform is rejected with
/// [`SamlError::AlgorithmUnsupported`](crate::SamlError::AlgorithmUnsupported),
/// an empty, bare `#`, or XPointer `URI` with
/// [`SamlError::ReferenceResolution`](crate::SamlError::ReferenceResolution),
/// and any other shape with
/// [`SamlError::SignedReferenceMismatch`](crate::SamlError::SignedReferenceMismatch).
///
/// Recommended uses [`Self::ExcludeWeakAlgorithms`]. [`Self::StrictRsaSha2`] is
/// library hardening. Selecting it does not require a signature directly on the
/// Assertion. The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlSignatureProfile {
    /// Require RSA-SHA256/384/512.
    ///
    /// An embedded signature must also have one local `#id` reference, a
    /// SHA-256/384/512 digest, and exclusive canonicalization. Each transform
    /// element, when present, must belong to the XML-DSig namespace and use
    /// enveloped-signature or exclusive canonicalization.
    ///
    /// An RSA key shorter than 2048 bits does not verify, and a signature
    /// present on a `Response` or its assertions that does not verify is
    /// rejected, as under [`Self::ExcludeWeakAlgorithms`].
    StrictRsaSha2,
    /// Accept every algorithm the selected cryptographic provider supports,
    /// except MD5 and RIPEMD-160 signatures and digests and RSA keys shorter
    /// than 2048 bits.
    ///
    /// A signature method or digest outside the profile is rejected with
    /// [`SamlError::AlgorithmUnsupported`](crate::SamlError::AlgorithmUnsupported). A shorter RSA certificate is not
    /// used to verify, and a message only it could verify is rejected.
    ///
    /// A received SSO `Response` is rejected with
    /// [`SamlError::SignatureVerification`](crate::SamlError::SignatureVerification)
    /// when a signature on the `Response` or on one of its assertions,
    /// decrypted ones included, does not verify, even when another signature
    /// authenticates it. On HTTP-Redirect and HTTP-POST-SimpleSign these
    /// embedded signatures are verified as well as the detached one.
    ExcludeWeakAlgorithms,
    /// Accept every algorithm and RSA key size supported by the selected
    /// cryptographic provider.
    ///
    /// The signature shape and transforms are those of
    /// [`Self::ExcludeWeakAlgorithms`].
    ///
    /// A signature on a `Response` or an assertion that does not verify is
    /// ignored when the first signature of the message verifies, and
    /// HTTP-Redirect and HTTP-POST-SimpleSign verify only the detached
    /// signature unless the Assertion must be signed.
    #[default]
    AllowProviderSupportedForCompatibility,
}

/// Whether an SP signs outgoing AuthnRequests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuthnRequestSigningPolicy {
    /// Sign outgoing AuthnRequests.
    Sign,
    /// Send unsigned AuthnRequests, preserving the samlify port.
    #[default]
    DoNotSignForCompatibility,
}

/// Whether an identity provider requires a signed inbound `<AuthnRequest>`.
///
/// [`Self::RequireSigned`] is optional and stays off.
/// [`Self::AllowUnsignedVerifyIfPresent`] verifies a signature that is present
/// and accepts an unsigned request unless the service provider's metadata sets
/// `AuthnRequestsSigned`.
/// [`Self::AllowUnsignedForCompatibility`] does not verify a present signature.
/// The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuthnRequestValidationPolicy {
    /// Reject unsigned AuthnRequests.
    RequireSigned,
    /// Verify a signature that is present, and accept an unsigned AuthnRequest
    /// from a service provider whose metadata does not set
    /// `AuthnRequestsSigned`.
    AllowUnsignedVerifyIfPresent,
    /// Accept unsigned AuthnRequests without verifying a signature that is present.
    #[default]
    AllowUnsignedForCompatibility,
}

/// Whether logout messages require signatures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogoutSignaturePolicy {
    /// Reject unsigned logout messages.
    #[default]
    RequireSigned,
    /// Accept unsigned logout messages, preserving the samlify port.
    AllowUnsignedForCompatibility,
}

/// Whether an accepting service provider evaluates `<AudienceRestriction>`.
///
/// [`Self::EvaluatePresentRestrictions`] checks restrictions that are present.
/// [`Self::Validate`] also rejects a bearer assertion that omits one.
/// [`Self::SkipForCompatibility`] skips the check. The accept combination is
/// classified in `docs/conformance/web-browser-sso-acceptance.md`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AudienceValidationPolicy {
    /// Evaluate audience restrictions and reject a bearer assertion that omits one.
    ///
    /// Rejecting a missing restriction is library hardening. Recommended uses
    /// [`Self::EvaluatePresentRestrictions`].
    #[default]
    Validate,
    /// Evaluate `<AudienceRestriction>` elements that are present.
    ///
    /// A bearer assertion that omits the element is not rejected.
    EvaluatePresentRestrictions,
    /// Skip audience evaluation, preserving the samlify port.
    SkipForCompatibility,
}

/// Whether SP AuthnRequests allow IdPs to create a new identifier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NameIdCreationPolicy {
    /// Set `AllowCreate="true"` in AuthnRequests.
    AllowCreate,
    /// Set `AllowCreate="false"` in AuthnRequests.
    #[default]
    DoNotAllowCreate,
}

/// SP-side validation and outbound signing policy.
///
/// [`Self::recommended`] is the preset for claimed Web Browser SSO and Single
/// Logout features. [`Self::compatibility`] is the legacy permissive preset.
/// [`Default`](Default::default) is [`Self::recommended`]. Field classification
/// is in `docs/conformance/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpValidationPolicy {
    /// Assertion signature requirement.
    pub assertions: AssertionSignaturePolicy,
    /// Top-level SAML Response signature requirement.
    pub responses: ResponseSignaturePolicy,
    /// Signature algorithm and reference requirements.
    pub xml_signatures: XmlSignatureProfile,
    /// Outbound AuthnRequest signing behavior.
    pub authn_requests: AuthnRequestSigningPolicy,
    /// Audience validation behavior.
    pub audience: AudienceValidationPolicy,
    /// NameID creation behavior for AuthnRequests.
    pub name_id_creation: NameIdCreationPolicy,
    /// Logout signature validation behavior.
    pub logout: LogoutPolicy,
}

impl SpValidationPolicy {
    /// Validation preset for claimed Web Browser SSO and Single Logout features.
    ///
    /// Recommendations start enabled, and
    /// [`XmlSignatureProfile::ExcludeWeakAlgorithms`] excludes weak signature
    /// algorithms. Optional capabilities and other library hardening stay off
    /// until a caller replaces one field.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{AssertionSignaturePolicy, SpValidationPolicy, XmlSignatureProfile};
    ///
    /// let with_assertion_signature = SpValidationPolicy {
    ///     assertions: AssertionSignaturePolicy::RequireSigned,
    ///     ..SpValidationPolicy::recommended()
    /// };
    /// assert_eq!(
    ///     with_assertion_signature.xml_signatures,
    ///     XmlSignatureProfile::ExcludeWeakAlgorithms
    /// );
    /// ```
    pub fn recommended() -> Self {
        Self {
            assertions: AssertionSignaturePolicy::AllowUnsignedForCompatibility,
            responses: ResponseSignaturePolicy::RequireForEncryptedCbc,
            xml_signatures: XmlSignatureProfile::ExcludeWeakAlgorithms,
            authn_requests: AuthnRequestSigningPolicy::DoNotSignForCompatibility,
            audience: AudienceValidationPolicy::EvaluatePresentRestrictions,
            name_id_creation: NameIdCreationPolicy::DoNotAllowCreate,
            logout: LogoutPolicy::recommended(),
        }
    }

    /// Legacy permissive preset: samlify-port behavior for a caller leaving
    /// the raw API.
    pub fn compatibility() -> Self {
        Self {
            assertions: AssertionSignaturePolicy::AllowUnsignedForCompatibility,
            responses: ResponseSignaturePolicy::AllowUnsignedEncryptedCbc,
            xml_signatures: XmlSignatureProfile::AllowProviderSupportedForCompatibility,
            authn_requests: AuthnRequestSigningPolicy::DoNotSignForCompatibility,
            audience: AudienceValidationPolicy::SkipForCompatibility,
            name_id_creation: NameIdCreationPolicy::DoNotAllowCreate,
            logout: LogoutPolicy::compatibility(),
        }
    }
}

impl Default for SpValidationPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}

/// IdP-side validation policy.
///
/// [`Self::recommended`] is the preset for claimed Web Browser SSO and Single
/// Logout features. [`Self::compatibility`] is the legacy permissive preset.
/// [`Default`](Default::default) is [`Self::recommended`]. Field classification
/// is in `docs/conformance/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpValidationPolicy {
    /// Inbound AuthnRequest signature requirement.
    pub authn_requests: AuthnRequestValidationPolicy,
    /// Signature algorithm and reference requirements.
    pub xml_signatures: XmlSignatureProfile,
    /// Logout signature validation behavior.
    pub logout: LogoutPolicy,
}

impl IdpValidationPolicy {
    /// Validation preset for claimed Web Browser SSO and Single Logout features.
    ///
    /// An inbound `AuthnRequest` may be unsigned unless the service provider's
    /// metadata sets `AuthnRequestsSigned`. A signature that is present is
    /// verified under [`XmlSignatureProfile::ExcludeWeakAlgorithms`].
    /// Logout requests and responses require a signature.
    pub fn recommended() -> Self {
        Self {
            authn_requests: AuthnRequestValidationPolicy::AllowUnsignedVerifyIfPresent,
            xml_signatures: XmlSignatureProfile::ExcludeWeakAlgorithms,
            logout: LogoutPolicy::recommended(),
        }
    }

    /// Legacy permissive preset.
    ///
    /// Samlify-port behavior for a caller leaving the raw API. A signature
    /// present on an `AuthnRequest` is not verified.
    pub fn compatibility() -> Self {
        Self {
            authn_requests: AuthnRequestValidationPolicy::AllowUnsignedForCompatibility,
            xml_signatures: XmlSignatureProfile::AllowProviderSupportedForCompatibility,
            logout: LogoutPolicy::compatibility(),
        }
    }
}

impl Default for IdpValidationPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}

/// Logout request and response signature policy.
///
/// [`Self::recommended`] requires a signature on requests and responses.
/// [`Default`](Default::default) is that preset. [`Self::compatibility`] is
/// the legacy permissive preset.
///
/// `finish_slo` reads `responses`. `receive_slo` reads `requests`. With
/// [`crate::LogoutSigning::FollowLocalPolicy`], `requests` also decides
/// whether an outbound `LogoutRequest` is signed. See
/// `docs/conformance/single-logout.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoutPolicy {
    /// LogoutRequest signature behavior.
    pub requests: LogoutSignaturePolicy,
    /// LogoutResponse signature behavior.
    pub responses: LogoutSignaturePolicy,
}

impl LogoutPolicy {
    /// Require a signature on logout requests and responses.
    pub fn recommended() -> Self {
        Self {
            requests: LogoutSignaturePolicy::RequireSigned,
            responses: LogoutSignaturePolicy::RequireSigned,
        }
    }

    /// Legacy permissive preset.
    ///
    /// Unsigned logout requests and responses are accepted. This is the
    /// samlify-port hatch.
    pub fn compatibility() -> Self {
        Self {
            requests: LogoutSignaturePolicy::AllowUnsignedForCompatibility,
            responses: LogoutSignaturePolicy::AllowUnsignedForCompatibility,
        }
    }
}

impl Default for LogoutPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}

/// Whether assertions are encrypted in generated responses.
///
/// A service provider with a `decryption_key` decrypts an
/// `<EncryptedAssertion>` it receives under either value.
/// [`Self::EncryptAssertions`] also makes it reject a plaintext `<Assertion>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AssertionEncryptionPolicy {
    /// Do not encrypt assertions.
    #[default]
    PlaintextAssertions,
    /// Encrypt assertions.
    EncryptAssertions,
}

/// Whether a `<NameID>` is carried as an `<EncryptedID>`.
///
/// In [`XmlEncryptionPolicy::identifiers`], an identity provider encrypts the
/// `<NameID>` of each assertion `<Subject>` in a generated response. A service
/// provider with a `decryption_key` decrypts each `<EncryptedID>` after the
/// signature that covers it verifies, under either value. Selected, it also
/// rejects a response whose assertion `<Subject>` carries a plaintext
/// `<NameID>`.
///
/// [`crate::StartSlo::identifier_encryption`] selects it for one
/// `LogoutRequest`, on either role.
/// [`crate::StartNameIdManagement::identifier_encryption`] and the
/// `identifier_encryption` argument of
/// [`crate::Saml::start_name_id_management`] select it, for the `<NameID>`
/// and `<NewID>`, for one `ManageNameIDRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IdentifierEncryptionPolicy {
    /// Do not encrypt identifiers.
    #[default]
    PlaintextIdentifiers,
    /// Encrypt identifiers.
    EncryptIdentifiers,
}

/// Whether assertion attributes are carried as `<EncryptedAttribute>`.
///
/// An identity provider encrypts each `<Attribute>` of each assertion
/// `<AttributeStatement>` in a generated response. A service provider with a
/// `decryption_key` decrypts each `<EncryptedAttribute>` after the signature
/// that covers it verifies, under either value. Selected, it also rejects a
/// response whose assertion `<AttributeStatement>` carries a plaintext
/// `<Attribute>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AttributeEncryptionPolicy {
    /// Do not encrypt attributes.
    #[default]
    PlaintextAttributes,
    /// Encrypt attributes.
    EncryptAttributes,
}

/// Whether an entity decrypts an `<EncryptedData>` that uses a CBC data
/// encryption algorithm: `aes128-cbc`, `aes192-cbc`, `aes256-cbc`, or
/// `tripledes-cbc`.
///
/// It applies to every encrypted element the entity receives, such as an
/// `<EncryptedAssertion>`, `<EncryptedID>`, or `<EncryptedAttribute>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CbcDecryptionPolicy {
    /// Decrypt CBC `<EncryptedData>`.
    #[default]
    AllowDecryption,
    /// Reject an encrypted element whose `<EncryptedData>` names a CBC
    /// algorithm with [`SamlError::Unsupported`](crate::SamlError::Unsupported)
    /// before any key is decrypted.
    ///
    /// A message signature does not show that its signer encrypted the
    /// ciphertext it carries, so a trusted peer can send changed CBC
    /// ciphertext that was encrypted for this entity's key and read the
    /// answers as a decryption oracle (XML Encryption 1.1 §6.1.1). Decrypting
    /// CBC with a key also weakens AES-GCM ciphertext for the same key
    /// (XML Encryption 1.1 §6.1.3). Select it when every peer encrypts with
    /// AES-GCM.
    ///
    /// A `<LogoutRequest>` or `<AuthnRequest>` whose `<EncryptedID>` is
    /// refused is answered as one that no key decrypts, and a
    /// `<ManageNameIDRequest>` gets its undecryptable-identifier refusal.
    Reject,
}

/// XML encryption policy.
///
/// [`Default`](Default::default) encrypts nothing, rejects RSA-v1.5 key
/// transport, and decrypts CBC data encryption.
///
/// # Examples
///
/// Use typed configuration to request encrypted assertions in generated
/// responses. This only configures policy; actual encryption uses the crate's
/// XML-Enc backend and deployment credentials.
///
/// ```
/// use saml_rs::{EntityId, IdpConfig, SsoEndpoint, XmlEncryptionPolicy, XmlPolicy};
///
/// let xml = XmlPolicy {
///     encryption: XmlEncryptionPolicy::encrypt_assertions(),
///     ..XmlPolicy::default()
/// };
/// let idp_builder = IdpConfig::builder(EntityId::try_new("https://idp.example.com/metadata")?)
///     .sso_endpoint(SsoEndpoint::post("https://idp.example.com/sso")?)
///     .xml(xml);
/// # let _ = idp_builder;
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
///
/// Each element is selected on its own. Selecting identifier encryption does
/// not select attribute or assertion encryption:
///
/// ```
/// use saml_rs::{AttributeEncryptionPolicy, XmlEncryptionPolicy};
///
/// let mut encryption = XmlEncryptionPolicy::encrypt_ids();
/// encryption.attributes = AttributeEncryptionPolicy::EncryptAttributes;
/// # let _ = encryption;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlEncryptionPolicy {
    /// Assertion encryption behavior.
    pub assertions: AssertionEncryptionPolicy,
    /// `<EncryptedID>` behavior for the assertion `<Subject>`.
    pub identifiers: IdentifierEncryptionPolicy,
    /// `<EncryptedAttribute>` behavior for assertion attribute statements.
    pub attributes: AttributeEncryptionPolicy,
    /// Whether a received `<EncryptedData>` that uses CBC is decrypted.
    pub cbc_decryption: CbcDecryptionPolicy,
    allow_rsa15_key_transport_decryption: bool,
    max_decryption_work: usize,
}

impl Default for XmlEncryptionPolicy {
    fn default() -> Self {
        Self {
            assertions: AssertionEncryptionPolicy::default(),
            identifiers: IdentifierEncryptionPolicy::default(),
            attributes: AttributeEncryptionPolicy::default(),
            cbc_decryption: CbcDecryptionPolicy::default(),
            allow_rsa15_key_transport_decryption: false,
            max_decryption_work: crate::constants::DEFAULT_MAX_DECRYPTION_WORK,
        }
    }
}

impl XmlEncryptionPolicy {
    /// Set the maximum estimated decryption work per inbound message.
    ///
    /// Each XML Encryption `EncryptedData`, `EncryptedKey`, and `DerivedKey`
    /// costs one unit per configured local decryption key, including rollover
    /// keys. Revealed encrypted content shares the allowance. Unused
    /// candidates count even when an earlier key succeeds.
    ///
    /// Defaults to [`DEFAULT_MAX_DECRYPTION_WORK`](crate::constants::DEFAULT_MAX_DECRYPTION_WORK),
    /// currently 16. Zero refuses all encrypted input. Exceeding the allowance
    /// returns [`SamlError::Invalid`](crate::SamlError::Invalid) containing
    /// `ERR_DECRYPTION_LIMIT_EXCEEDED`. The limit is an estimate of possible
    /// work, not a count of actual operations or a CPU-time guarantee.
    pub fn with_max_decryption_work(mut self, maximum: usize) -> Self {
        self.max_decryption_work = maximum;
        self
    }

    /// The configured maximum estimated decryption work per inbound message.
    pub fn max_decryption_work(self) -> usize {
        self.max_decryption_work
    }

    /// Enable assertion encryption.
    pub fn encrypt_assertions() -> Self {
        Self {
            assertions: AssertionEncryptionPolicy::EncryptAssertions,
            ..Self::default()
        }
    }

    /// Enable `<EncryptedID>` for the assertion `<Subject>` identifier.
    pub fn encrypt_ids() -> Self {
        Self {
            identifiers: IdentifierEncryptionPolicy::EncryptIdentifiers,
            ..Self::default()
        }
    }

    /// Enable `<EncryptedAttribute>` for assertion attributes.
    pub fn encrypt_attributes() -> Self {
        Self {
            attributes: AttributeEncryptionPolicy::EncryptAttributes,
            ..Self::default()
        }
    }

    /// Return a copy whose service provider decrypts an `<EncryptedKey>` that
    /// uses RSA-v1.5 key transport.
    ///
    /// Without it, a response whose encrypted assertion, `<EncryptedID>`, or
    /// `<EncryptedAttribute>` names RSA-v1.5 is rejected with
    /// [`SamlError::Unsupported`](crate::SamlError::Unsupported) before any
    /// key is decrypted. RSA-v1.5 is open to Bleichenbacher's
    /// chosen-ciphertext attack. Select it only for an identity provider that
    /// cannot send RSA-OAEP. It needs `crypto-legacy-algorithms`.
    pub fn with_rsa15_key_transport_decryption_allowed(mut self) -> Self {
        self.allow_rsa15_key_transport_decryption = true;
        self
    }

    pub(super) fn allows_rsa15_key_transport_decryption(self) -> bool {
        self.allow_rsa15_key_transport_decryption
    }

    pub(super) fn allows_cbc_decryption(self) -> bool {
        match self.cbc_decryption {
            CbcDecryptionPolicy::AllowDecryption => true,
            CbcDecryptionPolicy::Reject => false,
        }
    }

    pub(super) fn selects_any_element(self) -> bool {
        self.assertions == AssertionEncryptionPolicy::EncryptAssertions
            || self.assertion_elements().is_selected()
    }

    pub(super) fn assertion_elements(self) -> AssertionElementEncryption {
        AssertionElementEncryption {
            identifiers: self.identifiers,
            attributes: self.attributes,
        }
    }
}

/// Assertion children that an [`XmlEncryptionPolicy`] carries in encrypted
/// form.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AssertionElementEncryption {
    /// `<NameID>` of each assertion `<Subject>`, as `<EncryptedID>`.
    pub(crate) identifiers: IdentifierEncryptionPolicy,
    /// `<Attribute>` of each `<AttributeStatement>`, as `<EncryptedAttribute>`.
    pub(crate) attributes: AttributeEncryptionPolicy,
}

impl AssertionElementEncryption {
    pub(crate) fn is_selected(self) -> bool {
        self.identifiers == IdentifierEncryptionPolicy::EncryptIdentifiers
            || self.attributes == AttributeEncryptionPolicy::EncryptAttributes
    }
}

/// Which encrypted elements of a received login response a service provider
/// decrypts with its decryption key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ReceivedEncryptedElements {
    /// Raw samlify port: only the `<EncryptedAssertion>` that
    /// `is_assertion_encrypted` selects.
    #[default]
    DecryptSelected,
    /// Typed configuration: every `<EncryptedAssertion>`, assertion
    /// `<EncryptedID>`, and `<EncryptedAttribute>` received (Conformance §3.4).
    DecryptReceived,
}

/// XML parser, redirect decompression, clock, and XML encryption policy.
///
/// # Examples
///
/// Encrypt assertions and keep the other defaults:
///
/// ```
/// use saml_rs::{AcsEndpoint, EntityId, SpConfig, XmlEncryptionPolicy, XmlPolicy};
///
/// let xml = XmlPolicy {
///     encryption: XmlEncryptionPolicy::encrypt_assertions(),
///     ..XmlPolicy::default()
/// };
/// let sp_builder = SpConfig::builder(EntityId::try_new("https://sp.example.com/metadata")?)
///     .acs_endpoint(AcsEndpoint::post("https://sp.example.com/acs")?)
///     .xml(xml);
/// # let _ = sp_builder;
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlPolicy {
    /// Clock drift tolerance `(not_before_ms, not_on_or_after_ms)`.
    pub clock_drifts: (i64, i64),
    /// Maximum decoded compressed and inflated raw-DEFLATE bytes accepted for
    /// HTTP-Redirect input.
    pub redirect_inflate_max_bytes: usize,
    /// XML parser resource limits.
    pub limits: XmlLimits,
    /// XML encryption behavior.
    pub encryption: XmlEncryptionPolicy,
}

impl Default for XmlPolicy {
    fn default() -> Self {
        Self {
            clock_drifts: (0, 0),
            redirect_inflate_max_bytes: MAX_DEFLATE_RAW_DECODE_BYTES,
            limits: XmlLimits::default(),
            encryption: XmlEncryptionPolicy::default(),
        }
    }
}

/// Algorithm choices used by outgoing SAML messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmPolicy {
    /// Signature algorithm URI.
    pub signature: SignatureAlgorithm,
    /// Data encryption algorithm URI.
    pub data_encryption: DataEncryptionAlgorithm,
    /// Key encryption algorithm URI.
    pub key_encryption: KeyEncryptionAlgorithm,
    /// Sign/encrypt operation order for messages that do both.
    pub message_signing_order: MessageSignatureOrder,
    /// XML-DSig reference transforms.
    ///
    /// They apply to responses from `respond_sso` and `initiate_sso`, to an
    /// `AuthnRequest` with an XML signature, and to logout messages signed on
    /// HTTP-POST. Responses from `respond_sso_artifact`,
    /// `initiate_sso_artifact`, and `respond_paos_sso`, and logout messages
    /// over SOAP, keep the enveloped-signature and exclusive canonicalization
    /// transforms. The scope is in
    /// `docs/conformance/xml-security-algorithms.md`.
    pub signed_reference_transforms: Vec<TransformAlgorithm>,
}

impl Default for AlgorithmPolicy {
    fn default() -> Self {
        Self {
            signature: SignatureAlgorithm::default(),
            data_encryption: DataEncryptionAlgorithm::default(),
            key_encryption: KeyEncryptionAlgorithm::default(),
            message_signing_order: MessageSignatureOrder::SignThenEncrypt,
            signed_reference_transforms: vec![
                TransformAlgorithm::EnvelopedSignature,
                TransformAlgorithm::ExclusiveCanonicalization,
            ],
        }
    }
}

/// Template and XML tag-prefix customization.
#[derive(Debug, Clone)]
pub struct TemplatePolicy {
    /// Default RelayState.
    pub relay_state: String,
    /// IdP protocol tag prefix for generated messages.
    ///
    /// Must be an XML NCName other than `xml` and `xmlns`, and must differ
    /// from `tag_prefix_assertion`.
    pub tag_prefix_protocol: String,
    /// IdP assertion tag prefix for generated messages.
    ///
    /// Must be an XML NCName other than `xml` and `xmlns`, and must differ
    /// from `tag_prefix_protocol`.
    pub tag_prefix_assertion: String,
    /// IdP tag prefix for generated `<EncryptedAssertion>` elements.
    pub tag_prefix_encrypted_assertion: String,
    /// IdP login response template and attributes.
    ///
    /// `{NameIDFormat}` receives a format that has been checked to be an
    /// absolute URI reference. A `Format` the template writes itself is not
    /// checked.
    pub login_response_template: Option<LoginResponseTemplate>,
    /// SP login request template.
    ///
    /// `{NameIDFormat}` receives the first configured NameID format, checked
    /// to be an absolute URI reference. With no configured format, an
    /// attribute whose complete value is `{NameIDFormat}` is omitted.
    pub login_request_template: Option<String>,
    /// Logout request template.
    ///
    /// Typed Session Authority generation requires a complete unqualified
    /// `NotOnOrAfter="{NotOnOrAfter}"` root attribute. Typed SP and raw
    /// samlify-port generation do not synthesize the attribute.
    ///
    /// `{NameQualifier}`, `{SPNameQualifier}`, and `{SPProvidedID}` are filled
    /// from the logout subject's `NameID`, and `{NameIDFormat}` with the
    /// `Format` sent for it. An attribute whose complete value is one of these
    /// placeholders is omitted when there is no value for it.
    ///
    /// Typed Session Authority generation, and typed SP generation with
    /// [`crate::StartSlo::apply_single_logout_generation_rules`], reject a
    /// template whose `NameID` attributes differ from the ones sent for the
    /// subject. Other typed SP generation sends the template's `NameID`
    /// attributes as written.
    pub logout_request_template: Option<String>,
    /// Logout response template.
    ///
    /// After prefix and placeholder substitution, the final outbound XML must
    /// satisfy the enforced LogoutResponse structure, issuer, destination, and
    /// request-correlation requirements. A root `<ds:Signature>` is rejected
    /// before signing so the library owns signature construction. When
    /// `InResponseTo` is `None`, an attribute whose complete value is the
    /// `{InResponseTo}` placeholder is omitted.
    pub logout_response_template: Option<String>,
    /// Embedded-signature placement and prefix.
    pub signature_config: Option<SignatureConfig>,
}

impl Default for TemplatePolicy {
    fn default() -> Self {
        Self {
            relay_state: String::new(),
            tag_prefix_protocol: "samlp".to_string(),
            tag_prefix_assertion: "saml".to_string(),
            tag_prefix_encrypted_assertion: "saml".to_string(),
            login_response_template: None,
            login_request_template: None,
            logout_request_template: None,
            logout_response_template: None,
            signature_config: None,
        }
    }
}
pub(super) fn authn_request_signing_enabled(policy: AuthnRequestSigningPolicy) -> bool {
    matches!(policy, AuthnRequestSigningPolicy::Sign)
}

pub(super) fn authn_request_signature_required(policy: AuthnRequestValidationPolicy) -> bool {
    matches!(policy, AuthnRequestValidationPolicy::RequireSigned)
}

pub(super) fn verify_present_authn_request_signature(policy: AuthnRequestValidationPolicy) -> bool {
    matches!(
        policy,
        AuthnRequestValidationPolicy::AllowUnsignedVerifyIfPresent
    )
}

pub(super) fn assertion_signature_required(policy: AssertionSignaturePolicy) -> bool {
    matches!(policy, AssertionSignaturePolicy::RequireSigned)
}

pub(super) fn response_signature_required(policy: ResponseSignaturePolicy) -> bool {
    matches!(policy, ResponseSignaturePolicy::RequireSigned)
}

pub(super) fn encrypted_cbc_response_signature_required(policy: ResponseSignaturePolicy) -> bool {
    matches!(policy, ResponseSignaturePolicy::RequireForEncryptedCbc)
}

pub(super) fn logout_signature_required(policy: LogoutSignaturePolicy) -> bool {
    match policy {
        LogoutSignaturePolicy::RequireSigned => true,
        LogoutSignaturePolicy::AllowUnsignedForCompatibility => false,
    }
}
pub(super) fn name_id_creation_allowed(policy: NameIdCreationPolicy) -> bool {
    matches!(policy, NameIdCreationPolicy::AllowCreate)
}

pub(super) fn audience_validation_enabled(policy: AudienceValidationPolicy) -> bool {
    matches!(
        policy,
        AudienceValidationPolicy::Validate | AudienceValidationPolicy::EvaluatePresentRestrictions
    )
}

pub(super) fn audience_restriction_required(policy: AudienceValidationPolicy) -> bool {
    matches!(policy, AudienceValidationPolicy::Validate)
}
