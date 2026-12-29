use crate::binding::MAX_DEFLATE_RAW_DECODE_BYTES;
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
#[non_exhaustive]
pub enum AssertionSignaturePolicy {
    /// Reject an assertion that is not directly signed.
    ///
    /// Each assertion, a decrypted one included, needs a verified signature
    /// that covers the assertion directly. A `Response` signature or an
    /// HTTP-POST-SimpleSign detached signature alone does not satisfy it.
    /// The service provider metadata that the configuration generates then
    /// sets `WantAssertionsSigned="true"`.
    RequireSigned,
    /// Do not require a signature directly on the Assertion.
    ///
    /// HTTP POST still requires the assertion to be protected by an Assertion
    /// signature or a Response signature.
    #[default]
    AllowUnsigned,
}

/// Whether an accepting service provider requires a signature on the
/// `<Response>`.
///
/// [`Self::RequireForEncryptedCbc`] follows the recommendation for a
/// CBC-encrypted assertion. [`Self::AllowUnsignedEncryptedCbc`] relaxes that
/// recommendation alone.
/// [`Self::RequireSigned`] requires a signature on every successful response
/// and is library hardening. The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
///
/// The policy has no `Default`. Take it from the role policy, for example
/// `SpValidationPolicy::default().response_signatures`:
///
/// ```compile_fail,E0599
/// let policy = saml_rs::ResponseSignaturePolicy::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseSignaturePolicy {
    /// Accept a CBC `EncryptedAssertion` without a Response signature.
    ///
    /// The service provider then decrypts CBC ciphertext that no verified
    /// signature protects. That exposes it to the XML Encryption attack that
    /// Errata 05 E93 describes, in which a sender who can tell decryption
    /// outcomes apart recovers encrypted content. Select it only for an
    /// identity provider that signs the assertion but not the `Response` and
    /// cannot encrypt with AES-GCM.
    AllowUnsignedEncryptedCbc,
    /// Require a signed Response when an `<EncryptedAssertion>` uses CBC.
    ///
    /// Only an `<EncryptedAssertion>` that is a child of the `<Response>`
    /// counts. Covers AES-128-CBC, AES-192-CBC, AES-256-CBC, and Triple DES.
    /// The algorithm is read from the same XML representation as decryption.
    /// Missing methods return [`SamlError::Crypto`](crate::SamlError::Crypto);
    /// unknown data algorithms return [`SamlError::Unsupported`](crate::SamlError::Unsupported).
    /// Plaintext and AES-GCM responses do not require an outer signature.
    RequireForEncryptedCbc,
    /// Require a signature that covers every successful Response.
    ///
    /// Library hardening. Also rejects a response signed only on the Assertion.
    /// A verified HTTP-POST-SimpleSign detached signature covers the Response.
    /// An error Response is accepted unsigned, and its signature is verified
    /// when present.
    RequireSigned,
}

/// Inbound signature algorithm profile for the messages a typed service
/// provider or identity provider accepts.
///
/// It applies to an embedded XML signature that authenticates the accepted
/// message and to the detached `SigAlg` of an HTTP-Redirect or
/// HTTP-POST-SimpleSign message. A signature outside the profile is rejected
/// with [`SamlError::AlgorithmUnsupported`](crate::SamlError::AlgorithmUnsupported).
/// Under every profile, a signature whose `SignatureMethod`, `DigestMethod`,
/// or `SigAlg` the crypto provider does not implement is rejected with the
/// same error.
///
/// On an inbound SSO response, the service provider verifies every signature on the
/// `Response` and its assertions, including decrypted assertions, under every
/// profile. An HTTP-POST-SimpleSign detached signature, when present, must
/// also verify.
///
/// Under every profile, the verifier checks each signature it verifies
/// before it resolves a reference or verifies a signature value: every
/// `ds:Signature` in a received SAML message, wherever it sits, the body
/// message's own signature over SOAP, and the root signature of signed
/// metadata. The signature must have one `Reference` whose `URI` is `#`
/// followed by an ID, the enveloped-signature transform followed by at most one
/// canonicalization transform that the profile allows, no `ds:Object`, no
/// second `SignedInfo`, `SignatureValue`, `KeyInfo`, method, `Transforms`, or
/// `DigestValue`, and no comment in a `SignedInfo` canonicalized with
/// comments. A signature that authenticates the message must also reference
/// the element that contains it.
///
/// All profiles process at most 16 signatures per metadata document or per message across verification
/// passes before and after decryption. Checking a signature twice counts twice.
/// Each `SignedInfo` may contain at most 64 elements, including itself.
/// Combined canonicalization work is
/// limited to 32 units per document element. Exceeding a limit returns
/// [`crate::SamlError::LimitExceeded`] with [`crate::ResourceLimit::XmlSignatures`],
/// [`crate::ResourceLimit::SignedInfoElements`], or
/// [`crate::ResourceLimit::CanonicalizationWorkPerElement`].
///
/// In the service provider and identity provider receive operations, another
/// transform is rejected with
/// [`SamlError::AlgorithmUnsupported`](crate::SamlError::AlgorithmUnsupported),
/// an empty, bare `#`, or XPointer `URI`, and a `URI` outside the document,
/// with [`SamlError::ReferenceResolution`](crate::SamlError::ReferenceResolution),
/// and any other shape with
/// [`SamlError::SignedReferenceMismatch`](crate::SamlError::SignedReferenceMismatch).
/// SOAP body signatures and signed metadata compare the reference `URI` with
/// the message or metadata `ID` first, and reject a mismatch with
/// [`SamlError::SignedReferenceMismatch`](crate::SamlError::SignedReferenceMismatch).
///
/// [`SpValidationPolicy::default`] and [`IdpValidationPolicy::default`]
/// select [`Self::ExcludeWeakAlgorithms`]. [`Self::StrictRsaSha2`] is
/// library hardening. Selecting it does not require a signature directly on the
/// Assertion. The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
///
/// The profile has no `Default`. Take it from the role policy, for example
/// `SpValidationPolicy::default().xml_signatures`:
///
/// ```compile_fail,E0599
/// let profile = saml_rs::XmlSignatureProfile::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlSignatureProfile {
    /// Require RSA-SHA256/384/512.
    ///
    /// An embedded signature must also have a SHA-256/384/512 digest and
    /// exclusive canonicalization, with or without comments, in `SignedInfo`
    /// and as its canonicalization transform.
    ///
    /// The verifier rejects RSA keys shorter than 2048 bits.
    StrictRsaSha2,
    /// Accept every algorithm the selected cryptographic provider supports,
    /// except MD5 and RIPEMD-160 signatures and digests and RSA keys shorter
    /// than 2048 bits.
    ///
    /// The canonicalization transform may be exclusive or inclusive Canonical
    /// XML 1.0 or 1.1, with or without comments. A signature method or digest
    /// outside the profile is rejected with
    /// [`SamlError::AlgorithmUnsupported`](crate::SamlError::AlgorithmUnsupported).
    /// A shorter RSA certificate is not used to verify, and a message only it
    /// could verify is rejected.
    ExcludeWeakAlgorithms,
    /// Accept every algorithm and RSA key size supported by the selected
    /// cryptographic provider.
    ///
    /// The canonicalization transforms and the signature shape are those of
    /// [`Self::ExcludeWeakAlgorithms`].
    ///
    /// Only RustCrypto with `crypto-legacy-algorithms` verifies with an RSA
    /// key shorter than 2048 bits, down to 1024 bits. On other builds, such a
    /// certificate is not used to verify, as under the other profiles.
    AllowWeakAlgorithms,
}

/// Whether an SP signs Web Browser SSO AuthnRequests.
///
/// PAOS has its own signing rules. See [`crate::StartPaosSso`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthnRequestSigningPolicy {
    /// Sign outgoing AuthnRequests.
    Sign,
    /// Sign an AuthnRequest when the identity provider's metadata sets
    /// `WantAuthnRequestsSigned` and the service provider has the key of the
    /// configured signature algorithm, and send it unsigned otherwise.
    ///
    /// The key is the signing credential, or the HMAC secret for an HMAC
    /// algorithm. A build without a crypto provider has no key it can sign
    /// with. Without the key, the request to an identity provider that sets
    /// the flag goes out unsigned, and that identity provider can refuse it.
    /// Use [`Self::Sign`] to make
    /// [`SpConfigBuilder::build`](crate::SpConfigBuilder::build) require the
    /// key.
    ///
    /// The flag is read as
    /// [`IdpMetadata::want_authn_requests_signed`](crate::metadata::IdpMetadata::want_authn_requests_signed)
    /// reads it. The service provider metadata publishes
    /// `AuthnRequestsSigned="false"`.
    #[default]
    SignWhenIdpWants,
    /// Send unsigned browser AuthnRequests, whatever `WantAuthnRequestsSigned` says in
    /// the identity provider's metadata.
    ///
    /// An identity provider that sets the flag can refuse the unsigned
    /// request.
    DoNotSign,
}

/// Whether an identity provider requires a signed inbound `<AuthnRequest>`.
///
/// [`Self::RequireSigned`] is optional and stays off.
/// [`Self::AllowUnsigned`] verifies a signature that is present
/// and accepts an unsigned request unless the service provider's metadata sets
/// `AuthnRequestsSigned`.
/// The accept combination is classified in
/// `docs/conformance/web-browser-sso-acceptance.md`.
///
/// The policy has no `Default`. Take it from the role policy, for example
/// `IdpValidationPolicy::default().authn_request_signatures`:
///
/// ```compile_fail,E0599
/// let policy = saml_rs::AuthnRequestValidationPolicy::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthnRequestValidationPolicy {
    /// Refuse unsigned AuthnRequests.
    ///
    /// [`IdentityProvider::receive_sso`](crate::IdentityProvider::receive_sso)
    /// returns [`SamlError::AuthnRequestRefused`](crate::SamlError::AuthnRequestRefused)
    /// for an unsigned request, with the data for a correlated error
    /// response. The identity provider metadata publishes
    /// `WantAuthnRequestsSigned="true"`.
    RequireSigned,
    /// Verify a signature that is present, and accept an unsigned AuthnRequest
    /// from a service provider whose metadata does not set
    /// `AuthnRequestsSigned`.
    AllowUnsigned,
}

/// Whether a bearer assertion must contain an `<AudienceRestriction>`.
///
/// The service provider checks every present restriction under both policies.
/// At least one audience in each restriction must match its entity ID.
///
/// The policy has no `Default`. Take it from the role policy, for example
/// `SpValidationPolicy::default().audience`:
///
/// ```compile_fail,E0599
/// let policy = saml_rs::AudienceValidationPolicy::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AudienceValidationPolicy {
    /// Evaluate audience restrictions and reject a bearer assertion that omits one.
    ///
    /// Rejecting a missing restriction is library hardening. Recommended uses
    /// [`Self::EvaluatePresentRestrictions`].
    RequireRestriction,
    /// Evaluate `<AudienceRestriction>` elements that are present.
    ///
    /// A bearer assertion that omits the element is not rejected.
    EvaluatePresentRestrictions,
}

/// Whether SP AuthnRequests allow IdPs to create a new identifier.
///
/// `AllowCreate` lets the identity provider create an identifier for the
/// principal, or associate an existing one with the service provider, while it
/// answers the request. An AuthnRequest for the transient format omits
/// `AllowCreate` under either value. [`StartSso::omit_name_id_policy`](crate::StartSso::omit_name_id_policy)
/// and [`StartSso::require_subject`](crate::StartSso::require_subject)
/// omit the entire policy under either value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the request writes the xs:boolean AllowCreate, and an absent one means false"
)]
pub enum NameIdCreationPolicy {
    /// Set `AllowCreate="true"` in AuthnRequests.
    #[default]
    AllowCreate,
    /// Set `AllowCreate="false"` in AuthnRequests.
    ///
    /// An identity provider that keeps identifier state for each service
    /// provider can then refuse the first login of a principal it has no
    /// identifier for yet, with an `InvalidNameIDPolicy` status.
    DoNotAllowCreate,
}

/// SP-side validation and outbound signing policy.
///
/// The default policy selects the recommended settings for Web Browser SSO and Single Logout.
/// Field classification is in `docs/conformance/`.
///
/// Start from `default()` and assign the fields you change. A
/// struct literal does not compile outside the crate:
///
/// ```compile_fail,E0639
/// use saml_rs::{AudienceValidationPolicy, SpValidationPolicy};
///
/// let policy = SpValidationPolicy {
///     audience: AudienceValidationPolicy::RequireRestriction,
///     ..SpValidationPolicy::default()
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpValidationPolicy {
    /// Assertion signature requirement.
    pub assertion_signatures: AssertionSignaturePolicy,
    /// Top-level SAML Response signature requirement.
    pub response_signatures: ResponseSignaturePolicy,
    /// Signature algorithm and reference requirements.
    pub xml_signatures: XmlSignatureProfile,
    /// Web Browser SSO request signing and the SP's `AuthnRequestsSigned` flag.
    pub authn_request_signing: AuthnRequestSigningPolicy,
    /// Audience validation behavior.
    pub audience: AudienceValidationPolicy,
    /// NameID creation behavior for AuthnRequests.
    pub name_id_creation: NameIdCreationPolicy,
}

impl Default for SpValidationPolicy {
    /// Validation preset for claimed Web Browser SSO and Single Logout features.
    ///
    /// Recommendations start enabled, and
    /// [`XmlSignatureProfile::ExcludeWeakAlgorithms`] excludes weak signature
    /// algorithms. Optional capabilities and other library hardening stay off
    /// until a caller replaces one field. An AuthnRequest is signed only for an
    /// identity provider that asks for it, as
    /// [`AuthnRequestSigningPolicy::SignWhenIdpWants`] describes.
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::{AssertionSignaturePolicy, SpValidationPolicy, XmlSignatureProfile};
    ///
    /// let mut with_assertion_signature = SpValidationPolicy::default();
    /// with_assertion_signature.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
    /// assert_eq!(
    ///     with_assertion_signature.xml_signatures,
    ///     XmlSignatureProfile::ExcludeWeakAlgorithms
    /// );
    /// ```
    fn default() -> Self {
        Self {
            assertion_signatures: AssertionSignaturePolicy::AllowUnsigned,
            response_signatures: ResponseSignaturePolicy::RequireForEncryptedCbc,
            xml_signatures: XmlSignatureProfile::ExcludeWeakAlgorithms,
            authn_request_signing: AuthnRequestSigningPolicy::SignWhenIdpWants,
            audience: AudienceValidationPolicy::EvaluatePresentRestrictions,
            name_id_creation: NameIdCreationPolicy::AllowCreate,
        }
    }
}

/// IdP-side validation policy.
///
/// The default policy selects the recommended settings for Web Browser SSO and Single Logout.
/// Field classification is in `docs/conformance/`.
///
/// Start from `default()` and assign the fields you change. A
/// struct literal does not compile outside the crate:
///
/// ```compile_fail,E0639
/// use saml_rs::{AuthnRequestValidationPolicy, IdpValidationPolicy};
///
/// let policy = IdpValidationPolicy {
///     authn_request_signatures: AuthnRequestValidationPolicy::RequireSigned,
///     ..IdpValidationPolicy::default()
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdpValidationPolicy {
    /// Inbound AuthnRequest signature requirement.
    pub authn_request_signatures: AuthnRequestValidationPolicy,
    /// Signature algorithm and reference requirements.
    pub xml_signatures: XmlSignatureProfile,
}

impl IdpValidationPolicy {
    /// Require signed `AuthnRequest` messages and advertise `WantAuthnRequestsSigned`
    /// in IdP metadata. Preserve the configured XML signature profile.
    /// Building an IdP with this policy requires a crypto provider.
    #[must_use]
    pub fn require_signed_authn_requests(mut self) -> Self {
        self.authn_request_signatures = AuthnRequestValidationPolicy::RequireSigned;
        self
    }
}

impl Default for IdpValidationPolicy {
    /// Validation preset for claimed Web Browser SSO and Single Logout features.
    ///
    /// An inbound `AuthnRequest` may be unsigned unless the service provider's
    /// metadata sets `AuthnRequestsSigned`. A signature that is present is
    /// verified under [`XmlSignatureProfile::ExcludeWeakAlgorithms`].
    fn default() -> Self {
        Self {
            authn_request_signatures: AuthnRequestValidationPolicy::AllowUnsigned,
            xml_signatures: XmlSignatureProfile::ExcludeWeakAlgorithms,
        }
    }
}

/// Assertion encryption for generated and received login responses.
///
/// A service provider with a decryption key decrypts an
/// `<EncryptedAssertion>` it receives under either value.
/// With [`Self::EncryptAssertions`], the service provider rejects a response
/// if any direct `<Assertion>` child is in plaintext, even when others are encrypted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssertionEncryptionPolicy {
    /// Allow plaintext assertions on receipt and issue them unless the response requires encryption.
    #[default]
    PlaintextAssertions,
    /// Encrypt every generated assertion and require every received assertion to be encrypted.
    EncryptAssertions,
}

/// Whether a `<NameID>` is carried as an `<EncryptedID>`.
///
/// In [`XmlEncryptionPolicy::identifiers`], an identity provider encrypts the
/// `<NameID>` of each assertion `<Subject>` in a generated response. A
/// `<NameID>` that is an attribute value is encrypted with its attribute under
/// [`XmlEncryptionPolicy::attributes`]. A service provider with a decryption
/// key decrypts each `<EncryptedID>` after the signature that covers it
/// verifies, under either value. Selected, it also rejects a response whose
/// assertion `<Subject>` carries a plaintext `<NameID>`.
///
/// [`crate::StartSlo::identifier_encryption`] selects it for one
/// `LogoutRequest`, on either role.
/// For the `NameID` and `NewID` in a `ManageNameIDRequest`, pass the policy to
/// [`crate::IdentityProvider::start_name_id_management`] over SOAP or to
/// [`crate::StartNameIdManagement::identifier_encryption`] over HTTP-Redirect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentifierEncryptionPolicy {
    /// Leave identifiers in plaintext unless the SSO request or response options require encryption.
    #[default]
    PlaintextIdentifiers,
    /// Encrypt identifiers.
    EncryptIdentifiers,
}

/// Whether assertion attributes are carried as `<EncryptedAttribute>`.
///
/// An identity provider encrypts each `<Attribute>` of each assertion
/// `<AttributeStatement>` in a generated response. A service provider with a
/// decryption key decrypts each `<EncryptedAttribute>` after the signature
/// that covers it verifies, under either value. A service provider without
/// one rejects a response whose consumed assertion carries an
/// `<EncryptedAttribute>` with
/// [`SamlError::Unsupported`](crate::SamlError::Unsupported). Selected, it
/// also rejects a response whose assertion `<AttributeStatement>` carries a
/// plaintext `<Attribute>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeEncryptionPolicy {
    /// Do not encrypt attributes.
    #[default]
    PlaintextAttributes,
    /// Encrypt attributes.
    EncryptAttributes,
}

/// Whether an entity decrypts an `<EncryptedKey>` that uses RSA-v1.5 key
/// transport.
///
/// It applies to every encrypted element the entity receives, such as an
/// `<EncryptedAssertion>`, `<EncryptedID>`, or `<EncryptedAttribute>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rsa15KeyTransportPolicy {
    /// Reject an encrypted element whose `<EncryptedKey>` names RSA-v1.5 with
    /// [`SamlError::Unsupported`](crate::SamlError::Unsupported) before any
    /// key is decrypted.
    #[default]
    Reject,
    /// Decrypt an `<EncryptedKey>` that uses RSA-v1.5.
    ///
    /// RSA-v1.5 is open to Bleichenbacher's chosen-ciphertext attack. Select
    /// it only for a peer that cannot send RSA-OAEP. It needs
    /// `crypto-legacy-algorithms`.
    AllowDecryption,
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
/// [`Default`](Default::default) encrypts only the subject identifier in
/// response to a `NameIDPolicy` that requests `encrypted`. It rejects RSA-v1.5 key
/// transport, decrypts CBC data encryption, and allows [`DEFAULT_MAX_DECRYPTION_WORK`](crate::constants::DEFAULT_MAX_DECRYPTION_WORK)
/// units of decryption work. Start from it and assign the fields you change.
///
/// A received `<EncryptedData>` or `<EncryptedKey>` that names its ciphertext
/// with a `<CipherReference>` instead of holding it in a `<CipherValue>` is
/// refused with [`SamlError::Unsupported`](crate::SamlError::Unsupported)
/// before any key is decrypted, as [`Rsa15KeyTransportPolicy::Reject`] refuses
/// RSA-v1.5. A `<ConcatKDFParams>` whose `AlgorithmID`, `PartyUInfo`, or
/// `PartyVInfo` is not hexadecimal is refused in the same way. No field of this
/// policy changes that.
///
/// Decrypted content is read as UTF-8, under the document type refusal and the
/// [`XmlLimits`](crate::XmlLimits) of the message. Content that has a character
/// outside ASCII and names ISO-8859-1 as `encoding="iso-8859-1"` in its first
/// 200 bytes, in either quotes and any letter case, is refused with
/// [`SamlError::Crypto`](crate::SamlError::Crypto). Content that a key decrypts
/// is refused with
/// [`SamlError::ProtocolProfile`](crate::SamlError::ProtocolProfile) when its
/// `<EncryptedData>` has a `Type` that is not empty and does not end with
/// `#Element` or `#Content`, or has no `Type`, or an empty one, and a
/// `MimeType` that is not empty and does not contain `xml`.
///
/// A `<LogoutRequest>` or `<AuthnRequest>` whose `<EncryptedID>` is refused for
/// any of these reasons is answered as one that no key decrypts, a
/// `<ManageNameIDRequest>` gets its undecryptable-identifier refusal, and a
/// `<NameIDMappingRequest>` gets its `InvalidNameIDPolicy` response.
///
/// An identity provider encrypts a response for the service provider role
/// that publishes the assertion consumer service receiving it, or the first
/// such role when several publish it. Each `X509Data` in a `KeyDescriptor`
/// of that role whose `use` is `encryption` or absent gives one key, in
/// document order: the entity certificate of the `X509Data`. The identity
/// provider encrypts for the first key that the configured data encryption
/// and key transport algorithms can use. It skips a key that does not load
/// or that the crypto provider cannot encrypt for, such as an EC key or an
/// RSA key too small for the key transport. It needs a key only when the
/// response has an element to encrypt, so attribute encryption alone needs
/// none for an assertion without attributes. If the request requires an
/// encrypted identifier under [`IdentifierEncryptionPolicy::PlaintextIdentifiers`],
/// the IdP reports a missing or unusable key as
/// [`SamlError::NameIdPolicyRequiresEncryptedId`](crate::SamlError::NameIdPolicyRequiresEncryptedId).
/// Otherwise, without a usable key it returns
/// [`SamlError::MissingMetadata`](crate::SamlError::MissingMetadata) when
/// none is published, or the [`SamlError::Crypto`](crate::SamlError::Crypto)
/// error of the first key.
///
/// # Examples
///
/// [`XmlPolicy`] shows how to encrypt assertions. Each element is selected on
/// its own. Selecting identifier encryption does not select attribute or
/// assertion encryption:
///
/// ```
/// use saml_rs::{AttributeEncryptionPolicy, IdentifierEncryptionPolicy, XmlEncryptionPolicy};
///
/// let mut encryption = XmlEncryptionPolicy::default();
/// encryption.identifiers = IdentifierEncryptionPolicy::EncryptIdentifiers;
/// encryption.attributes = AttributeEncryptionPolicy::EncryptAttributes;
/// # let _ = encryption;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct XmlEncryptionPolicy {
    /// Assertion encryption behavior.
    pub assertions: AssertionEncryptionPolicy,
    /// `<EncryptedID>` behavior for the assertion `<Subject>`.
    pub identifiers: IdentifierEncryptionPolicy,
    /// `<EncryptedAttribute>` behavior for assertion attribute statements.
    pub attributes: AttributeEncryptionPolicy,
    /// Whether a received `<EncryptedKey>` that uses RSA-v1.5 key transport
    /// is decrypted.
    pub rsa15_key_transport: Rsa15KeyTransportPolicy,
    /// Whether a received `<EncryptedData>` that uses CBC is decrypted.
    pub cbc_decryption: CbcDecryptionPolicy,
    /// Maximum estimated decryption work per inbound message.
    ///
    /// Each XML Encryption `EncryptedData`, `EncryptedKey`, and `DerivedKey`
    /// costs one unit per configured local decryption key, including rollover
    /// keys. Each extra copy of a referenced key and its encrypted descendants
    /// counts again. Revealed encrypted content shares the allowance. Unused
    /// candidates count even when an earlier key succeeds. Zero refuses all
    /// encrypted input. Exceeding the allowance returns
    /// [`SamlError::LimitExceeded`](crate::SamlError::LimitExceeded) with
    /// [`ResourceLimit::DecryptionWork`](crate::ResourceLimit::DecryptionWork).
    /// The limit is an estimate of possible work, not a count of actual
    /// operations or a CPU-time guarantee.
    pub max_decryption_work: usize,
}

impl Default for XmlEncryptionPolicy {
    fn default() -> Self {
        Self {
            assertions: AssertionEncryptionPolicy::default(),
            identifiers: IdentifierEncryptionPolicy::default(),
            attributes: AttributeEncryptionPolicy::default(),
            rsa15_key_transport: Rsa15KeyTransportPolicy::default(),
            cbc_decryption: CbcDecryptionPolicy::default(),
            max_decryption_work: crate::constants::DEFAULT_MAX_DECRYPTION_WORK,
        }
    }
}

impl XmlEncryptionPolicy {
    pub(super) fn allows_rsa15_key_transport_decryption(self) -> bool {
        match self.rsa15_key_transport {
            Rsa15KeyTransportPolicy::Reject => false,
            Rsa15KeyTransportPolicy::AllowDecryption => true,
        }
    }

    pub(super) fn allows_cbc_decryption(self) -> bool {
        match self.cbc_decryption {
            CbcDecryptionPolicy::AllowDecryption => true,
            CbcDecryptionPolicy::Reject => false,
        }
    }

    pub(super) fn encrypts_assertions(self) -> bool {
        match self.assertions {
            AssertionEncryptionPolicy::EncryptAssertions => true,
            AssertionEncryptionPolicy::PlaintextAssertions => false,
        }
    }

    pub(super) fn selects_any_element(self) -> bool {
        self.encrypts_assertions() || self.assertion_elements().is_selected()
    }

    pub(super) fn assertion_elements(self) -> AssertionElementEncryption {
        AssertionElementEncryption {
            identifiers: self.identifiers,
            attributes: self.attributes,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AssertionElementEncryption {
    pub(crate) identifiers: IdentifierEncryptionPolicy,
    pub(crate) attributes: AttributeEncryptionPolicy,
}

impl AssertionElementEncryption {
    pub(crate) fn is_selected(self) -> bool {
        let identifiers = match self.identifiers {
            IdentifierEncryptionPolicy::EncryptIdentifiers => true,
            IdentifierEncryptionPolicy::PlaintextIdentifiers => false,
        };
        let attributes = match self.attributes {
            AttributeEncryptionPolicy::EncryptAttributes => true,
            AttributeEncryptionPolicy::PlaintextAttributes => false,
        };
        identifiers || attributes
    }
}

/// XML parser, redirect decompression, and XML encryption policy.
///
/// Start from [`Default`](Default::default) and assign the fields you change,
/// including nested ones such as `encryption.assertions`.
///
/// Clock skew tolerance is not part of the config. Set it per call with
/// [`SamlValidationContext::with_clock_skew`](crate::SamlValidationContext::with_clock_skew).
///
/// Equality compares every data field and the stored schema callback address.
/// Address comparison uses [`std::ptr::fn_addr_eq`]. The same function can have
/// multiple addresses, and equivalent functions can share an address.
///
/// # Examples
///
/// Encrypt assertions and keep the other defaults:
///
/// ```
/// use saml_rs::{AcsEndpoint, AssertionEncryptionPolicy, EntityId, SpConfig, XmlPolicy};
///
/// let mut xml = XmlPolicy::default();
/// xml.encryption.assertions = AssertionEncryptionPolicy::EncryptAssertions;
/// let sp_builder = SpConfig::builder(EntityId::try_new("https://sp.example.com/metadata")?, AcsEndpoint::post("https://sp.example.com/acs")?)
///     .xml(xml);
/// # let _ = sp_builder;
/// # Ok::<(), saml_rs::SamlError>(())
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct XmlPolicy {
    /// Optional schema validation for received XML, including decrypted messages.
    pub schema_validator: Option<crate::SchemaValidator>,
    /// Maximum decoded compressed and inflated raw-DEFLATE bytes accepted for
    /// HTTP-Redirect input.
    ///
    /// Defaults to 1 MiB (1,048,576 bytes).
    pub redirect_inflate_max_bytes: usize,
    /// XML parser resource limits.
    pub limits: XmlLimits,
    /// XML encryption behavior.
    pub encryption: XmlEncryptionPolicy,
}

impl PartialEq for XmlPolicy {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            schema_validator,
            redirect_inflate_max_bytes,
            limits,
            encryption,
        } = self;
        redirect_inflate_max_bytes == &other.redirect_inflate_max_bytes
            && limits == &other.limits
            && encryption == &other.encryption
            && crate::schema::validator_addresses_equal(*schema_validator, other.schema_validator)
    }
}

impl Eq for XmlPolicy {}

impl Default for XmlPolicy {
    fn default() -> Self {
        Self {
            schema_validator: None,
            redirect_inflate_max_bytes: MAX_DEFLATE_RAW_DECODE_BYTES,
            limits: XmlLimits::default(),
            encryption: XmlEncryptionPolicy::default(),
        }
    }
}

/// How outbound encryption uses the peer's metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerEncryptionMethods {
    /// Try keys in metadata order without checking advertised algorithms.
    #[default]
    Ignore,
    /// Try only keys compatible with the configured data and transport algorithms.
    ///
    /// An omitted class leaves the local choice unrestricted. An unrecognized URI
    /// requires explicit matches for both classes. Parameterized entries cannot
    /// match. Local algorithms and OAEP parameters never change.
    ///
    /// Conflicting declarations on all candidate keys cause [`crate::SamlError::Crypto`].
    /// A missing certificate still causes [`crate::SamlError::MissingMetadata`].
    /// When the request alone requires an encrypted identifier, the IdP reports
    /// either failure as [`crate::SamlError::NameIdPolicyRequiresEncryptedId`].
    RequireCompatible,
}

/// Algorithm choices used by outgoing SAML messages.
///
/// Start from [`Default`](Default::default) and assign the fields you change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmPolicy {
    /// Signature algorithm URI.
    pub signature: SignatureAlgorithm,
    /// How to select recipient keys from peer metadata.
    pub peer_encryption_methods: PeerEncryptionMethods,
    /// Data encryption algorithm URI.
    pub data_encryption: DataEncryptionAlgorithm,
    /// Key encryption algorithm URI.
    pub key_encryption: KeyEncryptionAlgorithm,
    /// XML-DSig reference transforms.
    ///
    /// The default is the enveloped-signature transform followed by
    /// exclusive canonicalization, and an empty list selects it. A peer may
    /// reject a signature with any other transform, and Canonical XML puts
    /// the namespace declarations of the signed element's ancestors into the
    /// digest. A saml-rs verifier accepts only the enveloped-signature
    /// transform followed by at most one canonicalization transform.
    ///
    /// A list that is not empty must start with the enveloped-signature
    /// transform, as [`TransformAlgorithm::EnvelopedSignature`] or a
    /// [`TransformAlgorithm::Custom`] with its URI, and the config builders
    /// reject another list. Without that transform the signature digests its
    /// own value and no peer can verify it.
    ///
    /// When the signed element has `xsi:type` values, each exclusive
    /// canonicalization transform carries an `ec:InclusiveNamespaces`
    /// `PrefixList` that names their prefixes, and `#default` for an
    /// unprefixed value, so the signature covers the namespace declarations
    /// those types resolve with. That list is the only transform parameter
    /// the signer writes.
    ///
    /// They apply to responses from `respond_sso` and `initiate_sso`, to an
    /// `AuthnRequest` over HTTP-POST, and to logout messages signed on
    /// HTTP-POST. Responses from `respond_sso_artifact` and
    /// `initiate_sso_artifact`, requests from `start_sso_artifact`, the SOAP `ArtifactResolve`, and logout
    /// messages over SOAP keep the
    /// enveloped-signature and exclusive canonicalization
    /// transforms. The scope is in
    /// `docs/conformance/xml-security-algorithms.md`.
    pub signed_reference_transforms: Vec<TransformAlgorithm>,
}

impl Default for AlgorithmPolicy {
    fn default() -> Self {
        Self {
            signature: SignatureAlgorithm::default(),
            peer_encryption_methods: PeerEncryptionMethods::default(),
            data_encryption: DataEncryptionAlgorithm::default(),
            key_encryption: KeyEncryptionAlgorithm::default(),
            signed_reference_transforms: vec![
                TransformAlgorithm::EnvelopedSignature,
                TransformAlgorithm::ExclusiveCanonicalization,
            ],
        }
    }
}

/// XML tag prefixes for both roles.
///
/// Start from [`Default`](Default::default) and assign the fields you change.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TemplatePolicy {
    /// Prefix of the generated protocol-namespace elements, `samlp` by
    /// default.
    ///
    /// Applies to protocol elements the entity generates across bindings.
    /// Artifact resolution preserves the prefixes in the stored message.
    ///
    /// Must be an XML NCName that does not begin with `xml` in any case, and
    /// must differ from `tag_prefix_assertion`.
    pub tag_prefix_protocol: String,
    /// Prefix of the generated assertion-namespace elements, `saml` by
    /// default.
    ///
    /// Applies to assertion elements the entity generates across bindings,
    /// including the encrypted assertion wrapper.
    /// Artifact resolution preserves the prefixes in the stored message.
    ///
    /// Must be an XML NCName that does not begin with `xml` in any case, and
    /// must differ from `tag_prefix_protocol`.
    pub tag_prefix_assertion: String,
    /// Prefix of the generated XML-DSig elements, `ds` by default.
    ///
    /// Applies to every embedded signature the entity generates. The
    /// signature goes right after the signed element's `Issuer`, or first
    /// when the element has no `Issuer`.
    ///
    /// Must be an XML NCName that does not begin with `xml` in any case.
    pub signature_prefix: String,
}

impl Default for TemplatePolicy {
    fn default() -> Self {
        Self {
            tag_prefix_protocol: "samlp".to_string(),
            tag_prefix_assertion: "saml".to_string(),
            signature_prefix: "ds".to_string(),
        }
    }
}
pub(super) fn signs_authn_request_when_idp_wants(policy: AuthnRequestSigningPolicy) -> bool {
    match policy {
        AuthnRequestSigningPolicy::Sign | AuthnRequestSigningPolicy::SignWhenIdpWants => true,
        AuthnRequestSigningPolicy::DoNotSign => false,
    }
}

pub(super) fn signs_every_authn_request(policy: AuthnRequestSigningPolicy) -> bool {
    match policy {
        AuthnRequestSigningPolicy::Sign => true,
        AuthnRequestSigningPolicy::SignWhenIdpWants | AuthnRequestSigningPolicy::DoNotSign => false,
    }
}

pub(super) fn authn_request_signature_required(policy: AuthnRequestValidationPolicy) -> bool {
    match policy {
        AuthnRequestValidationPolicy::RequireSigned => true,
        AuthnRequestValidationPolicy::AllowUnsigned => false,
    }
}

pub(super) fn assertion_signature_required(policy: AssertionSignaturePolicy) -> bool {
    match policy {
        AssertionSignaturePolicy::RequireSigned => true,
        AssertionSignaturePolicy::AllowUnsigned => false,
    }
}

pub(super) fn response_signature_required(policy: ResponseSignaturePolicy) -> bool {
    match policy {
        ResponseSignaturePolicy::RequireSigned => true,
        ResponseSignaturePolicy::RequireForEncryptedCbc
        | ResponseSignaturePolicy::AllowUnsignedEncryptedCbc => false,
    }
}

pub(super) fn encrypted_cbc_response_signature_required(policy: ResponseSignaturePolicy) -> bool {
    match policy {
        ResponseSignaturePolicy::RequireForEncryptedCbc => true,
        ResponseSignaturePolicy::RequireSigned
        | ResponseSignaturePolicy::AllowUnsignedEncryptedCbc => false,
    }
}

pub(super) fn name_id_creation_allowed(policy: NameIdCreationPolicy) -> bool {
    match policy {
        NameIdCreationPolicy::AllowCreate => true,
        NameIdCreationPolicy::DoNotAllowCreate => false,
    }
}

pub(super) fn audience_restriction_required(policy: AudienceValidationPolicy) -> bool {
    match policy {
        AudienceValidationPolicy::RequireRestriction => true,
        AudienceValidationPolicy::EvaluatePresentRestrictions => false,
    }
}
